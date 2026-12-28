"""Tiered-authority policy layer.

Every tool call is classified into a tier and then admitted or refused
according to the configured mode. This is *defence in depth*, not a sandbox:
with ``open`` mode (the default, documented posture) everything is permitted
but still classified and audited; ``guarded`` and ``readonly`` progressively
narrow the envelope so a persuaded model cannot exceed it.

Tiers (see docs/adr/0003-tiered-authority.md):

* Tier 0  read-only / observe         (no state change)
* Tier 1  reversible / low blast      (trivially undone)
* Tier 2  stateful / visible impact   (a user or dependent would notice)
* Tier 3  irreversible / high blast   (rollback expensive or impossible)

The deny list is enforced first in *every* mode, including ``open``.

The compiled regex tables (Tier 2 / Tier 3 / privilege escalation / hidden code) live
in :mod:`relay_shell.patterns`.

A command the tables do not recognise is Tier 1. A command whose effect the text does
not show (a script or local program, inline code, ``eval``, a command name built at run
time, a program piped into a shell) is raised to the configured opaque tier, Tier 2 by
default (ADR 0022): what the classifier cannot see, it does not call reversible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum

from . import patterns
from .binding import REFERENCE_PARSE_LIMIT, CodeScan, ScriptSources, scan_code
from .shellsyntax import logical_text as _strip_line_continuations
from .util import quoted_name

__all__ = [
    "BASIS_OPAQUE",
    "Assessment",
    "Policy",
    "PolicyDecision",
    "Tier",
    "assess",
    "classify",
    "is_read_only_tool",
    "opaque_reasons",
]


class Tier(IntEnum):
    READ_ONLY = 0
    REVERSIBLE = 1
    STATEFUL = 2
    IRREVERSIBLE = 3


# Tools that never mutate local/remote state. `ssh_check` is here for inventory hosts
# only: probing a host outside the inventory dials a caller-chosen address with the
# relay's keys, so the `ssh_check` wrapper raises it to Tier 1 via `min_tier`.
#
# ssh_keyscan is NOT here. It opens caller-chosen outbound TCP connections
# (SSRF-shaped, reaching private/cloud-metadata ranges) and leaves entries in
# remote sshd logs, which is outside the observation-only contract of `readonly`.
# It falls through to Tier 1: permitted in `open` and `guarded`, rejected in
# `readonly`.
#
# operation_confirm is here: it only arms an ephemeral, single-use token in the
# in-memory broker (ADR 0009) and authorizes nothing by itself; the retried
# Tier-3 call is re-classified and re-admitted from scratch. Tier 0 keeps the
# step available in every mode (in readonly a Tier-3 op is refused regardless,
# so arming is a no-op).
_READ_ONLY_TOOLS = frozenset(
    {
        "server_info",
        "ssh_hosts",
        "ssh_check",
        "session_list",
        "session_recv",
        "ssh_forward_list",
        "audit_tail",
        "operation_confirm",
    }
)


def is_read_only_tool(tool: str) -> bool:
    """Whether ``assess`` classifies ``tool`` Tier 0 whatever its arguments.

    A call site may still raise the floor (``ssh_check`` does for a host outside
    the inventory).

    The server derives each tool's MCP ``readOnlyHint`` from this, so the
    advertised hint and the tier the policy applies cannot drift apart.
    """
    return tool in _READ_ONLY_TOOLS


# Tools whose primary effect is to change remote/local state.
_MUTATING_TOOLS = frozenset({"ssh_upload", "ssh_download", "ssh_forward"})

# Tools whose policy text is a command a shell will run: the ones that can hide code.
_COMMAND_TOOLS = frozenset(
    {
        "shell_exec",
        "shell_script",
        "shell_spawn",
        "ssh_exec",
        "ssh_spawn",
        "ssh_fanout",
        "session_send",
    }
)


# Why a call got its tier. Stable short strings: they are shown to the caller in a notice
# and keyed on by tests, so change them deliberately.
BASIS_READ_ONLY = "read-only tool"
BASIS_IRREVERSIBLE = "matched an irreversible-operation pattern"
BASIS_PRIVILEGE = "matched a privilege-escalation pattern"
BASIS_STATEFUL = "matched a state-changing pattern"
BASIS_MUTATING_TOOL = "the tool changes local or remote state"
BASIS_DEFAULT = "arbitrary command with no state-changing pattern"
BASIS_OPAQUE = "runs code the classifier cannot see"

# How many script names a basis lists before "and N more".
_MAX_NAMED = 3
# The scripts the relay read are checked for the programs they run (not read in turn):
# at most this much of their text is parsed in all.
_NESTED_PARSE_BUDGET = 4 * REFERENCE_PARSE_LIMIT


@dataclass(frozen=True)
class Assessment:
    tier: Tier
    basis: str
    # Why the command's effect is not visible in its text (ADR 0022); empty if it is.
    opaque: tuple[str, ...] = ()


def _named(what: str, names: list[str]) -> str:
    shown = ", ".join(map(quoted_name, names[:_MAX_NAMED]))
    more = f" and {len(names) - _MAX_NAMED} more" if len(names) > _MAX_NAMED else ""
    return f"{what} ({shown}{more})"


def _powershell_lines(text: str) -> str:
    """An additional view for PowerShell. Pairs of backticks quote each other."""
    if "`\n" not in text and "`\r\n" not in text:
        return text
    return re.sub(
        r"(?<!`)(`+)\r?\n",
        lambda m: m[1][:-1] if len(m[1]) % 2 else m[0],
        text,
    )


def _command_strings(found: CodeScan, commands: dict[str, None] | None) -> list[str]:
    """Reuse the bounded scan. A command string has its own quotes and line breaks."""
    reasons: list[str] = []
    for code, powershell in found.commands:
        text = _powershell_lines(code) if powershell else _strip_line_continuations(code)
        if commands is not None:
            if text in commands:
                continue
            commands[text] = None
        reasons += patterns.opaque_matches(text)
    return reasons


def opaque_reasons(
    text: str,
    *,
    resolved: frozenset[str] = frozenset(),
    references: bool = True,
    also: tuple[str, ...] = (),
    commands: dict[str, None] | None = None,
) -> list[str]:
    """Why ``text`` runs code its words do not show, or ``[]``.

    The patterns see its logical lines (continuations removed), the parser the text itself.
    ``references`` also parses it: the scripts and local programs it runs are named,
    except those in ``resolved`` (their text was read and is classified with the command),
    and so is a program it reads from standard input or a variable it sets that loads code.
    ``also`` names more scripts it runs (found once a program was resolved).
    """
    reasons = patterns.opaque_matches(_strip_line_continuations(text))
    if references:
        try:
            found = scan_code(text)
            refs, complete = list(found.refs), found.complete
            reasons += found.reasons
            reasons += _command_strings(found, commands)
        except Exception:  # noqa: BLE001 - a parse failure must not fail the call
            refs, complete = [], False
        if not complete:
            reasons.append("a command too long to check for scripts")
        unread = [ref for ref in dict.fromkeys((*refs, *also)) if ref not in resolved]
        if unread:
            reasons.append(_named("a script or program it runs", unread))
    return reasons


def _script_reasons(texts: tuple[str, ...], commands: dict[str, None]) -> list[str]:
    """Why the scripts the relay read run code their text does not show (ADR 0022).

    A script's own hidden code is named as for a command; the scripts and programs it runs
    are named too, never read in turn (CL-5): the classifier saw the script, not them.
    """
    reasons: list[str] = []
    nested: list[str] = []
    budget = _NESTED_PARSE_BUDGET
    for text in texts:
        reasons += patterns.opaque_matches(_strip_line_continuations(text))
        if len(text) > min(budget, REFERENCE_PARSE_LIMIT):
            reasons.append("a script too long to check for the programs it runs")
            continue
        budget -= len(text)
        try:
            found = scan_code(text)
        except Exception:  # noqa: BLE001 - a parse failure must not fail the call
            reasons.append("a script too long to check for the programs it runs")
            continue
        reasons += found.reasons
        nested += found.refs
        reasons += _command_strings(found, commands)
    if nested:
        reasons.append(_named("a script or program its scripts run", list(dict.fromkeys(nested))))
    return reasons


def assess(
    tool: str,
    command: str = "",
    *,
    scripts: ScriptSources | None = None,
    _deny_views: dict[str, None] | None = None,
) -> Assessment:
    """Best-effort tier for ``tool`` given an optional command string, with its basis.

    It is a regex heuristic over the command text, not a parse of the shell language.
    A command it does not recognise is Tier 1. ``scripts`` holds the text of local scripts
    the command runs (:func:`relay_shell.binding.read_scripts`); it is classified with the
    command. The returned ``opaque`` reasons say what the text does not show; the policy
    applies the configured floor for them (:meth:`Policy.check`).
    """
    if tool in _READ_ONLY_TOOLS:
        return Assessment(Tier.READ_ONLY, BASIS_READ_ONLY)
    command = command or ""
    scripts = scripts or ScriptSources()
    opaque: tuple[str, ...] = ()
    commands: dict[str, None] = {}
    logical = _strip_line_continuations(command)
    if tool in _COMMAND_TOOLS:
        reasons = opaque_reasons(
            command, resolved=scripts.resolved, also=scripts.unread, commands=commands
        )
        if _deny_views is not None:
            # Snapshot only command input. Never turn files read for tier
            # classification into a deny-list oracle or put code in Assessment.
            if logical != command:
                _deny_views[logical] = None
            _deny_views.update(commands)
        reasons += scripts.reasons
        reasons += _script_reasons(scripts.texts, commands)
        if tool in {"ssh_exec", "ssh_spawn", "ssh_fanout", "session_send"}:
            # The remote or interactive shell can be PowerShell. Keep the original view.
            other = _powershell_lines(command)
            if other != command and _deny_views is not None:
                _deny_views[other] = None
            if other != command and other not in commands:
                commands[other] = None
                reasons += patterns.opaque_matches(other)
        opaque = tuple(dict.fromkeys(reasons))
    # Each text on its own: a quote left open in one must not change how the next reads.
    text = "\n".join((logical, *map(_strip_line_continuations, scripts.texts)))
    tier, basis = _assess_text(tool, text)
    for code in commands:
        if tier == Tier.IRREVERSIBLE:
            break
        candidate, why = _assess_text(tool, code)
        if candidate > tier:
            tier, basis = candidate, why
    return Assessment(tier, basis, opaque)


def _assess_text(tool: str, text: str) -> tuple[Tier, str]:
    if patterns.matches_tier3(text):
        return Tier.IRREVERSIBLE, BASIS_IRREVERSIBLE
    # A privilege wrapper named only by a read-only command is data, unless the line can
    # evaluate text (`echo 'sudo ...' | sh`), in which case it is still scanned.
    if patterns.PRIV_ESC_PATTERN.search(text):
        priv_text = (
            text
            if patterns.PRIV_ESC_EVAL_HINT.search(text)
            else patterns.PRIV_ESC_READER_SEGMENT.sub(" ", text)
        )
        if patterns.PRIV_ESC_PATTERN.search(priv_text):
            return Tier.STATEFUL, BASIS_PRIVILEGE
    if patterns.matches_tier2(text):
        return Tier.STATEFUL, BASIS_STATEFUL
    if tool in _MUTATING_TOOLS:
        return Tier.STATEFUL, BASIS_MUTATING_TOOL
    # Anything else (shell_exec/script/spawn, ssh_exec/fanout/spawn, session_send/
    # kill/resize) with no mutating token: Tier 1, never read-only.
    return Tier.REVERSIBLE, BASIS_DEFAULT


def classify(tool: str, command: str = "") -> Tier:
    """Best-effort tier for ``tool`` given an optional command string (see :func:`assess`)."""
    return assess(tool, command).tier


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    tier: Tier
    reason: str
    basis: str = ""  # why the tier was chosen (one of the BASIS_* strings)


class Policy:
    """Admits or refuses a call based on tier and configured mode.

    ``opaque_tier`` is the least tier of a command whose effect its text does not show
    (``RELAY_SHELL_POLICY_OPAQUE_TIER``, ADR 0022); ``Tier.REVERSIBLE`` turns the floor off.
    """

    def __init__(
        self,
        mode: str,
        deny: str = "",
        allow: str = "",
        opaque_tier: Tier = Tier.STATEFUL,
        *,
        deny_logical: bool = False,
    ) -> None:
        self.mode = mode
        self._deny = re.compile(deny) if deny else None
        self._deny_logical = deny_logical
        self._allow = re.compile(allow) if allow else None
        self.opaque_tier = opaque_tier

    @property
    def restricts(self) -> bool:
        """Whether any call can be refused for its text (ADR 0013: by default none is)."""
        return self.mode != "open" or self._deny is not None

    def _rating(
        self,
        tool: str,
        command: str,
        min_tier: Tier,
        scripts: ScriptSources | None,
        opaque: tuple[str, ...],
        deny_views: dict[str, None] | None,
    ) -> tuple[Tier, str]:
        assessment = assess(tool, command, scripts=scripts, _deny_views=deny_views)
        tier = max(assessment.tier, min_tier)
        basis = assessment.basis
        if min_tier > assessment.tier:
            basis = "raised by the tool (a target the command text does not show)"
        reasons = tuple(dict.fromkeys((*opaque, *assessment.opaque)))
        if reasons and self.opaque_tier > tier:
            tier = self.opaque_tier
            basis = f"{BASIS_OPAQUE}: {'; '.join(reasons)}"
        return tier, basis

    def check(
        self,
        tool: str,
        command: str = "",
        min_tier: Tier = Tier.READ_ONLY,
        *,
        scripts: ScriptSources | None = None,
        opaque: tuple[str, ...] = (),
        also: tuple[str, ...] = (),
    ) -> PolicyDecision:
        """Admit or refuse. ``min_tier`` raises the tier a caller knows is warranted
        but the text cannot show (for example a probe of a host outside the inventory).
        ``scripts`` is the text of local scripts the command runs; ``opaque`` adds reasons
        the tool knows its input is code the classifier cannot read (a python script).
        ``also`` gives other possible readings of interactive input. Check each separately:
        a quote or an allow match in one must not change the decision for another.
        """
        deny = self._deny
        views: dict[str, None] | None = {} if deny is not None and self._deny_logical else None
        tier, basis = self._rating(tool, command, min_tier, scripts, opaque, views)
        probes = [(tier, f"{tool} {command}".strip())]
        for text in dict.fromkeys(also):
            if text == command:
                continue
            other, why = self._rating(tool, text, min_tier, None, (), views)
            probes.append((other, f"{tool} {text}".strip()))
            if other > tier:
                tier, basis = other, why

        # Additional deny views cannot authorize the enclosing call.
        if deny is not None and (
            any(deny.search(probe) for _, probe in probes)
            or (views and any(deny.search(f"{tool} {view}".strip()) for view in views))
        ):
            return PolicyDecision(False, tier, "matched RELAY_SHELL_POLICY_DENY", basis)

        if self.mode == "readonly" and tier != Tier.READ_ONLY:
            return PolicyDecision(
                False, tier, f"readonly mode refuses Tier {int(tier)} ({tier.name})", basis
            )

        if self.mode == "guarded" and tier >= Tier.STATEFUL:
            allow = self._allow
            if allow is not None and all(
                allow.search(probe) for level, probe in probes if level >= Tier.STATEFUL
            ):
                return PolicyDecision(
                    True, tier, "guarded: allowed by RELAY_SHELL_POLICY_ALLOW", basis
                )
            return PolicyDecision(
                False,
                tier,
                f"guarded mode refuses Tier {int(tier)} ({tier.name}) "
                f"without an RELAY_SHELL_POLICY_ALLOW match",
                basis,
            )

        return PolicyDecision(True, tier, "permitted", basis)
