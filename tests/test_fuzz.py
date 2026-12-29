"""Hypothesis-driven property tests for `redact` and `classify`.

These run nightly only (the default `pytest` invocation deselects the
``fuzz`` marker via `pyproject.toml`'s `addopts`). They assert invariants
that must hold for *any* input, beyond the hand-picked cases in
`test_patterns.py`, `test_redaction.py`, and `test_policy.py`.

Run locally with::

    pytest -m fuzz

The nightly workflow (`.github/workflows/nightly-fuzz.yml`) bumps
`max_examples` via the `HYPOTHESIS_PROFILE=ci` profile.
"""

from __future__ import annotations

import json
import os

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from relay_shell import patterns
from relay_shell.policy import Policy, Tier, classify
from relay_shell.redaction import SHELL_FIELDS, redact, redact_args

# --- profiles ---------------------------------------------------------------
#
# Local runs use a small example budget; nightly CI sets HYPOTHESIS_PROFILE=ci.

settings.register_profile("default", max_examples=100, deadline=None)
settings.register_profile(
    "ci",
    max_examples=5000,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

pytestmark = pytest.mark.fuzz


# Arbitrary unicode text up to 256 chars, excluding surrogates and NUL.
_TEXT = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs",),  # surrogates
        blacklist_characters=("\x00",),  # NUL would break some pattern dumps
    ),
    min_size=0,
    max_size=256,
)

# Printable ASCII, so real secret shapes can be mixed in deterministically.
_PRINTABLE = st.text(
    alphabet=st.characters(min_codepoint=32, max_codepoint=126),
    min_size=0,
    max_size=256,
)


# --- redact: universal properties ------------------------------------------


@given(_TEXT)
def test_redact_is_idempotent(s: str) -> None:
    once = redact(s)
    twice = redact(once)
    assert once == twice


@given(_TEXT)
def test_redact_preserves_when_no_secret_shape(s: str) -> None:
    # Output without the placeholder means nothing matched, so it must equal the input.
    out = redact(s)
    if patterns.REDACTION_PLACEHOLDER not in out:
        assert out == s


# --- redact: shape-targeted properties -------------------------------------
#
# For each known secret shape (see `src/relay_shell/patterns.py`), embed a
# distinctive marker (``FUZZSECRET-<n>``) in the relevant syntax and assert that
# the placeholder appears and the marker does not survive.


def _marker(nonce: int) -> str:
    # Satisfies every value class in the redaction patterns (alphanumeric + `-`,
    # length >= 16) and is unmistakable in the output.
    return f"FUZZSECRET-{nonce:020d}"


@st.composite
def _safe_surround(draw) -> tuple[str, str]:
    """Generate before/after surrounding text that cannot contain the marker."""
    before = draw(_PRINTABLE)
    after = draw(_PRINTABLE)
    # Strip the marker prefix so the surrounds cannot contain a marker.
    before = before.replace("FUZZSECRET", "").replace("\r", "").replace("\n", "")
    after = after.replace("FUZZSECRET", "").replace("\r", "").replace("\n", "")
    return before, after


@given(
    nonce=st.integers(min_value=0, max_value=10**18),
    surround=_safe_surround(),
)
def test_redact_kills_bearer_token(nonce: int, surround: tuple[str, str]) -> None:
    # `Bearer <token>` in an HTTP header / log line.
    token = _marker(nonce)
    before, after = surround
    payload = f"{before}Authorization: Bearer {token}{after}"
    out = redact(payload)
    assert patterns.REDACTION_PLACEHOLDER in out
    assert token not in out, f"bearer token survived redaction: {token!r} -> {out!r}"


@given(
    nonce=st.integers(min_value=0, max_value=10**18),
)
def test_redact_kills_url_creds(nonce: int) -> None:
    # `https://user:<password>@host/...`. The host is fixed so the marker cannot
    # appear there; the marker avoids URL-reserved chars.
    pw = _marker(nonce)
    payload = f"https://user:{pw}@disjoint.example.com/path"
    out = redact(payload)
    assert patterns.REDACTION_PLACEHOLDER in out
    assert pw not in out, f"URL password survived redaction: {pw!r} -> {out!r}"


@given(
    nonce=st.integers(min_value=0, max_value=10**18),
    flag=st.sampled_from(["--token", "--api-key", "--password", "-token", "-password"]),
    sep=st.sampled_from(["=", " "]),
)
def test_redact_kills_cli_flag(nonce: int, flag: str, sep: str) -> None:
    # Both `--token=value` and `--token value`. Bare `token value` (no dash) is
    # intentionally not covered (it would over-scrub `echo token foo`); see the
    # redaction.py docstring for scope.
    secret = _marker(nonce)
    shape = f"{flag}{sep}{secret}"
    out = redact(shape)
    assert patterns.REDACTION_PLACEHOLDER in out, f"placeholder missing in {shape!r} -> {out!r}"
    assert secret not in out, f"secret survived in {shape!r}: {secret!r} -> {out!r}"


@given(
    nonce=st.integers(min_value=0, max_value=10**18),
    keyword=st.sampled_from(["token", "api_key", "api-key", "password", "secret"]),
    sep=st.sampled_from([":", "="]),
)
def test_redact_kills_kv_pair(nonce: int, keyword: str, sep: str) -> None:
    # Inline-credentials shape `keyword=value` / `keyword: value`, caught by the
    # `token`/`api_key`/`password` prefix pattern.
    secret = _marker(nonce)
    shape = f"{keyword}{sep}{secret}"
    out = redact(shape)
    assert patterns.REDACTION_PLACEHOLDER in out, f"placeholder missing in {shape!r} -> {out!r}"
    assert secret not in out, f"secret survived in {shape!r}: {secret!r} -> {out!r}"
    # A blank may follow. For a shell `keyword= word` is an empty value and another word.
    shape = f"{keyword}{sep} {secret}"
    assert secret not in redact(shape, shell=False)
    assert (secret in redact(shape)) == (sep == "=")


@given(
    nonce=st.integers(min_value=0, max_value=10**18),
    prefix=st.sampled_from(["htpasswd -nb user ", "wpa_passphrase ssid ", "curl -b sid="]),
    quote=st.sampled_from(["", "'", '"']),
    suffix=st.sampled_from(["; pwd", "|cat", "&&id", ">out", "\nprintf done", "$(id)"]),
)
def test_positional_password_keeps_the_following_command(
    nonce: int, prefix: str, quote: str, suffix: str
) -> None:
    value = _marker(nonce)
    command = prefix + quote + value + quote + suffix
    expected = prefix.removesuffix("sid=") + patterns.REDACTION_PLACEHOLDER + suffix
    assert redact(command) == expected
    assert redact(expected) == expected


# --- redact: never removes shell syntax (PATTERNS_VERSION 19 onward) ---------
#
# Commands built from secret prefixes, shell syntax, words and balanced quoted
# strings without syntax inside: every `;` `&` `|` `<` `>` `(` `)` backtick `$`
# newline and tab of the input must survive redaction, so a glued command, redirect
# or substitution can never vanish from the audit record or a signed challenge.

_SYNTAX = ";&|<>()`$\n\t"
_SHELL_BLOCKS = st.sampled_from(
    [
        "token=",
        "password: ",
        "pass=",
        "DB_PASS=",
        "--password ",
        "--token=",
        "-Password ",
        "Authorization:",
        "Authorization: Bearer ",
        "Proxy-Authorization: ",
        "Cookie: ",
        "AccountKey=",
        "?key=",
        "mysql -p",
        "sshpass -p ",
        "redis-cli -a ",
        "openssl -k ",
        "ssh-keygen -N ",
        "smbclient -U u%",
        "curl -u u:",
        "curl -b sid=",
        "htpasswd -nb alice ",
        "wpa_passphrase ssid ",
        "echo alice:",
        " | chpasswd",
        " | sudo -S id",
        "https://u:",
        "redis://:",
        "@h",
        "ConvertTo-SecureString ",
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
        "hvs.",
        ";",
        "&&",
        "&",
        "|",
        ">",
        "<",
        "$(",
        "(",
        ")",
        "`",
        "\n",
        "\t",
        "\\!",
        " ",
        "x",
        "abc123",
        "rm -rf /srv",
        "A" * 24,
        "=",
        "-",
        "/",
        "'a b'",
        '"a b"',
        "''",
    ]
)


@given(st.lists(_SHELL_BLOCKS, max_size=24).map("".join))
def test_redact_never_removes_shell_syntax(command: str) -> None:
    out = redact(command)
    kept = [c for c in out if c in _SYNTAX]
    given_ = [c for c in command if c in _SYNTAX]
    assert sorted(kept) == sorted(given_), f"{command!r} -> {out!r}"
    # The same holds for every argument a shell runs, through the audit path (R3).
    for field in SHELL_FIELDS:
        shown = redact_args({field: command}, max_len=100_000)[field]
        assert sorted(c for c in shown if c in _SYNTAX) == sorted(given_), (field, shown)


_KEYS = ["\x03", "\x08", "\x0c", "\x15", "\x17", "\x1b", "\x1c", "\x7f"]


@given(st.lists(_SHELL_BLOCKS | st.sampled_from([*_KEYS, "'", '"']), max_size=24).map("".join))
def test_redact_never_hides_a_key_or_the_command_after_it(typed: str) -> None:
    carriage = typed.replace("\n", "\r")
    for field in ("", "stdin", "data", "line"):
        shown = []
        for value in (typed, carriage):
            out = redact(value, field=field)
            assert [c for c in out if c in _KEYS] == [c for c in value if c in _KEYS], (
                field,
                value,
                out,
            )
            assert sum(out.count(key + "rm") for key in _KEYS) == sum(
                value.count(key + "rm") for key in _KEYS
            )
            shown.append(out)
        # Enter is interchangeable only when the field declares terminal input.
        # Unknown input may also be a script, where CR is an ordinary character.
        if field in ("data", "line"):
            assert shown[1] == shown[0].replace("\n", "\r"), (field, typed)


_OPENS = [
    "'",
    '"',
    "$'",
    "$(",
    "`",
    "(",
    ")",
    "# ",
    "\\",
    "cat <<E",
    "\nE",
    "\n",
    "ls ",
    "password=",
]
_TYPED = ["echo ", "'", '"', "--password ", "password: ", "Authorization:", "Cookie: ", "# ", " a"]


@given(
    st.lists(st.sampled_from(_OPENS), max_size=6).map("".join),
    st.sampled_from(_KEYS),
    st.lists(st.sampled_from(_TYPED), max_size=6).map("".join),
    st.sampled_from([";", "|", "\n", "\r", "`", "$("]),
    st.sampled_from(["", "'", '"']),
)
def test_a_command_behind_a_key_is_shown_whatever_was_open_before(
    before: str, key: str, typed: str, separator: str, after: str
) -> None:
    command = separator + "rm -rf /srv"
    if command in redact(typed + command + after):
        assert command in redact(before + key + typed + command + after)


_VALUE_PARTS = [
    "token:",
    "password=",
    "--password",
    "bearer",
    "Cookie:",
    "Authorization:",
    "'a b'",
    '"it\'s"',
    "''",
    '""',
    "$(id)",
    "`id`",
    "${y:-a b}",
    "\\ ",
    "\\\n",
    "a",
    "=",
    "[",
    "]",
]
_PARTS = st.lists(st.sampled_from(_VALUE_PARTS), max_size=4).map("".join)
_BEFORE_A_COMMAND = st.builds(
    "{}{}{}".format, st.sampled_from(["x", "TOKEN", "_a1"]), st.sampled_from(["=", "+="]), _PARTS
) | st.builds(
    "{}{}{}".format,
    st.sampled_from([">", ">>", "2>", "< ", "<<<", "&>", ">|"]),
    st.just("f"),
    _PARTS,
)


@given(
    st.lists(_BEFORE_A_COMMAND, min_size=1, max_size=3),
    st.sampled_from([" ", "  ", " \\\n"]),
    st.sampled_from(["command", "script", "data", ""]),
    st.integers(min_value=0, max_value=10**18),
)
def test_the_command_behind_assignments_and_redirects_is_shown(
    words: list[str], blank: str, field: str, nonce: int
) -> None:
    secret = _marker(nonce)
    command = f"rm -rf '/srv/a b' --token {secret}"
    shown = redact(blank.join([*words, command]), field=field)
    assert shown.endswith(f"{blank}rm -rf '/srv/a b' --token {patterns.REDACTION_PLACEHOLDER}")


_JSON_PARTS = [
    *_VALUE_PARTS,
    *"'\"\\,:{} \n",
    "token='",
    "-----BEGIN PRIVATE KEY-----",
    "http://u:p@",
]


@given(
    st.dictionaries(
        st.sampled_from(["PATH", "TOKEN", "A", "DB_PASSWORD", "COOKIE", "BASH_ENV"]),
        st.lists(st.sampled_from(_JSON_PARTS), max_size=5).map("".join),
    ),
    st.sampled_from([(",", ":"), (", ", ": "), (" , ", " : ")]),
)
def test_every_variable_of_env_json_is_shown(env: dict[str, str], separators: tuple) -> None:
    text = json.dumps(env, separators=separators)
    shown = redact_args({"env_json": text}, max_len=len(text) + 200)["env_json"]
    for name in env:
        assert f'"{name}"{separators[1]}' in shown, (text, shown)


# --- redact_args: structural properties -------------------------------------


@st.composite
def _scalar_or_str(draw) -> object:
    return draw(
        st.one_of(
            _PRINTABLE,
            st.integers(),
            st.booleans(),
            st.none(),
            st.floats(allow_nan=False, allow_infinity=False),
        )
    )


@given(
    st.dictionaries(
        keys=st.text(min_size=1, max_size=12),
        values=_scalar_or_str(),
        min_size=0,
        max_size=10,
    )
)
def test_redact_args_preserves_keyset(args: dict) -> None:
    out = redact_args(args)
    assert set(out.keys()) == set(args.keys())


@given(
    st.dictionaries(
        keys=st.text(min_size=1, max_size=12),
        values=_PRINTABLE,
        min_size=0,
        max_size=10,
    )
)
def test_redact_args_string_values_idempotent(args: dict[str, str]) -> None:
    once = redact_args(args)
    twice = redact_args(once)
    assert once == twice


# --- classify: total + bounded ---------------------------------------------


@given(
    tool=st.text(min_size=1, max_size=20),
    command=_TEXT,
)
def test_classify_never_raises(tool: str, command: str) -> None:
    tier = classify(tool, command)
    assert isinstance(tier, Tier)


@given(_TEXT)
def test_classify_tier3_escalates_regardless_of_command_prefix(prefix: str) -> None:
    # A Tier-3 substring anywhere in the command escalates, whatever precedes it.
    cmd = f"{prefix} rm -rf /"
    tier = classify("shell_exec", cmd)
    assert tier is Tier.IRREVERSIBLE, f"expected IRREVERSIBLE, got {tier} for cmd={cmd!r}"


@given(_TEXT)
def test_classify_random_text_is_at_most_reversible_for_shell_tools(text: str) -> None:
    # Text without a tier-2/3 keyword or privilege-escalation token must classify
    # as REVERSIBLE; for generated text that contains one, nothing is asserted.
    tier = classify("shell_exec", text)
    has_tier3 = bool(patterns.TIER3_PATTERN.search(text))
    has_tier2 = bool(patterns.TIER2_PATTERN.search(text))
    has_priv = bool(patterns.PRIV_ESC_PATTERN.search(text))
    if not (has_tier3 or has_tier2 or has_priv):
        assert tier is Tier.REVERSIBLE, (
            f"expected REVERSIBLE for tag-free shell_exec text, got {tier} for {text!r}"
        )


@given(_TEXT)
def test_classify_readonly_tools_stay_tier_zero(text: str) -> None:
    # Read-only tools are identified by name; command text does not influence the tier.
    for tool in ("server_info", "ssh_hosts", "ssh_check", "session_list", "audit_tail"):
        tier = classify(tool, text)
        assert tier is Tier.READ_ONLY, f"{tool} escaped tier 0 with command={text!r}"


@given(
    st.sampled_from(["open", "guarded", "readonly"]),
    st.sampled_from(["", "report ", "rep\\\nort ", "sh -c 'report' ", "systemctl restart "]),
    _TEXT,
)
def test_logical_deny_can_only_restrict(mode: str, prefix: str, value: str) -> None:
    raw = Policy(mode, deny="^session_send report", allow="^session_send systemctl")
    extra = Policy(
        mode, deny="^session_send report", allow="^session_send systemctl", deny_logical=True
    )
    before = raw.check("session_send", prefix + value, also=(value,))
    after = extra.check("session_send", prefix + value, also=(value,))
    assert before.allowed or not after.allowed
    assert (before.tier, before.basis) == (after.tier, after.basis)
    if before != after:
        assert not after.allowed and after.reason == "matched RELAY_SHELL_POLICY_DENY"
