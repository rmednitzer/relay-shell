"""Two-step confirmation broker for Tier-3 (irreversible) operations.

A plan -> authorize -> execute handshake (see
``docs/adr/0009-tier3-confirmation-broker.md``) in relay-shell's central
runner. **Opt-in and default-off**: the broker is constructed only when
``RELAY_SHELL_CONFIRM_TIER3`` is set; otherwise :meth:`Relay.run` never
consults it and the audit record is unchanged.

The flow, when enabled (every step lands on the normal audit stream):

1. **plan** - a Tier-3 tool call with no armed confirmation returns a
   single-use token bound to ``sha256(tool \\0 op_key)`` with a TTL;
   ``work()`` does *not* run.
2. **arm** - ``operation_confirm(token)`` marks that token armed.
3. **execute** - re-issuing the *exact* same call finds the armed token,
   burns it (single-use), and proceeds to ``work()``.

A token is also bound to the authenticated client that planned it (``client_id``,
empty when no OAuth identity exists): another client can neither arm it nor consume it,
so a second client issuing the identical call inside the TTL is challenged afresh
instead of riding the first client's confirmation (A14-C10b). Each client holds at
most a bounded share of the store, so one client cannot fill it and leave another
client's new token evicted at birth; a token that cannot be kept is refused
(:class:`TooManyPending`), never handed out dead.

The binding is the operation's hash: the tool name plus a caller-supplied
``op_key`` identifying the *exact* call. The runner builds that key from the
command/content (the policy text) **and** the full audited argument set, so it
covers the target (host, cwd, session id, host list) as well as the command,
plus the content hashes of the local files the command runs or reads (ADR 0020,
:mod:`relay_shell.binding`). A token armed for one target cannot be consumed
against another (no confused-deputy replay). The gate lives only in the central runner, like the
deny list and tier classifier, so it covers every Tier-3-capable tool without
per-wrapper plumbing.

Operator approval (ADR 0015, opt-in): constructed with a ``verifier``, the broker
keeps the challenge line it issued with each token, :meth:`arm` refuses, and only
:meth:`arm_signed` with an SSH signature over that exact line arms the token. The
binding, single use, TTL and client checks are unchanged.

This is a *safeguard on top of* the tier/mode policy, never a replacement: the
deny list and mode checks still run first, and the retried call is
re-classified and re-admitted from scratch. Enabling it adds friction to
irreversible operations so a model persuaded in a single turn cannot fire one
without a distinct second step.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from .util import sha256_hex

__all__ = ["Challenge", "ConfirmationBroker", "TooManyPending"]

# Bounds the pending-token store against a client that keeps triggering plans.
# Far above real interactive use; the sweep drops expired entries first, then
# un-armed ones soonest-to-expire first.
_MAX_PENDING = 256
# Bounds what one client (one verified identity; every unauthenticated caller shares
# the empty one) holds, so one client cannot fill the store and leave every other
# client's new plan evicted at birth. A client's next plan past the bound replaces
# its own oldest un-armed token.
_MAX_PENDING_PER_CLIENT = 64


class TooManyPending(Exception):
    """A new token cannot be kept: the planner's share, or the store, is all armed."""


def _op_hash(tool: str, op_key: str) -> str:
    """Stable identity of an operation.

    The tool name plus the caller-supplied ``op_key`` (the runner builds this
    from the command/content plus the full audited argument set, so it fixes
    the operation's target as well as its command), NUL-joined so
    ``(tool, key)`` cannot collide with ``(tool + key, "")``. Two calls confirm
    the *same* operation iff this value matches.
    """
    return sha256_hex(f"{tool}\x00{op_key}")


@dataclass(frozen=True)
class Challenge:
    """The result of :meth:`ConfirmationBroker.plan`."""

    token: str
    ttl: int
    text: str = ""  # the line to sign, when operator approval is on


@dataclass
class _Entry:
    op_hash: str
    expires_at: float  # monotonic-clock deadline
    client_id: str = ""  # authenticated client that planned it ("" = no identity)
    armed: bool = False
    challenge: str = ""  # the line an approval must sign (operator approval only)
    # (sha256 of the signature, principal) once a signature verified over `challenge`,
    # so the arm step that follows the check does not verify the same bytes again.
    approved: tuple[str, str] | None = None


class ConfirmationBroker:
    """In-memory, single-use, TTL-bounded confirmation tokens.

    Thread-safe: a :class:`threading.Lock` guards the store. Every caller runs on
    the event loop except signature verification, which the server runs in a
    worker thread (ADR 0015). State is process-local and ephemeral by
    design: a restart drops all pending tokens (fail-safe: the call re-plans),
    so nothing persists and nothing replays across restarts.
    """

    def __init__(
        self,
        ttl: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        max_pending: int = _MAX_PENDING,
        max_per_client: int = _MAX_PENDING_PER_CLIENT,
        verifier: Callable[[str, str], str | None] | None = None,
    ) -> None:
        self._ttl = max(1, int(ttl))
        # `verifier(challenge, signature)` returns the approving principal or None.
        # When set, only a signed approval arms a token (ADR 0015).
        self._verifier = verifier
        self._clock = clock
        self._max_pending = max(1, max_pending)
        self._max_per_client = max(1, min(max_per_client, self._max_pending))
        self._lock = threading.Lock()
        self._by_token: dict[str, _Entry] = {}

    @property
    def ttl(self) -> int:
        return self._ttl

    @property
    def requires_signature(self) -> bool:
        """True when tokens can be armed only by :meth:`arm_signed`."""
        return self._verifier is not None

    def _sweep(self, now: float) -> None:
        """Drop expired tokens, then hard-bound the store. Caller holds lock."""
        expired = [tok for tok, e in self._by_token.items() if e.expires_at <= now]
        for tok in expired:
            del self._by_token[tok]
        if len(self._by_token) > self._max_pending:
            overflow = len(self._by_token) - self._max_pending
            # Evict un-armed (merely planned) tokens first, soonest-expiring first: an
            # armed token is one the operator already confirmed, and a flood of
            # un-armed plans must not push it out before the re-issued call.
            for tok, _ in sorted(
                self._by_token.items(), key=lambda kv: (kv[1].armed, kv[1].expires_at)
            )[:overflow]:
                del self._by_token[tok]

    def plan(
        self,
        tool: str,
        op_key: str,
        client_id: str = "",
        describe: Callable[[str, str], str] | None = None,
    ) -> Challenge:
        """Mint a fresh single-use token for ``(tool, op_key)`` owned by ``client_id``.

        Each call issues a new token; a prior un-armed token for the same
        operation is left to expire on its own (the sweep reclaims it). The
        token is unguessable (128 bits) and only useful within its TTL and
        only for this exact operation. With operator approval on,
        ``describe(token, op_hash)`` renders the line the approver signs; it is
        stored with the token and returned as :attr:`Challenge.text`.

        A client holds at most ``max_per_client`` live tokens: past that, its own
        oldest un-armed token makes room. Raises :class:`TooManyPending`, and
        changes nothing, when the new token could not be kept: every token the
        client holds is armed, or the store is full of armed tokens. A token that
        would be evicted at birth is never handed out.
        """
        now = self._clock()
        token = secrets.token_urlsafe(16)
        op_hash = _op_hash(tool, op_key)
        text = describe(token, op_hash) if (describe and self._verifier) else ""
        with self._lock:
            self._sweep(now)
            own = [(tok, e) for tok, e in self._by_token.items() if e.client_id == client_id]
            excess = len(own) + 1 - self._max_per_client
            victims: list[str] = []
            if excess > 0:
                unarmed = sorted(
                    (kv for kv in own if not kv[1].armed), key=lambda kv: kv[1].expires_at
                )
                if len(unarmed) < excess:
                    raise TooManyPending(
                        f"{len(own)} confirmations pending for this client, all armed"
                    )
                victims = [tok for tok, _ in unarmed[:excess]]
            # The store-wide bound evicts un-armed tokens first; if, after this
            # client's own evictions, it would have to evict the new one, refuse.
            overflow = len(self._by_token) - len(victims) + 1 - self._max_pending
            if overflow > 0:
                spare = sum(
                    1 for tok, e in self._by_token.items() if not e.armed and tok not in victims
                )
                if spare < overflow:
                    raise TooManyPending(f"{len(self._by_token)} confirmations pending, all armed")
            for tok in victims:
                del self._by_token[tok]
            self._by_token[token] = _Entry(
                op_hash=op_hash,
                expires_at=now + self._ttl,
                client_id=client_id,
                challenge=text,
            )
            self._sweep(now)  # re-bound after the insert
            if token not in self._by_token:  # pragma: no cover - excluded by the checks above
                raise TooManyPending("the new confirmation could not be kept")
        return Challenge(token=token, ttl=self._ttl, text=text)

    def arm(self, token: str, client_id: str = "") -> bool:
        """Arm a pending token (the ``operation_confirm`` step).

        Returns ``True`` if the token exists, is unexpired and was planned by
        ``client_id`` (arming an already-armed token is idempotent), ``False`` for an
        unknown, expired or foreign token (indistinguishable, so another client learns
        nothing about a token it did not plan). Arming authorizes nothing on its own: the
        retried call is still re-classified and re-admitted by the policy layer before
        :meth:`consume` releases it. With operator approval on this always
        returns ``False``: only :meth:`arm_signed` arms a token.
        """
        if self._verifier is not None:
            return False
        now = self._clock()
        with self._lock:
            self._sweep(now)
            entry = self._by_token.get(token)
            if entry is None or entry.client_id != client_id:
                return False
            entry.armed = True
            return True

    def check_signature(self, token: str, client_id: str, signature: str) -> str | None:
        """The principal whose signature approves this pending token, else ``None``.

        Read-only: verifies without arming, so the caller can audit the approver
        before the arm step runs. ``None`` for an unknown, expired or foreign
        token, a missing verifier, or a signature that does not verify over the
        challenge issued with this token.

        A verified signature is remembered on the entry (its SHA-256 and the
        principal), so :meth:`arm_signed` with the same signature arms without
        verifying again. The server runs this in a worker thread: verification
        is CPU work on caller-supplied bytes.
        """
        if self._verifier is None or not signature:
            return None
        now = self._clock()
        with self._lock:
            self._sweep(now)
            entry = self._by_token.get(token)
            if entry is None or entry.client_id != client_id or not entry.challenge:
                return None
            challenge = entry.challenge
        # Verify outside the lock: it is CPU work on caller-supplied bytes.
        principal = self._verifier(challenge, signature)
        if principal is not None:
            with self._lock:
                # Only the entry the signature was verified for; never a later one.
                if self._by_token.get(token) is entry:
                    entry.approved = (sha256_hex(signature), principal)
        return principal

    def arm_signed(self, token: str, client_id: str, signature: str) -> str | None:
        """Arm a pending token with an operator's signature; returns the approver.

        The signature must verify over the exact challenge issued with this
        token (which names the tool, the redacted arguments, the operation hash
        and the expiry). Unknown, expired and foreign tokens are refused exactly
        as in :meth:`arm`. When :meth:`check_signature` already verified this
        exact signature for this entry, the entry is armed under the lock after
        re-checking that it is still live and the client's, without verifying
        again; otherwise the signature is verified first and the entry re-checked
        afterwards, so a token that expired or was consumed meanwhile is not armed.
        """
        if self._verifier is None or not signature:
            return None
        digest = sha256_hex(signature)
        now = self._clock()
        with self._lock:
            self._sweep(now)
            entry = self._by_token.get(token)
            if entry is None or entry.client_id != client_id:
                return None
            if entry.approved is not None and entry.approved[0] == digest:
                entry.armed = True
                return entry.approved[1]
        principal = self.check_signature(token, client_id, signature)
        if principal is None:
            return None
        now = self._clock()
        with self._lock:
            self._sweep(now)
            entry = self._by_token.get(token)
            if entry is None or entry.client_id != client_id:
                return None
            entry.armed = True
            return principal

    def consume(self, tool: str, op_key: str, client_id: str = "") -> bool:
        """Burn an armed token matching ``(tool, op_key)`` that ``client_id`` planned.

        Returns ``True`` iff an unexpired *armed* token for this exact
        operation and client existed; single-use, so the token is removed on success. A
        pending-but-not-armed token does not satisfy this (the caller falls
        through to :meth:`plan` and re-challenges).
        """
        now = self._clock()
        target = _op_hash(tool, op_key)
        with self._lock:
            self._sweep(now)
            match = next(
                (
                    tok
                    for tok, e in self._by_token.items()
                    if e.armed and e.op_hash == target and e.client_id == client_id
                ),
                None,
            )
            if match is None:
                return False
            del self._by_token[match]
            return True

    def pending(self) -> int:
        """Live (unexpired) token count - surfaced in ``server_info``."""
        now = self._clock()
        with self._lock:
            self._sweep(now)
            return len(self._by_token)
