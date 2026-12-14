"""Per-call failure flag behind the MCP ``isError`` field of a tool result (ADR 0016).

Tool results stay the bounded strings documented in ``docs/tools.md``. A result
that says the call did not do what was asked (refused by policy, waiting for a
confirmation, failed, or timed out) also carries ``isError: true`` at the
protocol level, so a client can tell it apart from a completed call without
parsing the text. The text itself is unchanged.

The server's ``call_tool`` opens one :class:`CallOutcome` per call and the
audited runner marks it. The flag lives in a mutable object behind a
``ContextVar``: a tool that hands work to a child task still marks the object
its call opened, and concurrent calls never see each other's flag.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

__all__ = ["FAILED_PREFIXES", "CallOutcome", "mark_failed", "track"]

# Result prefixes the documented contract gives a call that ran but did not
# complete: a contained failure or a timeout. Denials and confirmation requests
# are marked by the runner where it builds them, not by prefix.
FAILED_PREFIXES: tuple[str, ...] = ("[ERROR: ", "[TIMEOUT after ")


class CallOutcome:
    """Whether the tool call this object was opened for failed."""

    __slots__ = ("failed",)

    def __init__(self) -> None:
        self.failed = False


_CURRENT: ContextVar[CallOutcome | None] = ContextVar("relay_shell_call_outcome", default=None)


@contextmanager
def track() -> Iterator[CallOutcome]:
    """Open the outcome of one tool call for the duration of the ``with`` block."""
    outcome = CallOutcome()
    token = _CURRENT.set(outcome)
    try:
        yield outcome
    finally:
        _CURRENT.reset(token)


def mark_failed() -> None:
    """Mark the current call failed. A no-op outside a tracked call."""
    outcome = _CURRENT.get()
    if outcome is not None:
        outcome.failed = True
