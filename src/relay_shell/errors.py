"""Error types and a uniform error-string formatter.

Tools never raise into the MCP transport; every failure becomes a bounded,
auditable string. These helpers make that consistent.
"""

from __future__ import annotations

__all__ = ["ForwardError", "OutcomeUnknownError", "RelayError", "SessionError", "fmt_exc"]


class RelayError(Exception):
    """Base class for expected, operator-facing errors."""


class SessionError(RelayError):
    """Raised when a session id is unknown or a session operation fails."""


class ForwardError(RelayError):
    """Raised when an SSH port-forward operation fails or hits its cap."""


class OutcomeUnknownError(RelayError):
    """Raised when a command or transfer may have taken effect but its result was lost.

    The SSH connection or channel failed after the command could have been sent, so the
    command may not have started, may still be running, or may have finished.
    A transfer can leave a partial copy at either destination (ADR 0018).
    """


def fmt_exc(exc: BaseException) -> str:
    """Render an exception as a single bounded line for tool output."""
    msg = str(exc).strip() or exc.__class__.__name__
    return f"[ERROR: {exc.__class__.__name__}: {msg}]"
