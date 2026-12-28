"""Shared fixtures. Nothing here touches the network or real credentials."""

from __future__ import annotations

import functools
import logging
import signal
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from relay_shell.audit import AuditLogger
from relay_shell.auth import oauth
from relay_shell.config import Settings

# The default audit and OAuth state locations of a real deployment. A test that
# builds a component from `Settings()` defaults would otherwise append to a real
# audit log (and its hash chain) or rewrite real OAuth state on a host where the
# suite runs with write access to them.
PRODUCTION_ROOTS: tuple[Path, ...] = (
    Path(Settings.model_fields["audit_path"].default).parent,
    Path(Settings.model_fields["auth_state_dir"].default).parent,
)


def refuse_production_path(path: str | Path, what: str) -> None:
    """Fail the test that points ``what`` under a production root.

    A path that cannot be resolved (tests feed invalid paths and an unavailable
    home on purpose) is not under a production root, and the component's own
    error handling stays under test, so it passes through.
    """
    try:
        resolved = Path(path).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return
    for root in PRODUCTION_ROOTS:
        if resolved == root or root in resolved.parents:
            raise RuntimeError(
                f"test {what} {resolved} is under the production path {root}; "
                "use tmp_path (the `settings` fixture does)"
            )


@pytest.fixture(autouse=True, scope="session")
def _no_production_paths() -> Iterator[None]:
    """Guard the constructors that write the audit log and the OAuth state."""
    audit_init = AuditLogger.__init__
    store_init = oauth._Store.__init__

    @functools.wraps(audit_init)
    def guarded_audit(self: AuditLogger, path: str, *args: Any, **kwargs: Any) -> None:
        refuse_production_path(path, "audit log")
        audit_init(self, path, *args, **kwargs)

    @functools.wraps(store_init)
    def guarded_store(self: Any, path: Path) -> None:
        refuse_production_path(path, "OAuth state")
        store_init(self, path)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(AuditLogger, "__init__", guarded_audit)
        mp.setattr(oauth._Store, "__init__", guarded_store)
        yield


@pytest.fixture(autouse=True)
def _restore_cli_process_state() -> Iterator[None]:
    """Keep in-process main() calls from changing how later tests log or exit."""
    root = logging.getLogger()
    handlers, level = root.handlers.copy(), root.level
    on_term = signal.getsignal(signal.SIGTERM)
    yield
    # main() replaces all handlers with one pointing at the captured stderr.
    # After capture ends the stream is closed. Restore the original objects.
    if root.handlers != handlers:
        for handler in root.handlers.copy():
            root.removeHandler(handler)
        for handler in handlers:
            root.addHandler(handler)
    if root.level != level:
        root.setLevel(level)
    if on_term is not None and signal.getsignal(signal.SIGTERM) != on_term:
        signal.signal(signal.SIGTERM, on_term)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_connect_timeout=5,
        ssh_keepalive=0,
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
    )


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for key in list(__import__("os").environ):
        if key.startswith("RELAY_SHELL_"):
            monkeypatch.delenv(key, raising=False)
    yield
