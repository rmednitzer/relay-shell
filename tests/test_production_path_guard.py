"""The suite refuses to write a deployment's audit log or OAuth state.

`conftest.py` wraps the constructors that open them; these tests pin that guard
so a later fixture change cannot silently drop it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from relay_shell.audit import AuditLogger
from relay_shell.auth.oauth import FileOAuthProvider
from relay_shell.config import Settings


def test_default_audit_path_is_refused() -> None:
    with pytest.raises(RuntimeError, match="production path"):
        AuditLogger(Settings().audit_path)


def test_default_oauth_state_is_refused() -> None:
    with pytest.raises(RuntimeError, match="production path"):
        FileOAuthProvider(
            Settings().auth_state_dir,
            single_client=True,
            access_ttl=60,
            refresh_ttl=60,
            code_ttl=60,
        )


def test_tmp_paths_are_allowed(tmp_path: Path) -> None:
    AuditLogger(str(tmp_path / "audit.jsonl")).record(
        tool="t", args={}, output="", exit_code=0, tier=0
    )
    assert (tmp_path / "audit.jsonl").exists()
