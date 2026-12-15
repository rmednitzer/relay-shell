"""DC-3: CODEOWNERS mirrors the security-sensitive surfaces listed in runbook §3.3."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _owned_patterns() -> list[str]:
    lines = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8").splitlines()
    return [line.split()[0] for line in lines if line.strip() and not line.startswith("#")]


def _covered(path: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        if pattern == "*":
            continue  # the default owner covers everything; it is not a specific rule
        anchored = pattern.lstrip("/")
        if anchored.endswith("/") and path.startswith(anchored):
            return True
        if path == anchored:
            return True
    return False


def _section_3_3_paths() -> set[str]:
    text = (ROOT / "docs" / "runbook.md").read_text(encoding="utf-8")
    start = text.index("### 3.3 Security-sensitive diffs")
    end = text.index("In Claude Code, the bundled", start)
    paths: set[str] = set()
    for token in re.findall(r"`([^`]+)`", text[start:end]):
        if re.fullmatch(r"[a-z_]+(?:/[a-z_]+)?\.py", token):
            paths.add(f"src/relay_shell/{token}")
        elif token.startswith(("deploy/", ".github/", "requirements")):
            # A glob stands for every tracked file it matches.
            matches = {p.relative_to(ROOT).as_posix() for p in ROOT.glob(token) if p.is_file()}
            assert matches, f"runbook §3.3 names {token}, which matches no file"
            paths |= matches
    return paths


def test_every_runbook_security_surface_has_a_specific_codeowners_rule() -> None:
    patterns = _owned_patterns()
    paths = _section_3_3_paths()
    assert {"src/relay_shell/binding.py", "src/relay_shell/approval.py"} <= paths
    missing = sorted(p for p in paths if not _covered(p, patterns))
    assert missing == []
    for path in paths:
        assert (ROOT / path).is_file(), f"runbook §3.3 names {path}, which does not exist"
