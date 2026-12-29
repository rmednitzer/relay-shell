"""Regression coverage for the cross-workflow security merge gate."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_security_checks_are_required_by_the_aggregate() -> None:
    text = (ROOT / ".github/workflows/ci-gate.yml").read_text()
    block = re.search(r"REQUIRED_CHECKS: \|-\n((?:        [^\n]*\n)+)", text)
    assert block is not None
    required = {line.strip() for line in block[1].splitlines()}
    assert {
        "Build documentation",
        "gitleaks (secret scan)",
        "pip-audit (CVE scan)",
        "dependency-review",
        "Analyze (python) (python)",
    } <= required


def _aggregate_checks() -> set[str]:
    text = (ROOT / ".github/workflows/ci-gate.yml").read_text()
    block = re.search(r"REQUIRED_CHECKS: \|-\n((?:        [^\n]*\n)+)", text)
    assert block is not None
    return {line.strip() for line in block[1].splitlines()}


def _runbook_ruleset_checks() -> str:
    text = (ROOT / "docs/runbook.md").read_text()
    start = text.index("### Release CodeQL disposition and merge enforcement")
    end = text.index("\n### ", start + 1)
    return " ".join(text[start:end].split())


def test_aggregate_and_ruleset_differences_are_the_documented_ones() -> None:
    """DC-2: the runbook states exactly how the aggregate differs from the ruleset."""
    required = _aggregate_checks()
    section = _runbook_ruleset_checks()
    # The ruleset's direct list as recorded in the runbook.
    assert (
        "directly requires the two qualified Python checks, gitleaks, pip-audit, "
        "dependency review, both CodeQL jobs, the `CodeQL` results check and "
        "release-rehearsal alongside ci-success"
    ) in section
    ruleset = {
        "check (py3.12)",
        "check (py3.14)",
        "gitleaks (secret scan)",
        "pip-audit (CVE scan)",
        "dependency-review",
        "Analyze (python) (python)",
        "Analyze (actions)",
        "release-rehearsal",
        "CodeQL",
    }
    assert required - ruleset == {"Build documentation"}
    assert ruleset - required == {"release-rehearsal", "CodeQL"}
    assert "`Build documentation`, which the ruleset requires only through ci-success" in section
    assert (
        "it omits `release-rehearsal` and `CodeQL`, which the ruleset requires directly" in section
    )
    assert "GitHub Actions app (15368)" in section
    assert "CodeQL app (57789)" in section
    assert "A failing CodeQL result now blocks a merge" in section


def test_historical_branch_protection_row_points_at_the_current_observation() -> None:
    """DC-1: the 2026-06-12 F-G2 row must not read as the current required-check set."""
    row = next(
        line
        for line in (ROOT / "docs/runbook.md").read_text().splitlines()
        if line.startswith("| F-G2 |")
    )
    assert "*Historical row*" in row
    assert "#release-codeql-disposition-and-merge-enforcement" in row
    assert "not visible in-tree" not in row
