"""Exercise the normal release-to-SBOM handoff and retained output contract."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "rehearse_release", ROOT / "scripts/rehearse_release.py"
)
assert SPEC is not None and SPEC.loader is not None
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


@pytest.mark.parametrize(("profiles", "locked"), [(False, False), (False, True), (True, True)])
def test_actual_runtime_install_uses_supplied_build_and_staged_helper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profiles: bool, locked: bool
) -> None:
    checkout, tooling = tmp_path / "source", tmp_path / "tooling"
    (checkout / "dist").mkdir(parents=True)
    tooling.mkdir()
    for name in ("fixture.whl", "fixture.tar.gz"):
        (checkout / "dist" / name).write_bytes(b"synthetic distribution")
    (checkout / "requirements").mkdir()
    if locked:
        (checkout / "requirements/runtime-py3.14.txt").write_text("# fixture\n")
    if profiles:
        (checkout / "scripts").mkdir()
        (checkout / "scripts/sbom_profiles.py").write_text("# reviewed helper fixture\n")
    (checkout / ".github/workflows").mkdir(parents=True)
    (checkout / ".github/workflows/sbom.yml").write_bytes(
        (ROOT / ".github/workflows/sbom.yml").read_bytes()
    )
    tools = tmp_path / "bin"
    tools.mkdir()
    python = tools / "python"
    python.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        "with open(os.environ['COMMANDS'], 'a') as log:\n"
        " log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "if sys.argv[1:3] == ['-m', 'venv']:\n"
        " p=pathlib.Path(sys.argv[3])/'bin/python'; p.parent.mkdir(parents=True)\n"
        " p.write_bytes(pathlib.Path(__file__).read_bytes()); p.chmod(0o755)\n"
    )
    python.chmod(0o755)
    commands = tmp_path / "commands.jsonl"
    env = {
        **os.environ,
        "PATH": str(tools) + os.pathsep + os.environ["PATH"],
        "RUNNER_TEMP": str(tooling),
        "COMMANDS": str(commands),
    }
    env.pop("DISTRIBUTIONS_ARTIFACT", None)
    actual_step = driver.workflow_step

    def step(workflow: str, job: str, name: str, cwd: Path, supplied: dict[str, str]) -> None:
        if name == "Generate CycloneDX SBOM":
            assert supplied["DISTRIBUTIONS_ARTIFACT"]
            assert (tooling / "sbom_profiles.py").is_file() is profiles
            return  # Actual generation is qualified with the locked tool separately.
        actual_step(workflow, job, name, cwd, supplied)

    monkeypatch.setattr(driver, "workflow_step", step)
    assert driver.prepare_sbom(checkout, tooling, env) is locked
    calls = [json.loads(line) for line in commands.read_text().splitlines()]
    assert not (checkout / ".sbom-builder").exists()
    assert not any("build" in call for call in calls)
    assert any(".sbom-dist/fixture.whl" in call for call in calls) is locked
    if not locked:
        assert ["-m", "pip", "install", "-c", "requirements.txt", "."] in calls
    assert (checkout / ".sbom-dist/fixture.whl").read_bytes() == b"synthetic distribution"


@pytest.mark.parametrize("profiles", [False, True])
def test_output_manifest_refuses_missing_or_extra_assets(tmp_path: Path, profiles: bool) -> None:
    if profiles:
        (tmp_path / "scripts").mkdir()
        (tmp_path / "scripts/sbom_profiles.py").write_text("# fixture\n")
    suffixes = ["cdx.json", "cdx.xml"]
    if profiles:
        suffixes += [
            "wheel.cdx.json",
            "wheel.cdx.xml",
            "source.cdx.json",
            "source.cdx.xml",
            "wheel.files.json",
            "source.files.json",
            "sbom-receipt.json",
        ]
    paths = [tmp_path / f"relay-shell-v0.8.0.{suffix}" for suffix in suffixes]
    for path in paths:
        path.write_text("fixture")
    assert set(driver.sbom_files(tmp_path, "0.8.0")) == set(paths)
    paths[-1].unlink()
    with pytest.raises(ValueError, match="output set"):
        driver.sbom_files(tmp_path, "0.8.0")
    paths[-1].write_text("fixture")
    (tmp_path / "relay-shell-v0.8.0.extra").write_text("unexplained")
    with pytest.raises(ValueError, match="output set"):
        driver.sbom_files(tmp_path, "0.8.0")
