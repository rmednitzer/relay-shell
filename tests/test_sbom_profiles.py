"""Artifact and normal-workflow checks for A24-D15's delivery profiles."""

from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from types import ModuleType
from xml.etree import ElementTree as ET

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/sbom.yml").read_text())
TAG = "v0.8.1"
CREATED = "2026-12-29T00:00:00Z"


@pytest.fixture(scope="module")
def profiles() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "sbom_profiles", ROOT / "scripts/sbom_profiles.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def metadata() -> bytes:
    return b"""Metadata-Version: 2.5
Name: relay-shell
Version: 0.8.1
License-Expression: Apache-2.0
License-File: LICENSE
License-File: NOTICE
Requires-Python: >=3.12
Requires-Dist: anyio>=4,<5
Requires-Dist: pytest>=8; extra == 'dev'

Synthetic package fixture.
"""


def wheel(path: Path, *, bad_code: bool = False, notice: bool = True) -> Path:
    path = path / "relay_shell-0.8.1-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "relay_shell/main.py", b"# SPDX-License-Identifier: MIT\n" if bad_code else b"pass\n"
        )
        archive.writestr("relay_shell-0.8.1.dist-info/METADATA", metadata())
        archive.writestr(
            "relay_shell-0.8.1.dist-info/licenses/LICENSE", (ROOT / "LICENSE").read_bytes()
        )
        if notice:
            archive.writestr(
                "relay_shell-0.8.1.dist-info/licenses/NOTICE", (ROOT / "NOTICE").read_bytes()
            )
    return path


def source(path: Path, *, mit_notice: bool = True) -> Path:
    path = path / "relay_shell-0.8.1.tar.gz"
    files = {
        "PKG-INFO": metadata(),
        "main.py": b"pass\n",
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "NOTICE": (ROOT / "NOTICE").read_bytes(),
        "docs/.overrides/partials/source.html": (
            ROOT / "docs/.overrides/partials/source.html"
        ).read_bytes(),
    }
    if mit_notice:
        files["docs/.overrides/LICENSE"] = (ROOT / "docs/.overrides/LICENSE").read_bytes()
    with tarfile.open(path, "w:gz") as archive:
        for name, body in files.items():
            info = tarfile.TarInfo("relay_shell-0.8.1/" + name)
            info.size, info.mtime, info.mode = len(body), 1580601600, 0o644
            archive.addfile(info, io.BytesIO(body))
    return path


def build(profiles: ModuleType, path: Path) -> tuple[dict, list]:
    packages = {
        "anyio": {
            "Name": ["anyio"],
            "Version": ["4.16.0"],
            "Author-email": ["Synthetic Maintainer <maintainer@example.org>"],
        }
    }
    return profiles.delivery(path, TAG, CREATED, packages, "3.14.10", {"anyio": "4.16.0"}, "1.33.0")


@pytest.mark.parametrize("kind", ["wheel", "source"])
def test_delivery_covers_code_not_just_executable_mode_bits(
    tmp_path: Path, profiles: ModuleType, kind: str
) -> None:
    data, census = build(profiles, wheel(tmp_path) if kind == "wheel" else source(tmp_path))
    root = data["metadata"]["component"]
    assert len(root["components"]) == sum(row["code_component"] for row in census)
    assert any(c["name"] == "main.py" for c in root["components"])
    assert all(c["version"] for c in root["components"])
    assert root["hashes"][0]["alg"] == "SHA-512"
    assert data["metadata"]["timestamp"] == CREATED
    assert data["compositions"][0] == {"aggregate": "complete", "assemblies": [root["bom-ref"]]}
    assert data["compositions"][1]["aggregate"] == "unknown"
    assert len(data["dependencies"]) == 1  # missing evidence is never an empty external leaf
    assert {c["name"] for c in data["components"]} == (
        {"anyio", "CPython"} if kind == "wheel" else {"anyio", "CPython", "hatchling"}
    )
    assert root["licenses"][0]["expression"] == (
        "Apache-2.0" if kind == "wheel" else "Apache-2.0 AND MIT"
    )


@pytest.mark.parametrize("case", ["missing-notice", "wrong-license", "missing-MIT"])
def test_delivery_refuses_unreviewed_or_missing_license_evidence(
    tmp_path: Path, profiles: ModuleType, case: str
) -> None:
    path = (
        source(tmp_path, mit_notice=False)
        if case == "missing-MIT"
        else wheel(tmp_path, notice=case != "missing-notice", bad_code=case == "wrong-license")
    )
    with pytest.raises(ValueError, match=r"license|notice"):
        build(profiles, path)


@pytest.mark.parametrize("case", ["traversal", "duplicate", "symlink", "oversized", "nested"])
def test_archive_refuses_unsafe_or_unreviewed_members(
    tmp_path: Path, profiles: ModuleType, case: str
) -> None:
    path = tmp_path / "synthetic.whl"
    with zipfile.ZipFile(path, "w") as archive:
        if case == "symlink":
            info = zipfile.ZipInfo("link")
            info.external_attr = 0o120777 << 16
            archive.writestr(info, b"/outside")
        elif case == "duplicate":
            archive.writestr("duplicate", b"a")
            with pytest.warns(UserWarning, match="Duplicate name"):
                archive.writestr("duplicate", b"b")
        else:
            archive.writestr(
                "../outside" if case == "traversal" else "member",
                b"PK\x03\x04" if case == "nested" else b"synthetic",
            )
    if case == "oversized":
        old = profiles.MAX_MEMBER
        profiles.MAX_MEMBER = 2
    try:
        with pytest.raises(ValueError):
            profiles.archive_members(path)
    finally:
        if case == "oversized":
            profiles.MAX_MEMBER = old


@pytest.mark.parametrize("field", ["dependency", "composition", "duplicate"])
def test_content_check_rejects_bad_graph_even_if_schema_accepts_it(
    tmp_path: Path, profiles: ModuleType, field: str
) -> None:
    data, _ = build(profiles, wheel(tmp_path))
    if field == "dependency":
        data["dependencies"][0]["dependsOn"].append("urn:synthetic:missing")
    elif field == "composition":
        data["compositions"][0]["assemblies"].append("urn:synthetic:missing")
    else:
        data["components"].append(copy.deepcopy(data["components"][0]))
    with pytest.raises(ValueError):
        profiles.validate_graph(data)


def test_missing_creator_or_duplicate_json_is_not_filled_in(
    profiles: ModuleType, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="creator"):
        profiles.creator({"Name": ["synthetic"]})
    path = tmp_path / "duplicate.json"
    path.write_text('{"identity": "one", "identity": "two"}')
    with pytest.raises(ValueError, match="duplicate"):
        profiles.read_json(path)


def test_release_uses_exact_artifacts_and_waits_for_sbom_before_publishing() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    assert "sbom" in workflow["jobs"]["publish"]["needs"]
    assert (
        workflow["jobs"]["sbom"]["with"]["distributions-artifact"]
        == "dist-${{ needs.verify.outputs.version }}"
    )
    download = next(
        s
        for s in WORKFLOW["jobs"]["sbom"]["steps"]
        if s.get("name") == "Download the verified release distributions"
    )
    assert download["with"]["path"] == ".sbom-dist/"
    assert WORKFLOW["jobs"]["sbom"]["permissions"] == {"contents": "read"}


@pytest.mark.parametrize("case", ["profiles", "legacy", "existing"])
def test_release_asset_selection_and_existing_release_are_bounded(
    tmp_path: Path, case: str
) -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    command = next(
        s["run"]
        for s in workflow["jobs"]["github-release"]["steps"]
        if s.get("name") == "Publish immutable release with SBOM assets atomically"
    )
    fake = tmp_path / "gh"
    fake.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "if sys.argv[1:3] == ['release', 'view']:\n"
        "    sys.exit(0 if os.environ['EXISTING'] == 'yes' else 1)\n"
        "Path('create.json').write_text(json.dumps(sys.argv[1:]))\n"
    )
    fake.chmod(0o755)
    (tmp_path / "sbom").mkdir()
    if case == "profiles":
        (tmp_path / "sbom/relay-shell-v0.8.0.sbom-receipt.json").write_text("{}")
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", command],
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
            "EXISTING": "yes" if case == "existing" else "no",
            "TAG_NAME": "v0.8.0",
            "REPO": "example/relay-shell",
        },
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    if case == "existing":
        assert not (tmp_path / "create.json").exists()
    else:
        args = json.loads((tmp_path / "create.json").read_text())
        assets = [a for a in args if a.startswith("sbom/")]
        assert len(assets) == (9 if case == "profiles" else 2)
        assert len(set(assets)) == len(assets)
        assert all(a.startswith("sbom/relay-shell-v0.8.0.") for a in assets)


def test_normal_generate_step_with_locked_tool(tmp_path: Path) -> None:
    tool, runtime, distributions = (
        os.environ.get(k)
        for k in ("RELAY_SBOM_TOOL_PYTHON", "RELAY_SBOM_RUNTIME_PYTHON", "RELAY_SBOM_DISTRIBUTIONS")
    )
    if not any((tool, runtime, distributions)):
        pytest.skip("locked-tool integration runs in the dedicated CI qualification step")
    assert tool and runtime and distributions
    assert Path(tool).is_file() and Path(runtime).is_file() and Path(distributions).is_dir()
    version = next(Path(distributions).glob("*.whl")).name.split("-")[1]
    workspace = tmp_path / "checkout"
    workspace.mkdir()
    (workspace / ".sbom-tool").symlink_to(Path(tool).parents[1], target_is_directory=True)
    (workspace / ".sbom-venv").symlink_to(Path(runtime).parents[1], target_is_directory=True)
    (workspace / ".sbom-dist").symlink_to(distributions, target_is_directory=True)
    (workspace / "requirements").mkdir()
    shutil.copyfile(
        ROOT / "requirements/runtime-py3.14.txt", workspace / "requirements/runtime-py3.14.txt"
    )
    (workspace / "scripts").mkdir()
    shutil.copyfile(ROOT / "scripts/sbom_profiles.py", workspace / "scripts/sbom_profiles.py")
    temporary = tmp_path / "runner"
    temporary.mkdir()
    for name in ("requirements-bootstrap.txt", "requirements-build.txt"):
        shutil.copyfile(ROOT / name, temporary / name)
    shutil.copyfile(ROOT / "scripts/sbom_profiles.py", temporary / "sbom_profiles.py")
    command = next(
        s["run"]
        for s in WORKFLOW["jobs"]["sbom"]["steps"]
        if s.get("name") == "Generate CycloneDX SBOM"
    )
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", command],
        cwd=workspace,
        env={**os.environ, "RUNNER_TEMP": str(temporary), "TAG_NAME": "v" + version},
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    prefix = "relay-shell-v" + version
    receipt = json.loads((workspace / f"{prefix}.sbom-receipt.json").read_text())
    assert len(receipt["outputs"]) == 8
    assert len(list(workspace.glob(prefix + "*"))) == 9
    import hashlib

    for name, expected in receipt["outputs"].items():
        assert hashlib.sha256((workspace / name).read_bytes()).hexdigest() == expected
    for label in ("wheel", "source"):
        data = json.loads((workspace / f"{prefix}.{label}.cdx.json").read_text())
        xml = ET.parse(workspace / f"{prefix}.{label}.cdx.xml").getroot()
        assert data["compositions"][1]["aggregate"] == "unknown"
        assert (
            xml.findall("./{*}compositions/{*}composition")[1].findtext("{*}aggregate") == "unknown"
        )
        assert len(data["dependencies"]) == len(xml.findall("./{*}dependencies/{*}dependency")) == 1
        census = json.loads((workspace / f"{prefix}.{label}.files.json").read_text())
        assert sum(r["code_component"] for r in census) == len(
            data["metadata"]["component"]["components"]
        )
    # A bad installed-wheel binding must stop the actual workflow before the
    # upload names exist, rather than producing a partial new asset set.
    broken = tmp_path / "broken"
    shutil.copytree(workspace, broken, symlinks=True, ignore=shutil.ignore_patterns(prefix + "*"))
    bad_dist = tmp_path / "bad-dist"
    shutil.copytree(distributions, bad_dist)
    (broken / ".sbom-dist").unlink()
    (broken / ".sbom-dist").symlink_to(bad_dist, target_is_directory=True)
    bad = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", command],
        cwd=broken,
        env={**os.environ, "RUNNER_TEMP": str(temporary), "TAG_NAME": "v" + version},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert bad.returncode != 0 and "SBOM_WHEEL_REFERENCE_REFUSED" in bad.stderr
    assert not list(broken.glob(prefix + "*"))
