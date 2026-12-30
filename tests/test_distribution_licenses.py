"""Exercise the actual wheel and source delivery of license notices (A24-D15)."""

from __future__ import annotations

import email
import gzip
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_distribution_license_notices(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE", "NOTICE", ".gitignore"):
        shutil.copyfile(ROOT / name, project / name)
    for name in ("src", "deploy", "docs/.overrides"):
        shutil.copytree(ROOT / name, project / name)
    cache = project / ".hypothesis/unicode_data/synthetic/charmap.json.gz"
    cache.parent.mkdir(parents=True)
    cache.write_bytes(gzip.compress(b"synthetic generated test cache"))
    output = tmp_path / "dist"
    built = subprocess.run(
        [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(output)],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert built.returncode == 0, built.stdout + built.stderr
    with zipfile.ZipFile(next(output.glob("*.whl"))) as wheel:
        metadata_name = next(n for n in wheel.namelist() if n.endswith(".dist-info/METADATA"))
        metadata = email.message_from_bytes(wheel.read(metadata_name))
        assert set(metadata.get_all("License-File", [])) == {"LICENSE", "NOTICE"}
        prefix = metadata_name.removesuffix("METADATA") + "licenses/"
        for name in ("LICENSE", "NOTICE"):
            assert wheel.read(prefix + name) == (ROOT / name).read_bytes()
        assert not any(".overrides" in n for n in wheel.namelist())
    with tarfile.open(next(output.glob("*.tar.gz"))) as source:
        assert not any(".hypothesis" in Path(name).parts for name in source.getnames())
        prefix = source.getnames()[0].split("/")[0] + "/"
        for name in ("LICENSE", "NOTICE", "docs/.overrides/LICENSE"):
            member = source.extractfile(prefix + name)
            assert member is not None
            assert member.read() == (ROOT / name).read_bytes()
        member = source.extractfile(prefix + "docs/.overrides/partials/source.html")
        assert member is not None
        assert b"Zensical UI 0.0.46" in member.read()
