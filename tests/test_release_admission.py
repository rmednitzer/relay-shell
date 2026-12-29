"""Execute the release workflow's admission scripts against synthetic signed Git history."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())


def command(name: str) -> str:
    return next(s["run"] for s in WORKFLOW["jobs"]["verify"]["steps"] if s.get("name") == name)


@pytest.mark.parametrize("tag", ["v0.4.0", "v0.4.0-rc.1", "v0.4.0+build.1"])
def test_release_tag_resolution_accepts_one_canonical_line(tmp_path: Path, tag: str) -> None:
    result = resolve(tmp_path, tag)
    assert result.returncode == 0
    assert (tmp_path / "outputs").read_text() == f"tag={tag}\n"


def resolve(tmp_path: Path, tag: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", command("Resolve tag from trigger")],
        env={
            **os.environ,
            "INPUT_TAG": tag,
            "REF": "refs/heads/main",
            "GITHUB_OUTPUT": str(tmp_path / "outputs"),
        },
        capture_output=True,
        text=True,
        timeout=5,
    )


@pytest.mark.parametrize(
    "tag", ["main", "v0.4.0\nrelease_commit=bad", "v0.4.0-x\ny", "v0.4.0-../x"]
)
def test_release_tag_resolution_refuses_output_injection(tmp_path: Path, tag: str) -> None:
    assert resolve(tmp_path, tag).returncode != 0
    assert not (tmp_path / "outputs").exists()


@pytest.mark.skipif(
    shutil.which("ssh-keygen") is None, reason="OpenSSH required for real tag signatures"
)
@pytest.mark.parametrize(
    "case",
    ["trusted", "lightweight", "unsigned", "foreign-key", "outside-main", "checkout-mismatch"],
)
def test_signed_tag_admission_uses_protected_main_trust(tmp_path: Path, case: str) -> None:
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GITHUB_OUTPUT": str(tmp_path / "outputs"),
        "TAG": "v0.4.0",
    }
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", *args], cwd=repo, env=env, stderr=subprocess.DEVNULL, text=True
        ).strip()

    key = tmp_path / "signing-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    git("init", "-b", "main")
    git("config", "user.name", "Synthetic release fixture")
    git("config", "user.email", "release@example.invalid")
    git("config", "gpg.format", "ssh")
    git("config", "user.signingkey", str(key))
    (repo / "deploy").mkdir()
    (repo / "deploy/release-signing.pub").write_text(
        "release@example.invalid " + key.with_suffix(".pub").read_text()
    )
    git("add", ".")
    git("commit", "-m", "Synthetic protected baseline")
    upstream = tmp_path / "upstream.git"
    subprocess.run(["git", "init", "--bare", str(upstream)], check=True, capture_output=True)
    git("remote", "add", "origin", str(upstream))
    git("push", "origin", "main")
    if case == "outside-main":
        git("checkout", "-b", "unadmitted")
        (repo / "unadmitted").write_text("not on main")
        git("add", ".")
        git("commit", "-m", "Synthetic unadmitted change")
    if case == "foreign-key":
        foreign = tmp_path / "foreign-key"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(foreign)], check=True
        )
        git("config", "user.signingkey", str(foreign))
        # An attacker-controlled checkout cannot authorize its own tag signer.
        (repo / "deploy/release-signing.pub").write_text(
            "release@example.invalid " + foreign.with_suffix(".pub").read_text()
        )
    if case == "lightweight":
        git("tag", "v0.4.0")
    elif case == "unsigned":
        git("tag", "-a", "v0.4.0", "-m", "unsigned fixture")
    else:
        git("tag", "-s", "v0.4.0", "-m", "signed fixture")
    if case == "checkout-mismatch":
        (repo / "later").write_text("newer checkout than the signed tag")
        git("add", ".")
        git("commit", "-m", "Synthetic later checkout")
        git("push", "origin", "main")
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", command("Verify tag signature locally")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert (result.returncode == 0) == (case == "trusted"), result.stdout + result.stderr
    if case == "trusted":
        assert (tmp_path / "outputs").read_text() == f"release_commit={git('rev-parse', 'HEAD')}\n"
    else:
        assert not (tmp_path / "outputs").exists()


def _check_sboms(directory: Path, tag: str) -> subprocess.CompletedProcess[str]:
    workflow = yaml.safe_load((ROOT / ".github/workflows/sbom.yml").read_text())
    step = next(
        s["run"]
        for s in workflow["jobs"]["sbom"]["steps"]
        if s.get("name") == "Generate CycloneDX SBOM"
    )
    script = step.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    return subprocess.run(
        [sys.executable, "-I", "-c", script, "sbom.json", "sbom.xml", tag, "bootstrap.txt"],
        cwd=directory,
        capture_output=True,
        text=True,
        timeout=5,
    )


def _write_sboms(
    directory: Path, version: str, wheel: Path | None = None, *, pip: tuple[str, ...] = ("1.2.3",)
) -> None:
    """Model the local archive or directory reference produced from pip's direct_url.json."""
    (directory / "bootstrap.txt").write_text("pip==1.2.3\n")
    pip_xml = "".join(f"<component><name>pip</name><version>{v}</version></component>" for v in pip)
    uri = (wheel or directory).as_uri()
    refs: list[dict[str, object]] = [{"type": "distribution", "url": uri}]
    hashes = ""
    if wheel is not None:
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        refs[0]["hashes"] = [{"alg": "SHA-256", "content": digest}]
        hashes = f'<hashes><hash alg="SHA-256">{digest}</hash></hashes>'
    refs.append({"type": "website", "url": "https://example.org/"})
    (directory / "sbom.json").write_text(
        json.dumps(
            {
                "specVersion": "1.7",
                "metadata": {"properties": []},
                "dependencies": [{"ref": "app", "dependsOn": ["sdk"]}],
                "components": [
                    {"name": "mcp", "version": "2.3.0", "bom-ref": "sdk"},
                    {
                        "name": "relay-shell",
                        "version": version,
                        "bom-ref": "app",
                        "type": "library",
                        "externalReferences": refs,
                    },
                    *({"name": "pip", "version": v} for v in pip),
                ],
            }
        )
    )
    (directory / "sbom.xml").write_text(
        '<bom xmlns="http://cyclonedx.org/schema/bom/1.7"><metadata><properties/></metadata>'
        '<components><component bom-ref="sdk"><name>mcp</name><version>2.3.0</version></component>'
        '<component type="library" bom-ref="app"><name>relay-shell</name>'
        f"<version>{version}</version>"
        f'<externalReferences><reference type="distribution"><url>{uri}</url>{hashes}</reference>'
        '<reference type="website"><url>https://example.org/</url></reference>'
        f"</externalReferences></component>{pip_xml}</components>"
        '<dependencies><dependency ref="app"><dependency ref="sdk"/></dependency>'
        "</dependencies></bom>"
    )


@pytest.mark.parametrize(
    ("version", "tag", "accepted"),
    [
        ("0.4.0", "v0.4.0", True),
        ("0.4.0rc1", "v0.4.0-rc.1", True),
        ("0.4.0", "v0.4.1", False),
        ("0.0.1", "v0.0.2", False),
    ],
)
def test_sbom_admission_requires_matching_release_version(
    tmp_path: Path, version: str, tag: str, accepted: bool
) -> None:
    _write_sboms(tmp_path, version)
    result = _check_sboms(tmp_path, tag)
    assert (result.returncode == 0) == accepted
    if not accepted:
        assert "SBOM_RELEASE_IDENTITY_REFUSED" in result.stderr


@pytest.mark.parametrize("versions", [(), ("1.2.2",), ("1.2.3", "1.2.3")])
def test_sbom_requires_one_locked_pip(tmp_path: Path, versions: tuple[str, ...]) -> None:
    _write_sboms(tmp_path, "0.6.0", pip=versions)
    result = _check_sboms(tmp_path, "v0.6.0")
    assert result.returncode != 0 and "SBOM_BOOTSTRAP_REFUSED" in result.stderr


@pytest.mark.parametrize("lock", ["", "pip==1.2.3\npip==1.2.3\n"])
def test_sbom_refuses_missing_or_ambiguous_pin(tmp_path: Path, lock: str) -> None:
    _write_sboms(tmp_path, "0.6.0")
    (tmp_path / "bootstrap.txt").write_text(lock)
    result = _check_sboms(tmp_path, "v0.6.0")
    assert result.returncode != 0 and "SBOM_BOOTSTRAP_REFUSED" in result.stderr


def test_sbom_refuses_different_pip_in_xml(tmp_path: Path) -> None:
    _write_sboms(tmp_path, "0.6.0")
    xml = tmp_path / "sbom.xml"
    xml.write_text(xml.read_text().replace("1.2.3", "1.2.2"))
    result = _check_sboms(tmp_path, "v0.6.0")
    assert result.returncode != 0 and "SBOM_COMPONENTS_REFUSED" in result.stderr


def _wheel(
    directory: Path,
    requires: str = "Requires-Dist: mcp>=2.0",
    *,
    name: str = "relay-shell",
    version: str = "0.6.0",
) -> Path:
    (directory / "requirements").mkdir(parents=True)
    (directory / "requirements/runtime-py3.14.txt").touch()
    wheel = directory / ".sbom-dist/relay_shell-0.6.0-py3-none-any.whl"
    wheel.parent.mkdir()
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "relay_shell-0.6.0.dist-info/METADATA",
            f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
            f"Provides-Extra: dev\n{requires}\n\n",
        )
    return wheel


@pytest.mark.parametrize(
    ("json_version", "xml_version"),
    [("1.5", "1.5"), ("1.7", "1.5"), ("1.5", "1.7"), ("1.8", "1.8")],
)
def test_sbom_refuses_legacy_mixed_or_unreviewed_specifications(
    tmp_path: Path, json_version: str, xml_version: str
) -> None:
    _write_sboms(tmp_path, "0.6.0", _wheel(tmp_path))
    path = tmp_path / "sbom.json"
    data = json.loads(path.read_text())
    data["specVersion"] = json_version
    path.write_text(json.dumps(data))
    path = tmp_path / "sbom.xml"
    path.write_text(path.read_text().replace("schema/bom/1.7", "schema/bom/" + xml_version))
    saved = {p: p.read_bytes() for p in tmp_path.glob("sbom.*")}

    result = _check_sboms(tmp_path, "v0.6.0")

    assert result.returncode != 0 and "SBOM_SPEC_REFUSED" in result.stderr
    assert all(p.read_bytes() == value for p, value in saved.items())


@pytest.mark.parametrize("legacy", [False, True])
def test_sbom_omits_build_paths_and_preserves_integrity(tmp_path: Path, legacy: bool) -> None:
    directory = tmp_path / "build with spaces"
    directory.mkdir()
    wheel = None if legacy else _wheel(directory)
    _write_sboms(directory, "0.6.0", wheel)
    result = _check_sboms(directory, "v0.6.0")
    assert result.returncode == 0, result.stderr
    data = json.loads((directory / "sbom.json").read_bytes())
    xml = ET.parse(directory / "sbom.xml")
    project = data["metadata"]["component"]
    assert project["name"] == "relay-shell" and project["version"] == "0.6.0"
    assert project["type"] == "application" and project["bom-ref"] == "app"
    assert [c["name"] for c in data["components"]] == ["mcp", "pip"]
    assert data["dependencies"] == [{"ref": "app", "dependsOn": ["sdk"]}]
    root = xml.find("./{*}metadata/{*}component")
    assert root is not None and root.get("bom-ref") == "app" and root.get("type") == "application"
    assert root.findtext("{*}name") == "relay-shell" and root.findtext("{*}version") == "0.6.0"
    children = xml.findall("./{*}components/{*}component")
    assert [c.findtext("{*}name") for c in children] == ["mcp", "pip"]
    assert (
        xml.find("./{*}dependencies/{*}dependency[@ref='app']/{*}dependency[@ref='sdk']")
        is not None
    )
    refs = project["externalReferences"]
    urls = [ref["url"] for ref in refs]
    expected = ["https://example.org/"]
    if wheel is not None:
        expected.insert(0, wheel.name)
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        assert refs[0]["hashes"] == [{"alg": "SHA-256", "content": digest}]
        assert xml.findtext(".//{*}hash[@alg='SHA-256']") == digest
    assert urls == expected == [r.text for r in xml.findall(".//{*}url")]


@pytest.mark.parametrize("active", [False, True])
def test_sbom_root_uses_the_wheel_without_dev_extras(tmp_path: Path, active: bool) -> None:
    requirements = 'Requires-Dist: mcp>=2.0\nRequires-Dist: demo-crypto>=2; extra == "dev"'
    if active:
        # A second, active requirement for the same package must survive.
        requirements += '\nRequires-Dist: demo-crypto; python_version >= "3.12"'
    _write_sboms(tmp_path, "0.6.0", _wheel(tmp_path, requirements))
    path = tmp_path / "sbom.json"
    data = json.loads(path.read_bytes())
    data["components"].append({"name": "Demo_Crypto", "version": "2.0", "bom-ref": "crypto"})
    data["dependencies"][0]["dependsOn"].append("crypto")
    data["dependencies"].append({"ref": "sdk", "dependsOn": ["crypto"]})
    path.write_text(json.dumps(data))
    xml_path = tmp_path / "sbom.xml"
    xml_path.write_text(
        xml_path.read_text()
        .replace(
            "</components>",
            '<component bom-ref="crypto"><name>Demo_Crypto</name>'
            "<version>2.0</version></component></components>",
        )
        .replace(
            '<dependency ref="sdk"/></dependency>',
            '<dependency ref="sdk"/><dependency ref="crypto"/></dependency>'
            '<dependency ref="sdk"><dependency ref="crypto"/></dependency>',
        )
    )
    result = _check_sboms(tmp_path, "v0.6.0")
    assert result.returncode == 0, result.stderr
    accepted = json.loads(path.read_bytes())
    xml = ET.parse(xml_path)
    direct = ["sdk", "crypto"] if active else ["sdk"]
    assert accepted["dependencies"] == [
        {"ref": "app", "dependsOn": direct},
        {"ref": "sdk", "dependsOn": ["crypto"]},
    ]
    edges = xml.findall("./{*}dependencies/{*}dependency")
    assert {e.get("ref"): [c.get("ref") for c in e] for e in edges} == {
        "app": direct,
        "sdk": ["crypto"],
    }
    assert accepted["components"][-1] == data["components"][-1]
    assert xml.find("./{*}components/{*}component[@bom-ref='crypto']") is not None


@pytest.mark.parametrize(
    "fault",
    [
        "absent",
        "invalid",
        "multiple",
        "name",
        "version",
        "range",
        "missing",
        "unknown",
        "conflict",
        "duplicate",
    ],
)
def test_sbom_refuses_unexplained_dependencies(tmp_path: Path, fault: str) -> None:
    requires = {
        "missing": "Requires-Dist: mcp\nRequires-Dist: absent",
        "invalid": "Requires-Dist: ===",
        "range": "Requires-Dist: mcp>=3",
    }.get(fault, "Requires-Dist: mcp")
    wheel = _wheel(
        tmp_path,
        requires,
        name="other" if fault == "name" else "relay-shell",
        version="0.5.0" if fault == "version" else "0.6.0",
    )
    if fault == "absent":
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr("unrelated", "no metadata")
    if fault == "multiple":
        with zipfile.ZipFile(wheel, "a") as archive:
            archive.writestr("other-0.1.dist-info/METADATA", "extra")
    _write_sboms(tmp_path, "0.6.0", wheel)
    if fault == "unknown":
        json_file = tmp_path / "sbom.json"
        data = json.loads(json_file.read_bytes())
        data["components"][-1]["bom-ref"] = "install"
        data["dependencies"][0]["dependsOn"].append("install")
        json_file.write_text(json.dumps(data))
        xml = tmp_path / "sbom.xml"
        xml.write_text(
            xml.read_text()
            .replace("<component><name>pip", '<component bom-ref="install"><name>pip')
            .replace(
                '<dependency ref="sdk"/>', '<dependency ref="sdk"/><dependency ref="install"/>'
            )
        )
    if fault in {"conflict", "duplicate"}:
        # The names, versions and dependency ID agree across formats, but
        # the same ID denotes a different package or more than one package.
        xml = tmp_path / "sbom.xml"
        changed = xml.read_text().replace(
            "<component><name>pip", '<component bom-ref="sdk"><name>pip'
        )
        if fault == "conflict":
            changed = changed.replace('bom-ref="sdk"><name>mcp', 'bom-ref="other"><name>mcp')
        xml.write_text(changed)
    originals = {p: p.read_bytes() for p in tmp_path.glob("sbom.*")}
    result = _check_sboms(tmp_path, "v0.6.0")
    assert result.returncode != 0 and "SBOM_ROOT_REFUSED" in result.stderr
    assert all(p.read_bytes() == original for p, original in originals.items())


@pytest.mark.parametrize("extension", ["json", "xml"])
@pytest.mark.parametrize("fault", ["wrong-hash", "unrelated-uri"])
def test_sbom_refuses_inconsistent_or_private_references(
    tmp_path: Path, extension: str, fault: str
) -> None:
    wheel = _wheel(tmp_path)
    _write_sboms(tmp_path, "0.6.0", wheel)
    path = tmp_path / f"sbom.{extension}"
    if fault == "wrong-hash":
        before, after = hashlib.sha256(wheel.read_bytes()).hexdigest(), "0" * 64
        error = "SBOM_WHEEL_DIGEST_REFUSED"
    else:
        before, after = "https://example.org/", "file:///unexpected/path"
        error = "SBOM_LOCAL_PATH_REFUSED"
    path.write_text(path.read_text().replace(before, after))
    originals = {p: p.read_bytes() for p in tmp_path.glob("sbom.*")}
    result = _check_sboms(tmp_path, "v0.6.0")
    assert result.returncode != 0 and error in result.stderr
    assert after not in result.stderr + result.stdout
    assert all(p.read_bytes() == original for p, original in originals.items())


@pytest.mark.parametrize(
    ("kind", "before", "after"),
    [
        ("json", '"metadata": {', '"metadata": {"component": {}, '),
        ("xml", "<metadata>", "<metadata><component/>"),
        ("json", '"bom-ref": "app"', '"bom-ref": ""'),
        ("xml", 'bom-ref="app"', 'bom-ref="other"'),
        ("json", '"bom-ref": "sdk"', '"bom-ref": "app"'),
        ("xml", 'bom-ref="sdk"', 'bom-ref="app"'),
        ("json", '"ref": "app"', '"ref": "other"'),
        ("xml", 'ref="sdk"/>', 'ref="other"/>'),
    ],
)
def test_sbom_refuses_ambiguous_or_disconnected_root(
    tmp_path: Path, kind: str, before: str, after: str
) -> None:
    _write_sboms(tmp_path, "0.6.0", _wheel(tmp_path))
    path = tmp_path / ("sbom." + kind)
    original = path.read_text()
    assert original.count(before) == 1
    path.write_text(original.replace(before, after))
    saved = {p: p.read_bytes() for p in tmp_path.glob("sbom.*")}
    result = _check_sboms(tmp_path, "v0.6.0")
    assert result.returncode != 0 and "SBOM_ROOT_REFUSED" in result.stderr
    assert all(p.read_bytes() == value for p, value in saved.items())
