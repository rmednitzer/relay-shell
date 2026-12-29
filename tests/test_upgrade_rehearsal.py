"""Discriminating guards for the historical fixture and its scoped disposition."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


common = load("rehearse_install")
with patch.dict(sys.modules, {"rehearse_install": common}):
    upgrade = load("rehearse_upgrade")


def test_baseline_identity_and_both_dependency_hashes(tmp_path: Path) -> None:
    source = ROOT / "tests/fixtures/upgrade-v0.3"
    assert upgrade.manifest(source)["version"] == "0.3.0"
    for filename in (
        "runtime.in",
        "runtime.lock",
        "advisory-description.txt",
        "advisory-description-hashes.json",
    ):
        destination = tmp_path / filename.replace(".", "-")
        shutil.copytree(source, destination)
        path = destination / filename
        path.write_text(path.read_text() + "\n# changed\n")
        with pytest.raises(ValueError, match="changed without review"):
            upgrade.manifest(destination)
    destination = tmp_path / "bad-identity"
    shutil.copytree(source, destination)
    data = json.loads((destination / "baseline.json").read_text())
    data["tag"] = "v0.3.0\nignored"
    (destination / "baseline.json").write_text(json.dumps(data))
    with pytest.raises(ValueError, match="identity"):
        upgrade.manifest(destination)


def test_stateless_precondition_is_a_boolean_literal(tmp_path: Path) -> None:
    path = tmp_path / "server.py"
    for value, accepted in [("True", True), ("False", False), ("'True'", False)]:
        path.write_text(
            f"def build_server():\n    fastmcp_kwargs: dict = {{'stateless_http': {value}}}\n"
        )
        if accepted:
            upgrade.require_stateless(path)
        else:
            with pytest.raises(ValueError, match="stateless"):
                upgrade.require_stateless(path)


def test_advisory_dispositions_are_exact_and_require_complete_audit(tmp_path: Path) -> None:
    (tmp_path / "runtime.lock").write_text("mcp==1.28.1\nother==1.0\n")
    report = tmp_path / "audit.json"
    old_description = "Not affected: stateless_http=True"
    (tmp_path / "advisory-description.txt").write_text(old_description)
    descriptions = {
        "CVE-2026-116684": "audience finding description",
        "CVE-2026-116685": "redirect finding description",
        "CVE-2026-116686": "schema-reference finding description",
        "CVE-2026-115563": "OAuth client provider finding description",
    }
    review = {
        advisory: {
            "alias": upgrade.ADDITIONAL_ADVISORIES[advisory][0],
            "description_sha256": hashlib.sha256(description.encode()).hexdigest(),
        }
        for advisory, description in descriptions.items()
    }
    (tmp_path / "advisory-description-hashes.json").write_text(json.dumps(review))
    findings = [
        {
            "id": "CVE-2026-59951",
            "aliases": ["GHSA-84m7-p3x7-pcfv"],
            "description": old_description,
        },
        *[
            {
                "id": advisory,
                "aliases": [review[advisory]["alias"]],
                "description": description,
            }
            for advisory, description in descriptions.items()
        ],
    ]
    data = {
        "fixes": [],
        "dependencies": [
            {"name": "mcp", "version": "1.28.1", "vulns": findings},
            {"name": "other", "version": "1.0", "vulns": []},
        ],
    }

    def check():
        report.write_text(json.dumps(data))
        return upgrade.audit_dispositions(report, tmp_path)

    assert {item["advisory"] for item in check()} == {
        "CVE-2026-59951",
        *upgrade.ADDITIONAL_ADVISORIES,
    }
    oauth_finding = next(item for item in findings if item["id"] == "CVE-2026-115563")
    findings.remove(oauth_finding)
    with pytest.raises(ValueError, match="exact reviewed fixture findings"):
        check()
    findings.append(oauth_finding)
    findings[1]["id"] = "CVE-unknown-fixture"
    with pytest.raises(ValueError, match="new reviewed disposition"):
        check()
    findings[1]["id"] = "CVE-2026-116684"
    findings[1]["description"] = "Changed upstream applicability"
    with pytest.raises(ValueError, match="new reviewed disposition"):
        check()
    findings[1]["description"] = descriptions["CVE-2026-116684"]
    findings[1]["aliases"] = ["GHSA-unreviewed"]
    with pytest.raises(ValueError, match="new reviewed disposition"):
        check()
    findings[1]["aliases"] = ["GHSA-w4fh-qvv9-3v23"]
    findings.pop(0)
    with pytest.raises(ValueError, match="exact reviewed fixture findings"):
        check()
    findings.insert(
        0,
        {
            "id": "CVE-2026-59951",
            "aliases": ["GHSA-84m7-p3x7-pcfv"],
            "description": old_description,
        },
    )
    data["dependencies"][0]["version"] = "1.28.2"
    with pytest.raises(ValueError):
        check()
    data["dependencies"][0]["version"] = "1.28.1"
    data["dependencies"].pop()
    with pytest.raises(ValueError, match="exact frozen"):
        check()


def test_mcp_server_only_guard_rejects_client_apis(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    module = source / "server.py"
    module.write_text("from mcp.server.fastmcp import FastMCP\n")
    upgrade.require_mcp_server_only(source)
    module.write_text("from mcp.client.session import ClientSession\n")
    with pytest.raises(ValueError, match="MCP client APIs"):
        upgrade.require_mcp_server_only(source)


@pytest.mark.parametrize(
    "name",
    [
        "OAuthClientProvider",
        "ClientCredentialsOAuthProvider",
        "PrivateKeyJWTOAuthProvider",
        "RFC7523OAuthClientProvider",
    ],
)
def test_server_only_guard_rejects_oauth_provider_references(tmp_path: Path, name: str) -> None:
    (tmp_path / "server.py").write_text(f"provider_type = sdk.{name}\n")
    with pytest.raises(ValueError, match="MCP client APIs"):
        upgrade.require_mcp_server_only(tmp_path)


def test_recent_baseline_identity_and_frozen_files(tmp_path: Path) -> None:
    source = ROOT / "tests/fixtures/upgrade-v0.7"
    data = upgrade.manifest(source)
    assert data["tag"] == "v0.7.0"
    assert upgrade.baseline_contract(data, "v0.7.0") is True
    assert (
        upgrade.baseline_contract(upgrade.manifest(ROOT / "tests/fixtures/upgrade-v0.3"), "v0.3.0")
        is False
    )
    for field in ("version", "mcp_version", "fixture_contract", "tag"):
        changed = dict(data, **{field: "unexpected"})
        with pytest.raises(ValueError, match="baseline"):
            upgrade.baseline_contract(changed, "v0.7.0")
    for filename in (
        "runtime.lock",
        "runtime.in",
        "advisory-description.txt",
        "advisory-description-hashes.json",
    ):
        target = tmp_path / filename.replace(".", "-")
        shutil.copytree(source, target)
        path = target / filename
        path.write_bytes(path.read_bytes() + b"\n# modified\n")
        with pytest.raises(ValueError, match="changed without review"):
            upgrade.manifest(target)


def recent_audit() -> dict:
    lock = (ROOT / "tests/fixtures/upgrade-v0.7/runtime.lock").read_text()
    pins = re.findall(r"^([A-Za-z0-9_.-]+)==([^\s]+)", lock, re.MULTILINE)
    assert len(pins) == 31
    return {
        "dependencies": [{"name": name, "version": version, "vulns": []} for name, version in pins],
        "fixes": [],
    }


def test_recent_audit_requires_the_exact_complete_closure(tmp_path: Path) -> None:
    report = tmp_path / "audit.json"
    baseline = ROOT / "tests/fixtures/upgrade-v0.7"
    data = recent_audit()
    report.write_text(json.dumps(data))
    assert upgrade.recent_audit_dispositions(report, baseline) == []
    for kind in ("missing", "extra", "duplicate", "version", "skipped", "finding", "malformed"):
        data = recent_audit()
        rows = data["dependencies"]
        if kind == "missing":
            rows.pop()
        elif kind == "extra":
            rows.append({"name": "unreviewed", "version": "1.0", "vulns": []})
        elif kind == "duplicate":
            rows.append(dict(rows[0]))
        elif kind == "version":
            rows[0]["version"] = "0.0.0"
        elif kind == "skipped":
            rows[0]["skip_reason"] = "not audited"
        elif kind == "finding":
            rows[0]["vulns"] = [{"id": "new-unreviewed-finding"}]
        else:
            rows[0] = None
        report.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            upgrade.recent_audit_dispositions(report, baseline)


def test_recent_audit_rejects_duplicate_fields_that_hide_a_finding(tmp_path: Path) -> None:
    report = tmp_path / "audit.json"
    raw = json.dumps(recent_audit())
    raw = raw.replace('"vulns": []', '"vulns": [{"id":"hidden-finding"}], "vulns": []', 1)
    report.write_text(raw)
    with pytest.raises(ValueError, match="duplicate audit field"):
        upgrade.recent_audit_dispositions(report, ROOT / "tests/fixtures/upgrade-v0.7")


def test_baseline_storage_models_remain_distinct() -> None:
    tokens = {"access_token": "synthetic-access", "refresh_token": "synthetic-refresh"}
    raw = json.dumps(tokens)
    hashed = '{"sha256:example": {"client_id": "synthetic"}}'
    upgrade.verify_baseline_storage(raw, tokens, recent=False)
    upgrade.verify_baseline_storage(hashed, tokens, recent=True)
    with pytest.raises(RuntimeError, match="plaintext"):
        upgrade.verify_baseline_storage(raw, tokens, recent=True)
    with pytest.raises(RuntimeError, match="raw-token"):
        upgrade.verify_baseline_storage(hashed, tokens, recent=False)


def test_recent_refresh_keeps_the_resource_check_and_exercises_the_token() -> None:
    tokens = {"access_token": "synthetic-access", "refresh_token": "synthetic-refresh"}
    refreshed = {"access_token": "synthetic-new-access", "refresh_token": "synthetic-new-refresh"}
    with (
        patch.object(
            upgrade,
            "request",
            side_effect=[(400, {}, b""), (200, {}, json.dumps(refreshed).encode())],
        ) as request,
        patch.object(common, "mcp_proof") as proof,
    ):
        assert upgrade.renew_bound_baseline("synthetic-client", tokens) == refreshed
    assert request.call_args_list[0].args[2]["resource"] == upgrade.ORIGIN + "/other"
    assert request.call_args_list[1].args[2]["resource"] == upgrade.ORIGIN
    proof.assert_called_once_with(token=refreshed["access_token"])
    with (
        patch.object(upgrade, "request", return_value=(200, {}, b"{}")),
        pytest.raises(RuntimeError, match="wrong-resource"),
    ):
        upgrade.renew_bound_baseline("synthetic-client", tokens)


def test_runtime_source_check_rejects_a_runtime_with_the_right_version_only(tmp_path: Path) -> None:
    source = tmp_path / "src/relay_shell"
    source.mkdir(parents=True)
    init = source / "__init__.py"
    init.write_text('__version__ = "0.7.0"\n')
    expected = {"__init__.py": hashlib.sha256(init.read_bytes()).hexdigest()}
    with patch.object(common, "checked", return_value=json.dumps(expected)) as checked:
        upgrade.runtime_source_matches(tmp_path)
    assert "-I" in checked.call_args.args[0]
    with (
        patch.object(
            common, "checked", return_value=json.dumps(dict(expected, unexpected_module="extra"))
        ),
        pytest.raises(RuntimeError, match="installed target source"),
    ):
        upgrade.runtime_source_matches(tmp_path)
    with (
        patch.object(common, "checked", return_value=json.dumps({"__init__.py": "wrong-content"})),
        pytest.raises(RuntimeError, match="installed target source"),
    ):
        upgrade.runtime_source_matches(tmp_path)


def test_recent_profile_must_match_the_admitted_source(tmp_path: Path) -> None:
    profile = tmp_path / "requirements/runtime-py3.12.txt"
    profile.parent.mkdir()
    profile.write_bytes(b"synthetic==1.0\n")
    data = {"runtime_lock_sha256": hashlib.sha256(profile.read_bytes()).hexdigest()}
    upgrade.verify_recent_profile(tmp_path, data)
    profile.write_bytes(b"synthetic==2.0\n")
    with pytest.raises(ValueError, match="signed release profile"):
        upgrade.verify_recent_profile(tmp_path, data)


def test_recent_transport_contract_and_entry_point_are_both_checked(tmp_path: Path) -> None:
    server = tmp_path / "server.py"
    entry = tmp_path / "__main__.py"
    server.write_text('def http_transport_kwargs(settings):\n    return {"stateless_http": True}\n')
    entry.write_text('server.run(transport="streamable-http", **http_transport_kwargs(settings))\n')
    upgrade.require_recent_stateless(tmp_path)
    for value in ("False", "unknown", "1"):
        server.write_text(
            f'def http_transport_kwargs(settings):\n    return {{"stateless_http": {value}}}\n'
        )
        with pytest.raises(ValueError, match="stateless HTTP"):
            upgrade.require_recent_stateless(tmp_path)
    server.write_text('def http_transport_kwargs(settings):\n    return {"stateless_http": True}\n')
    entry.write_text('server.run(transport="streamable-http")\n')
    with pytest.raises(ValueError, match="entry point"):
        upgrade.require_recent_stateless(tmp_path)
