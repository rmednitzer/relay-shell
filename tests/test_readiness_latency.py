"""Liveness/readiness endpoints and call-latency histograms (ADR 0021)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest

from relay_shell import audit
from relay_shell.config import Settings
from relay_shell.metrics import (
    DURATION_BUCKETS,
    EXECUTION_WAIT_SECONDS,
    TOOL_CALL_DURATION_SECONDS,
    TOOL_CALLS_TOTAL,
    Metrics,
)
from relay_shell.server import build_server

ROOT = Path(__file__).parents[1]


def _http_settings(tmp_path: Path, **extra: Any) -> Settings:
    return Settings(
        transport="http",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
        **extra,
    )


async def _get(mcp: Any, path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=mcp.streamable_http_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


# --- /healthz and /readyz ------------------------------------------------------


def test_routes_only_on_http(settings: Settings) -> None:
    def paths(cfg: Settings) -> list[str]:
        app = build_server(cfg).streamable_http_app()
        return [r.path for r in app.routes if hasattr(r, "path")]

    assert not {"/healthz", "/readyz"} & set(paths(settings))
    assert {"/healthz", "/readyz"} <= set(paths(settings.model_copy(update={"transport": "http"})))


async def test_healthz_and_ready(tmp_path: Path) -> None:
    mcp = build_server(_http_settings(tmp_path))
    live = await _get(mcp, "/healthz")
    assert live.status_code == 200 and live.json() == {"status": "ok"}
    ready = await _get(mcp, "/readyz")
    assert ready.status_code == 200
    assert ready.json() == {"ready": True, "checks": {"audit": True}}


async def test_degraded_audit_is_not_ready(tmp_path: Path) -> None:
    mcp = build_server(_http_settings(tmp_path))
    mcp.relay.audit.mark_degraded("test")
    resp = await _get(mcp, "/readyz")
    assert resp.status_code == 503
    assert resp.json() == {"ready": False, "checks": {"audit": False}}
    # Readiness reports; calls still run (ADR 0013).
    result = await mcp.call_tool("shell_exec", {"command": "echo still-open"})
    assert "still-open" in "".join(b.text for b in result.content if hasattr(b, "text"))


@pytest.mark.parametrize(
    ("fmt", "chain", "offload"),
    [("jsonl", True, False), ("jsonl", True, True), ("cef", False, False), ("leef", False, True)],
)
async def test_formatter_failure_reaches_readiness_without_breaking_the_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: str, chain: bool, offload: bool
) -> None:
    mcp = build_server(
        _http_settings(tmp_path, audit_format=fmt, audit_chain=chain, audit_offload=offload)
    )
    log = mcp.relay.audit

    def broken(_entry: dict[str, Any]) -> str:
        raise ValueError("synthetic private detail")

    with monkeypatch.context() as patch:
        patch.setitem(audit._FORMATTERS, fmt, broken)
        call = await mcp.call_tool("shell_exec", {"command": "echo completed"})
        assert "completed" in "".join(b.text for b in call.content if hasattr(b, "text"))
    assert log.tail(1) == ""
    ready = await _get(mcp, "/readyz")
    assert ready.status_code == 503
    assert ready.json() == {"ready": False, "checks": {"audit": False}}
    assert (await _get(mcp, "/healthz")).status_code == 200
    assert log.degraded_reason and "synthetic" not in log.degraded_reason

    log.record(tool="after", args={}, output="", exit_code=0, tier=0)
    assert "after" in log.tail(1)
    assert log.degraded
    if chain:
        assert json.loads(log.tail(1))["seq"] == 0
        assert audit.verify_chain(log.path).ok


def _oauth_settings(tmp_path: Path) -> Settings:
    return _http_settings(
        tmp_path,
        auth_enabled=True,
        auth_issuer="https://relay.example.org",
        auth_resource_url="https://relay.example.org/mcp",
    )


async def test_auth_state_check_follows_the_store_directory(tmp_path: Path) -> None:
    mcp = build_server(_oauth_settings(tmp_path))
    state = tmp_path / "oauth"
    state.mkdir(mode=0o700, exist_ok=True)
    resp = await _get(mcp, "/readyz")
    assert resp.status_code == 200
    assert resp.json()["checks"] == {"audit": True, "auth_state": True}
    state.chmod(0o755)
    resp = await _get(mcp, "/readyz")
    assert resp.status_code == 503 and resp.json()["checks"]["auth_state"] is False
    state.chmod(0o700)
    shutil.rmtree(state)
    resp = await _get(mcp, "/readyz")
    assert resp.status_code == 503


async def test_auth_state_check_expands_the_home_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The store expands `~`, so readiness must check the same directory, not a
    # literal "~/..." path relative to the service's working directory.
    home = tmp_path / "home"
    (home / "relay-oauth").mkdir(parents=True, mode=0o700)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(tmp_path)
    cfg = _oauth_settings(tmp_path).model_copy(update={"auth_state_dir": "~/relay-oauth"})
    resp = await _get(build_server(cfg), "/readyz")
    assert resp.status_code == 200
    assert resp.json()["checks"]["auth_state"] is True


async def test_readiness_body_carries_no_paths(tmp_path: Path) -> None:
    mcp = build_server(_oauth_settings(tmp_path))
    body = (await _get(mcp, "/readyz")).text
    assert str(tmp_path) not in body and "/" not in body


# --- histograms ------------------------------------------------------------------


def _samples(text: str, name: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for line in text.splitlines():
        if line.startswith(name) and not line.startswith("#"):
            key, _, value = line.rpartition(" ")
            out[key] = float(value)
    return out


def test_histogram_buckets_are_cumulative() -> None:
    m = Metrics()
    for value in (0.001, 0.2, 0.2, 7.0, 10_000.0):
        m.inc_tool_call(tool="shell_exec", tier=1, mode="open", outcome="ok", duration=value)
    m.inc_tool_call(tool="shell_exec", tier=1, mode="open", outcome="ok")  # no duration
    text = m.render()
    assert f"# TYPE {TOOL_CALL_DURATION_SECONDS} histogram" in text
    s = _samples(text, TOOL_CALL_DURATION_SECONDS)
    lbl = 'outcome="ok",tool="shell_exec"'
    assert s[f'{TOOL_CALL_DURATION_SECONDS}_bucket{{le="0.005",{lbl}}}'] == 1
    assert s[f'{TOOL_CALL_DURATION_SECONDS}_bucket{{le="0.25",{lbl}}}'] == 3
    assert s[f'{TOOL_CALL_DURATION_SECONDS}_bucket{{le="10.0",{lbl}}}'] == 4
    assert s[f'{TOOL_CALL_DURATION_SECONDS}_bucket{{le="3600.0",{lbl}}}'] == 4
    assert s[f'{TOOL_CALL_DURATION_SECONDS}_bucket{{le="+Inf",{lbl}}}'] == 5
    assert s[f"{TOOL_CALL_DURATION_SECONDS}_count{{{lbl}}}"] == 5
    assert s[f"{TOOL_CALL_DURATION_SECONDS}_sum{{{lbl}}}"] == pytest.approx(10_007.401)
    # The counter still counts every call, including the one without a duration.
    assert f'{TOOL_CALLS_TOTAL}{{mode="open",outcome="ok",tier="1",tool="shell_exec"}} 6' in text
    buckets = [k for k in s if "_bucket" in k]
    assert len(buckets) == len(DURATION_BUCKETS) + 1


def test_wait_histogram_has_no_labels() -> None:
    m = Metrics()
    m.observe_execution_wait(0.0)
    m.observe_execution_wait(2.0)
    s = _samples(m.render(), EXECUTION_WAIT_SECONDS)
    assert s[f'{EXECUTION_WAIT_SECONDS}_bucket{{le="0.01"}}'] == 1
    assert s[f'{EXECUTION_WAIT_SECONDS}_bucket{{le="5.0"}}'] == 2
    assert s[f"{EXECUTION_WAIT_SECONDS}_count"] == 2


async def test_runner_observes_duration_and_wait(tmp_path: Path) -> None:
    mcp = build_server(_http_settings(tmp_path))
    await mcp.call_tool("shell_exec", {"command": "sleep 0.3"})
    await mcp.call_tool("server_info", {})
    text = (await _get(mcp, "/metrics")).text
    s = _samples(text, TOOL_CALL_DURATION_SECONDS)
    lbl = 'outcome="ok",tool="shell_exec"'
    assert s[f"{TOOL_CALL_DURATION_SECONDS}_count{{{lbl}}}"] == 1
    assert s[f"{TOOL_CALL_DURATION_SECONDS}_sum{{{lbl}}}"] >= 0.3
    assert s[f'{TOOL_CALL_DURATION_SECONDS}_bucket{{le="0.25",{lbl}}}'] == 0
    assert f'{TOOL_CALL_DURATION_SECONDS}_count{{outcome="ok",tool="server_info"}} 1' in text
    # Only run-to-completion tools take a slot, so only shell_exec waited (0 s).
    assert _samples(text, EXECUTION_WAIT_SECONDS)[f"{EXECUTION_WAIT_SECONDS}_count"] == 1


async def test_timeout_counts_as_error(tmp_path: Path) -> None:
    mcp = build_server(_http_settings(tmp_path))
    result = await mcp.call_tool("shell_exec", {"command": "sleep 5", "timeout": 1})
    assert result.is_error is True
    text = (await _get(mcp, "/metrics")).text
    assert re.search(rf'{TOOL_CALLS_TOTAL}{{[^}}]*outcome="error"[^}}]*tool="shell_exec"}} 1', text)
    # A non-zero exit is the command's result, not an error.
    await mcp.call_tool("shell_exec", {"command": "exit 3"})
    text = (await _get(mcp, "/metrics")).text
    assert re.search(rf'{TOOL_CALLS_TOTAL}{{[^}}]*outcome="ok"[^}}]*tool="shell_exec"}} 1', text)


# --- probe script and host collector ---------------------------------------------


def _probe(tmp_path: Path, status: str, *args: str) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("healthcheck requires bash")
    curl = tmp_path / "curl"
    curl.write_text('#!/bin/sh\necho "$@" > "$CURL_ARGS"\nprintf "%s" "$FAKE_STATUS"\n')
    curl.chmod(0o755)
    return subprocess.run(
        [bash, str(ROOT / "scripts" / "healthcheck.sh"), *args],
        env={
            **os.environ,
            "PATH": str(tmp_path) + os.pathsep + os.defpath,
            "FAKE_STATUS": status,
            "CURL_ARGS": str(tmp_path / "args"),
        },
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


@pytest.mark.parametrize(("status", "ready"), [("200", True), ("503", False), ("404", False)])
def test_healthcheck_ready_mode(tmp_path: Path, status: str, ready: bool) -> None:
    result = _probe(tmp_path, status, "--ready")
    assert result.returncode == (0 if ready else 1)
    assert "/readyz" in (tmp_path / "args").read_text()
    assert ("relay-shell: ready" in result.stdout) is ready


def test_healthcheck_rejects_unknown_argument(tmp_path: Path) -> None:
    assert _probe(tmp_path, "200", "--bogus").returncode == 2


def _collector() -> ModuleType:
    path = ROOT / "deploy" / "monitoring" / "relay-health-metrics.py"
    spec = importlib.util.spec_from_file_location("relay_health_metrics_ready", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("code", "body", "expected"),
    [
        (200, {"ready": True, "checks": {"audit": True}}, 1.0),
        (503, {"ready": False, "checks": {"audit": False}}, 0.0),
        (404, {"detail": "Not Found"}, 0.0),
    ],
)
def test_collector_reports_app_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int, body: dict, expected: float
) -> None:
    module = _collector()
    monkeypatch.setattr(module, "service_active", lambda _name: 1.0)
    seen: list[str] = []

    def fake(url: str) -> tuple[int, object, bytes]:
        if url.endswith("/readyz"):
            seen.append(url)
            return code, {}, json.dumps(body).encode()
        raise OSError("offline")

    monkeypatch.setattr(module, "request", fake)
    out = tmp_path / "relay.prom"
    monkeypatch.setenv("RELAY_MONITOR_DOMAIN", "relay.example.org")
    monkeypatch.setenv("RELAY_MONITOR_TEXTFILE", str(out))
    monkeypatch.setenv("RELAY_MONITOR_AUDIT_ANCHOR", str(tmp_path / "anchor.json"))
    monkeypatch.delenv("RELAY_MONITOR_READY_URL", raising=False)
    assert module.main() == 0
    assert seen == ["http://127.0.0.1:8080/readyz"]
    assert f"relay_app_ready {expected:.6f}" in out.read_text()
