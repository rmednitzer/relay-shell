"""Exercise the shipped edge with Caddy on loopback and a recording upstream."""

from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _caddy(tmp_path: Path) -> str:
    """A Caddy that understands ``persist_config``, or skip (the apt package is 2.6)."""
    caddy = os.environ.get("CADDY_BINARY") or shutil.which("caddy")
    if not caddy:
        pytest.skip("requires Caddy on PATH or CADDY_BINARY")
    probe = tmp_path / "probe.Caddyfile"
    probe.write_text("{\n\tpersist_config off\n}\n")
    adapted = subprocess.run(
        [caddy, "adapt", "--config", str(probe), "--adapter", "caddyfile"],
        capture_output=True,
        check=False,
    )
    if adapted.returncode != 0:
        pytest.skip("requires a Caddy that supports the persist_config global option (2.7+)")
    return caddy


@contextmanager
def _edge(
    tmp_path: Path,
    caddy: str,
    *,
    allowlisted: bool,
    upstream_handler: type[BaseHTTPRequestHandler],
    tls: bool = False,
) -> Iterator[tuple[int, Path]]:
    """Run the shipped Caddyfile on a free port in front of ``upstream_handler``."""
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), upstream_handler)
    thread = Thread(target=upstream.serve_forever, daemon=True)
    thread.start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    env = {key: value for key, value in os.environ.items() if not key.startswith("RELAY_SHELL_")}
    scheme = "https" if tls else "http"
    env.update(
        HOME=str(tmp_path),
        XDG_CONFIG_HOME=str(tmp_path / "config"),
        XDG_DATA_HOME=str(tmp_path / "data"),
        RELAY_SHELL_EDGE_DOMAIN=f"{scheme}://127.0.0.1:{port}",
        RELAY_SHELL_EDGE_ACME_CA="https://127.0.0.1:1/directory",
        RELAY_SHELL_EDGE_ACME_EMAIL="test@example.org",
        RELAY_SHELL_EDGE_UPSTREAM=f"127.0.0.1:{upstream.server_port}",
    )
    if not allowlisted:
        # The loopback test client is outside this allowlist.
        env["RELAY_SHELL_EDGE_CLIENT_CIDRS"] = "192.0.2.0/24"
    template = (ROOT / "deploy" / "Caddyfile").read_text()
    # Keep routing unchanged. Never install a test root or use a public CA.
    options = "admin off\n\tpersist_config off"
    site = "bind 127.0.0.1"
    if tls:
        options += "\n\tskip_install_trust\n\tauto_https disable_redirects"
        site += "\n\ttls internal"
    marker = "{$RELAY_SHELL_EDGE_DOMAIN} {"
    assert template.count(marker) == template.count("{\n\temail") == 1
    template = template.replace("{\n\temail", "{\n\t" + options + "\n\temail", 1)
    template = template.replace(marker, marker + "\n\t" + site, 1)
    access_log = tmp_path / "access.log"
    template = template.replace("/var/log/caddy/relay-shell-access.log", access_log.as_posix())
    config = tmp_path / "Caddyfile"
    config.write_text(template)
    with (tmp_path / "caddy.log").open("w+") as log:
        process = subprocess.Popen(
            [caddy, "run", "--config", str(config), "--adapter", "caddyfile"],
            env=env,
            stdout=log,
            stderr=log,
        )
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5) as conn:
                        if tls:
                            with _test_trust(tmp_path).wrap_socket(
                                conn, server_hostname="127.0.0.1"
                            ):
                                pass
                        break
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        log.seek(0)
                        pytest.fail(f"Caddy did not start: {log.read()}")
                    time.sleep(0.05)
            yield port, access_log
        finally:
            process.terminate()
            process.wait(timeout=10)
            upstream.shutdown()
            upstream.server_close()
            thread.join(timeout=5)


def _test_trust(tmp_path: Path) -> ssl.SSLContext:
    trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trust.minimum_version = ssl.TLSVersion.TLSv1_2
    trust.load_verify_locations(tmp_path / "data/caddy/pki/authorities/local/root.crt")
    return trust


def _recording_upstream(received: list[tuple[str, int]]) -> type[BaseHTTPRequestHandler]:
    class Upstream(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            received.append((self.path, len(body)))
            if self.path.split("?", 1)[0] == "/authorize":
                self.send_response(302)
                self.send_header("Location", "https://client.example/cb?code=SECRETCODE&state=s")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"upstream")

        do_POST = do_GET = _handle

        def log_message(self, format: str, *args: object) -> None:
            pass

    return Upstream


@pytest.mark.parametrize("allowlisted", [False, True])
def test_local_tls_trust_and_routing(tmp_path: Path, allowlisted: bool) -> None:
    caddy = _caddy(tmp_path)
    received: list[tuple[str, int]] = []
    public = "/.well-known/oauth-authorization-server"
    with _edge(
        tmp_path,
        caddy,
        allowlisted=allowlisted,
        upstream_handler=_recording_upstream(received),
        tls=True,
    ) as (port, _log):
        # The same endpoint must fail without this test's private trust root.
        empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        empty.minimum_version = ssl.TLSVersion.TLSv1_2
        untrusted = HTTPSConnection("127.0.0.1", port, context=empty, timeout=5)
        try:
            with pytest.raises(ssl.SSLCertVerificationError):
                untrusted.request("GET", public)
        finally:
            untrusted.close()
        assert received == []

        trust = _test_trust(tmp_path)
        for path, expected in ((public, 200), ("/mcp", 200 if allowlisted else 403)):
            connection = HTTPSConnection("127.0.0.1", port, context=trust, timeout=5)
            try:
                connection.request("GET", path)
                reply = connection.getresponse()
                assert reply.status == expected
                assert reply.getheader("Strict-Transport-Security") == (
                    "max-age=63072000; includeSubDomains; preload"
                )
                assert reply.read() == (b"Forbidden" if expected == 403 else b"upstream")
            finally:
                connection.close()
    assert received == ([(public, 0), ("/mcp", 0)] if allowlisted else [(public, 0)])


@pytest.mark.parametrize("allowlisted", [False, True])
def test_mcp_edge_cidr_gate(tmp_path: Path, allowlisted: bool) -> None:
    caddy = _caddy(tmp_path)
    received: list[tuple[str, int]] = []
    paths = ["/mcp", "/mcp/", "/metrics", "/healthz", "/readyz", "/.well-known/other"]
    with _edge(
        tmp_path, caddy, allowlisted=allowlisted, upstream_handler=_recording_upstream(received)
    ) as (port, _log):
        for path in paths:
            conn = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("POST", path, headers={"X-Forwarded-For": "192.0.2.1"})
                response = conn.getresponse()
                assert response.status == (200 if allowlisted else 403)
                assert response.read() == (b"upstream" if allowlisted else b"Forbidden")
            finally:
                conn.close()
    assert [p for p, _ in received] == (paths if allowlisted else [])


@pytest.mark.parametrize("allowlisted", [False, True])
def test_public_oauth_paths_cap_the_request_body(tmp_path: Path, allowlisted: bool) -> None:
    """A14-D10: every public handle caps a known-length body, regardless of source."""
    caddy = _caddy(tmp_path)
    received: list[tuple[str, int]] = []
    paths = (
        "/authorize",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/register",
        "/token",
        "/revoke",
    )
    limit = 64_000  # Caddy parses 64KB as decimal bytes.
    with _edge(
        tmp_path, caddy, allowlisted=allowlisted, upstream_handler=_recording_upstream(received)
    ) as (port, _log):
        # Use the same synthetic POST even for discovery. This tests routing
        # and body size independently of the OAuth server's method checks.
        for path in paths:
            accepted = 302 if path == "/authorize" else 200
            for size in (1024, limit, limit + 1, 68 * 1024):
                expected = accepted if size <= limit else 413
                conn = HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("POST", path, body=b"x" * size)
                    assert conn.getresponse().status == expected, (path, size)
                finally:
                    conn.close()
    assert {(p, n) for p in paths for n in (1024, limit)} <= set(received)
    assert all(n <= limit for _, n in received)


def test_access_log_does_not_record_the_authorize_redirect_target(tmp_path: Path) -> None:
    """A14-D10: the 302 Location carries the authorization code."""
    caddy = _caddy(tmp_path)
    received: list[tuple[str, int]] = []
    with _edge(
        tmp_path, caddy, allowlisted=False, upstream_handler=_recording_upstream(received)
    ) as (port, access_log):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", "/authorize?client_id=c&state=s")
            response = conn.getresponse()
            response.read()
            assert response.status == 302
            assert "SECRETCODE" in response.getheader("Location", "")  # the client still gets it
        finally:
            conn.close()
        deadline = time.monotonic() + 5
        while not (access_log.exists() and access_log.read_text()) and time.monotonic() < deadline:
            time.sleep(0.05)
    text = access_log.read_text()
    assert text, "no access log line was written"
    assert "SECRETCODE" not in text
    record = json.loads(text.splitlines()[-1])
    assert "Location" not in (record.get("resp_headers") or {})


def test_only_the_access_log_filters_state_and_session_ids(tmp_path: Path) -> None:
    caddy = _caddy(tmp_path)
    received: list[tuple[str, str | None]] = []

    class Upstream(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            received.append((self.path, self.headers.get("Mcp-Session-Id")))
            self.send_response(200)
            self.send_header("MCP-Session-ID", "response-fixture")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            pass

    query = "/authorize?client_id=client-fixture&state=state-one&%73tate=state-two"
    with _edge(tmp_path, caddy, allowlisted=True, upstream_handler=Upstream) as (port, access_log):
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(
                "GET",
                query,
                headers={
                    "mCp-session-ID": "request-fixture",
                    "Referer": (
                        "https://relay.example.org/authorize"
                        "?state=referrer-state&client_id=client-fixture"
                    ),
                },
            )
            response = conn.getresponse()
            response.read()
            assert response.status == 200
            assert response.getheader("Mcp-Session-Id") == "response-fixture"
        finally:
            conn.close()
        deadline = time.monotonic() + 5
        while not (access_log.exists() and access_log.read_text()) and time.monotonic() < deadline:
            time.sleep(0.05)
    assert received == [(query, "request-fixture")]
    text = access_log.read_text()
    record = json.loads(text.splitlines()[-1])
    assert record["status"] == 200
    assert record["request"]["uri"] == "/authorize?client_id=client-fixture"
    assert record["request"]["headers"]["Referer"] == [
        "https://relay.example.org/authorize?client_id=client-fixture"
    ]
    markers = ("state-one", "state-two", "referrer-state", "request-fixture", "response-fixture")
    for marker in markers:
        assert marker not in text
