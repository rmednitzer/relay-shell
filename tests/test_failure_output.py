"""Failed calls keep the end of their output; lost SSH outcomes are named (ADR 0018).

Covers the tail-keeping truncation (`util.truncate_keep_tail`), the bounded
capture both executors share (`util.CaptureBudget` / `StreamCapture`), the SSH
executor's failure paths (partial output on timeout, `OutcomeUnknownError` after
a connection loss, a refused channel staying an ordinary error) and how the
runner and `ssh_fanout` apply them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import asyncssh
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from helpers import text
from relay_shell.config import Settings
from relay_shell.errors import OutcomeUnknownError
from relay_shell.inventory import Inventory
from relay_shell.server import build_server
from relay_shell.sshpool import SshPool
from relay_shell.util import CaptureBudget, truncate_keep_tail

_MARK = "\n\n[TRUNCATED - "

# --- truncate_keep_tail ------------------------------------------------------

_TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=512)
_LIMIT = st.integers(min_value=1, max_value=4096)


def _split(out: str) -> tuple[str, str, str]:
    head, rest = out.split(_MARK, 1)
    marker, tail = rest.split("]\n\n", 1)
    return head, marker, tail


@settings(max_examples=300, deadline=None)
@given(_TEXT, _LIMIT)
def test_keep_tail_output_is_valid_utf8(value: str, limit: int) -> None:
    truncate_keep_tail(value, limit).encode("utf-8")  # must not raise


@settings(max_examples=300, deadline=None)
@given(_TEXT, _LIMIT)
def test_keep_tail_passthrough_within_limit(value: str, limit: int) -> None:
    if len(value.encode("utf-8")) <= limit:
        assert truncate_keep_tail(value, limit) == value


@settings(max_examples=300, deadline=None)
@given(_TEXT, _LIMIT)
def test_keep_tail_bounds_and_names_both_parts(value: str, limit: int) -> None:
    raw = value.encode("utf-8")
    if len(raw) <= limit:
        return
    head, marker, tail = _split(truncate_keep_tail(value, limit))
    assert marker.startswith(f"{len(raw)} bytes total, ")
    shown_head = int(marker.split(", ", 1)[1].split(" head", 1)[0])
    shown_tail = int(marker.split(" + ", 1)[1].split(" tail", 1)[0])
    assert shown_head + shown_tail <= limit
    # The head is a byte prefix of the input and the tail a byte suffix.
    assert raw.startswith(raw[:shown_head])
    if shown_tail:
        assert raw.endswith(raw[len(raw) - shown_tail :])
        assert tail.encode("utf-8") == raw[len(raw) - shown_tail :]
    assert head.encode("utf-8", "replace").startswith(raw[: max(shown_head - 3, 0)])


def test_keep_tail_keeps_the_final_error_line() -> None:
    lines = "\n".join(f"step {i} ok" for i in range(5000)) + "\nerror: disk full\n"
    out = truncate_keep_tail(lines, 4096)
    assert out.startswith("step 0 ok\n")
    assert out.endswith("error: disk full\n")
    # The tail starts on a whole line, not inside one.
    assert out.split("]\n\n", 1)[1].startswith("step ")


def test_keep_tail_starts_tail_on_a_whole_character() -> None:
    out = truncate_keep_tail("é" * 3000, 1001)
    assert "�" not in _split(out)[2]


# --- CaptureBudget / StreamCapture --------------------------------------------


def test_capture_under_cap_keeps_everything() -> None:
    cap = CaptureBudget(100)
    s = cap.stream()
    s.feed(b"hello")
    assert s.text(keep_tail=True) == s.text(keep_tail=False) == "hello"


def test_capture_success_view_is_the_head_only() -> None:
    cap = CaptureBudget(64)
    s = cap.stream()
    s.feed(b"a" * 1000 + b"END")
    assert s.text(keep_tail=False) == "a" * 64
    assert s.seen == 1003


def test_capture_failure_view_names_the_gap() -> None:
    cap = CaptureBudget(64)  # tail cap 8
    s = cap.stream()
    s.feed(b"h" * 64)
    s.feed(b"m" * 1000)
    s.feed(b"T" * 8)
    out = s.text(keep_tail=True)
    assert out == "h" * 64 + "\n\n[... 1000 bytes not kept ...]\n\n" + "T" * 8


def test_capture_contiguous_tail_has_no_marker() -> None:
    cap = CaptureBudget(64)
    s = cap.stream()
    s.feed(b"h" * 64 + b"abc")  # 3 bytes past the head, within the 8-byte tail
    assert s.text(keep_tail=True) == "h" * 64 + "abc"


def test_capture_head_budget_is_shared_and_tails_are_bounded() -> None:
    cap = CaptureBudget(80)
    out, err = cap.stream(), cap.stream()
    out.feed(b"o" * 60)
    err.feed(b"e" * 60)  # only 20 head bytes left for stderr
    out.feed(b"O" * 500)
    err.feed(b"E" * 500)
    assert cap.kept == 80
    kept = out.text(keep_tail=False) + err.text(keep_tail=False)
    assert len(kept) == 80
    # Each stream's tail is at most cap // 8 bytes.
    assert out.text(keep_tail=True).endswith("O" * 10)
    assert err.text(keep_tail=True).endswith("E" * 10)
    assert "O" * 11 not in out.text(keep_tail=True)


def test_capture_without_cap_keeps_everything() -> None:
    s = CaptureBudget(None).stream()
    s.feed(b"x" * 100_000)
    assert len(s.text(keep_tail=True)) == 100_000


# --- SshPool.run failure paths ------------------------------------------------

_CK: dict[str, object] = {"user": "", "port": 0, "key_path": "", "known_hosts": "", "jump": ""}


def _make_pool(tmp_path: Path) -> SshPool:
    cfg = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        ssh_connect_timeout=5,
        ssh_keepalive=0,
    )
    return SshPool(settings=cfg, inventory=Inventory(str(tmp_path / "no_ssh_config"), "").load())


class _Stream:
    def __init__(self, chunks: list[bytes], then: BaseException | None = None, hang=False) -> None:
        self._chunks = list(chunks)
        self._then = then
        self._hang = hang

    async def read(self, _n: int) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        if self._then is not None:
            raise self._then
        if self._hang:
            import asyncio

            await asyncio.sleep(30)
        return b""


class _Proc:
    def __init__(self, out: _Stream, err: _Stream, exit_status: int | None) -> None:
        self.stdout = out
        self.stderr = err
        self.exit_status = exit_status
        self.terminated = False

    async def wait_closed(self) -> None:
        return None

    def terminate(self) -> None:
        self.terminated = True

    def close(self) -> None:
        pass


class _Conn:
    def __init__(self, proc: _Proc | None = None, refuse: BaseException | None = None) -> None:
        self._proc = proc
        self._refuse = refuse

    def is_closed(self) -> bool:
        return False

    def close(self) -> None:
        pass

    async def create_session(self, _factory: object, *a: object, **k: object) -> tuple[None, _Proc]:
        return None, await self.create_process(*a, **k)

    async def create_process(self, *_a: object, **_k: object) -> _Proc:
        if self._refuse is not None:
            raise self._refuse
        assert self._proc is not None
        return self._proc


def _patch_connect(monkeypatch: pytest.MonkeyPatch, conn: _Conn) -> None:
    async def fake_connect(*_a: object, **_k: object) -> _Conn:
        return conn

    monkeypatch.setattr(asyncssh, "connect", fake_connect)


async def test_ssh_failure_keeps_the_tail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = _Stream([b"start\n" + b"x" * 9000 + b"\nlast error line\n"])
    _patch_connect(monkeypatch, _Conn(_Proc(out, _Stream([]), exit_status=1)))
    body, code = await _make_pool(tmp_path).run(
        "h1.example", "build", timeout=10, connect_kwargs=_CK, max_output_bytes=1024
    )
    assert code == 1
    assert body.startswith("start\n")
    assert body.endswith("last error line\n")
    assert "bytes not kept" in body


async def test_ssh_success_over_cap_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _Stream([b"start\n" + b"x" * 9000 + b"\nlast line\n"])
    _patch_connect(monkeypatch, _Conn(_Proc(out, _Stream([]), exit_status=0)))
    body, code = await _make_pool(tmp_path).run(
        "h1.example", "cat", timeout=10, connect_kwargs=_CK, max_output_bytes=1024
    )
    assert code == 0
    assert "last line" not in body
    assert "bytes not kept" not in body


async def test_ssh_timeout_returns_partial_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proc = _Proc(_Stream([b"phase 1 done\n"], hang=True), _Stream([], hang=True), None)
    _patch_connect(monkeypatch, _Conn(proc))
    body, code = await _make_pool(tmp_path).run(
        "h1.example", "slow", timeout=1, connect_kwargs=_CK, max_output_bytes=1024
    )
    assert code is None
    assert body.startswith("[TIMEOUT after 1s] outcome unknown")
    assert body.endswith("\nphase 1 done\n")
    assert proc.terminated


async def test_ssh_connection_loss_mid_command_is_outcome_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lost = asyncssh.ConnectionLost("connection reset")
    proc = _Proc(_Stream([b"partial\n"], then=lost), _Stream([]), None)
    _patch_connect(monkeypatch, _Conn(proc))
    with pytest.raises(OutcomeUnknownError) as info:
        await _make_pool(tmp_path).run("h1.example", "deploy", timeout=10, connect_kwargs=_CK)
    msg = str(info.value)
    assert "ConnectionLost" in msg
    assert "outcome unknown" in msg and "before retrying a mutation" in msg


async def test_ssh_connection_loss_while_starting_is_outcome_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The exec request may already have reached the server: not a definite failure.
    _patch_connect(monkeypatch, _Conn(refuse=asyncssh.ConnectionLost("gone")))
    with pytest.raises(OutcomeUnknownError):
        await _make_pool(tmp_path).run("h1.example", "deploy", timeout=10, connect_kwargs=_CK)


async def test_ssh_refused_channel_is_an_ordinary_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A refusal before dispatch proves the command did not run.
    refused = asyncssh.ChannelOpenError(asyncssh.OPEN_CONNECT_FAILED, "refused")
    _patch_connect(monkeypatch, _Conn(refuse=refused))
    with pytest.raises(asyncssh.ChannelOpenError):
        await _make_pool(tmp_path).run("h1.example", "deploy", timeout=10, connect_kwargs=_CK)


# --- the runner and ssh_fanout --------------------------------------------------


async def test_runner_keeps_the_tail_of_a_failed_command_without_flagging_it(
    settings: Settings,
) -> None:
    mcp = build_server(settings)
    cmd = "for i in $(seq 1 3000); do echo line-$i; done; echo 'fatal: boom'; exit 4"
    result = await mcp.call_tool("shell_exec", {"command": cmd, "max_output": 1024})
    body = text(result.content)
    assert body.startswith("[exit 4]\nline-1\n")
    assert body.rstrip().endswith("fatal: boom")
    assert " head + " in body and " tail shown]" in body
    # A non-zero exit is the command's result, not a failed call (ADR 0016).
    assert result.is_error is False


async def test_runner_success_truncation_is_head_only(settings: Settings) -> None:
    mcp = build_server(settings)
    result = await mcp.call_tool("shell_exec", {"command": "seq 1 3000", "max_output": 1024})
    body = text(result.content)
    assert "[TRUNCATED - " in body and " head + " not in body
    assert "\n3000" not in body


async def test_fanout_does_not_call_a_lost_outcome_unreachable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inv = tmp_path / "inv.json"
    inv.write_text(json.dumps({"host-a": {"hostname": "a"}, "host-b": {"hostname": "b"}}))
    cfg = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory=str(inv),
        auth_state_dir=str(tmp_path / "oauth"),
    )

    async def fake_run(_self: Any, host: str, _cmd: str, **_k: Any) -> tuple[str, int | None]:
        if host == "host-b":
            raise OutcomeUnknownError("the SSH connection failed after the command was requested")
        return ("x" * 50_000 + "\nhost-a failed here", 1)

    monkeypatch.setattr(SshPool, "run", fake_run)
    mcp = build_server(cfg)
    payload = json.loads(text((await mcp.call_tool("ssh_fanout", {"command": "x"})).content))
    by_host = {r["host"]: r for r in payload["results"]}
    assert "UNREACHABLE" not in by_host["host-b"]["output"]
    assert by_host["host-b"]["output"].startswith("[ERROR: OutcomeUnknownError: ")
    assert by_host["host-a"]["output"].endswith("host-a failed here")
