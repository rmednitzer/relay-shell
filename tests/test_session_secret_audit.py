"""Input typed at a secret prompt must not reach the audit log (audit H5, M6).

Regression: ``session_send`` audited its ``data`` argument after keyword
redaction only. A password typed at a ``sudo`` prompt has no keyword, so it was
written verbatim to a log meant to be shipped off-host, and the tool docs
recommend exactly that workflow.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shlex
import shutil
import sys
import tempfile
import termios
import time
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from relay_shell.approval import CHALLENGE_PREFIX
from relay_shell.config import Settings
from relay_shell.server import build_server
from relay_shell.sessions import SessionRegistry, _looks_like_secret_prompt

# A prompt with echo off, exactly like sudo / ssh / passwd while reading a secret.
_PROMPT_CMD = "/bin/sh -c 'printf \"[sudo] password for bob: \"; stty -echo; read x; echo done'"
# Echo off but no recognisable prompt text: only the terminal state gives it away.
_SILENT_CMD = "/bin/sh -c 'stty -echo; sleep 30'"
_SECRET = "hunter2-S3cr3tV4lue"


def _text(result: Any) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


def _sid(spawn_out: str) -> str:
    match = re.search(r"session (\S+) started", spawn_out)
    assert match, spawn_out
    return match.group(1)


def _audit(settings: Settings) -> list[dict[str, Any]]:
    path = Path(settings.audit_path)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


async def _wait_for(reg: SessionRegistry, sid: str, needle: str) -> None:
    deadline = time.monotonic() + 5
    seen = ""
    while needle not in seen and time.monotonic() < deadline:
        seen += await reg.recv(sid, 0.2, 4096)
    assert needle in seen, seen


@pytest.mark.parametrize(
    ("tail", "expected"),
    [
        (b"[sudo] password for bob: ", True),
        (b"Password:", True),
        (b"Enter passphrase for key '/home/u/.ssh/id_ed25519': ", True),
        (b"\x1b[1mPassword\x1b[0m: ", True),  # ANSI-decorated
        (b"Verification code: ", True),
        (b"line one\r\nPassword: ", True),  # only the last line counts
        (b"Password: ok\r\nuser@host:~$ ", False),  # prompt already answered
        (b"user@host:~$ ", False),
        (b"the password policy requires 12 characters\r\n", False),
        (b"", False),
        (b"[sudo] password for bob: ******", True),  # masked echo of a partial secret
        (b"Password: ****\r\n", False),  # the masked line was submitted
        (b"Password: ok**", False),  # only the mask is ignored, not what precedes it
        (b"Password: \xe2\x97\x8f\xe2\x97\x8f", True),  # fish's mask character
        (b"\rPassword: \x1b[K\r\x1b[10C", True),  # fish redraws, then moves the cursor back
        (b"\x1b[1mPassword:\x1b(B\x1b[m ", True),  # character-set reset (tmux)
        (b"Password:\x1b=\x1b> ", True),  # keypad mode
        (b"Password: \r\n\r", False),  # the line was submitted
        (b"Password: **\x08 \x08\x08 \x08", True),  # the masked echo was erased again
    ],
)
def test_secret_prompt_detection(tail: bytes, expected: bool) -> None:
    assert _looks_like_secret_prompt(tail) is expected


async def test_registry_flags_a_password_prompt_and_clears_it_on_send() -> None:
    reg = SessionRegistry(4, 60, 65536)
    sess = None
    try:
        from relay_shell.sessions import LocalPtyTransport

        transport = await LocalPtyTransport.spawn(
            ["/bin/sh", "-c", 'printf "Password: "; read x; echo got'],
            cwd=None,
            env={"PATH": "/usr/bin:/bin"},
            cols=80,
            rows=24,
        )
        sess = await reg.add(kind="local", title="t", transport=transport, cols=80, rows=24)
        await _wait_for(reg, sess.id, "Password:")
        assert await reg.awaiting_secret(sess.id) is True
        await reg.send(sess.id, b"anything\n")
        assert await reg.awaiting_secret(sess.id) is False  # the prompt was answered
    finally:
        await reg.shutdown()


async def test_registry_detects_echo_off_without_any_prompt_text() -> None:
    from relay_shell.sessions import LocalPtyTransport

    reg = SessionRegistry(4, 60, 65536)
    try:
        transport = await LocalPtyTransport.spawn(
            ["/bin/sh", "-c", "stty -echo; sleep 30"],
            cwd=None,
            env={"PATH": "/usr/bin:/bin"},
            cols=80,
            rows=24,
        )
        sess = await reg.add(kind="local", title="t", transport=transport, cols=80, rows=24)
        deadline = time.monotonic() + 5
        # Polling a kernel tty flag: there is no event to wait on.
        while not await reg.awaiting_secret(sess.id) and time.monotonic() < deadline:  # noqa: ASYNC110
            await asyncio.sleep(0.05)
        assert await reg.awaiting_secret(sess.id) is True
    finally:
        await reg.shutdown()


async def test_unknown_session_is_not_a_secret_prompt() -> None:
    assert await SessionRegistry(1, 60, 1024).awaiting_secret("nope") is False


async def test_typed_secret_is_withheld_from_the_audit_log(settings: Settings) -> None:
    mcp = build_server(settings)
    sid = _sid(_text(await mcp.call_tool("shell_spawn", {"command": _PROMPT_CMD})))
    try:
        await asyncio.sleep(0.5)  # let the prompt render
        await mcp.call_tool("session_send", {"session_id": sid, "data": _SECRET})
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})

    raw = Path(settings.audit_path).read_text(encoding="utf-8")
    assert _SECRET not in raw
    (rec,) = [r for r in _audit(settings) if r["tool"] == "session_send"]
    assert rec["args"]["data"] == "[REDACTED: secret prompt]"
    assert rec["args"]["data_len"] == len(_SECRET)
    assert rec["args"]["session_id"] == sid


async def test_a_direct_reader_can_turn_off_echo_on_dev_tty(settings: Settings) -> None:
    mcp = build_server(settings)
    script = (
        "exec 3<>/dev/tty || exit 1; stty -echo <&3 || exit 2; "
        "printf ready >&3; read -r answer <&3; stty echo <&3; printf complete >&3"
    )
    try:
        sid = await _open(mcp, shlex.join(["/bin/sh", "-c", script]), "ready")
        assert (await _send(mcp, sid, _SECRET))["data"] == "[REDACTED: secret prompt]"
        output = ""
        async with asyncio.timeout(5):
            while "complete" not in output:
                output += await mcp.relay.sessions.recv(sid, 1, 4096)
                assert "ended" not in output
        assert _SECRET not in output
        assert _SECRET not in Path(settings.audit_path).read_text(encoding="utf-8")
    finally:
        await mcp.relay.sessions.shutdown()


async def test_typed_secret_with_echo_off_and_no_prompt_text_is_withheld(
    settings: Settings,
) -> None:
    mcp = build_server(settings)
    sid = _sid(_text(await mcp.call_tool("shell_spawn", {"command": _SILENT_CMD})))
    try:
        await asyncio.sleep(0.5)
        await mcp.call_tool("session_send", {"session_id": sid, "data": _SECRET})
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})
    assert _SECRET not in Path(settings.audit_path).read_text(encoding="utf-8")


async def test_ordinary_input_is_still_audited_verbatim(settings: Settings) -> None:
    """Compatibility: a normal command typed into a session is recorded as before."""
    mcp = build_server(settings)
    sid = _sid(_text(await mcp.call_tool("shell_spawn", {"command": "/bin/sh"})))
    try:
        await asyncio.sleep(0.3)
        await mcp.call_tool("session_send", {"session_id": sid, "data": "echo hello-world"})
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})
    (rec,) = [r for r in _audit(settings) if r["tool"] == "session_send"]
    assert rec["args"]["data"] == "echo hello-world"
    assert "data_len" not in rec["args"]


async def test_hash_mode_never_records_typed_content(settings: Settings) -> None:
    from relay_shell.util import sha256_hex

    mcp = build_server(settings.model_copy(update={"audit_session_input": "hash"}))
    sid = _sid(_text(await mcp.call_tool("shell_spawn", {"command": "/bin/sh"})))
    try:
        await asyncio.sleep(0.3)
        await mcp.call_tool("session_send", {"session_id": sid, "data": "echo hello-world"})
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})
    raw = Path(settings.audit_path).read_text(encoding="utf-8")
    assert "hello-world" not in raw
    (rec,) = [r for r in _audit(settings) if r["tool"] == "session_send"]
    assert "data" not in rec["args"]
    assert rec["args"]["data_len"] == len("echo hello-world")
    assert rec["args"]["data_sha256"] == sha256_hex("echo hello-world")


def test_audit_session_input_rejects_unknown_values(settings: Settings) -> None:
    with pytest.raises(ValueError, match="audit_session_input"):
        Settings(audit_session_input="full")
    assert Settings(audit_session_input=" HASH ").audit_session_input == "hash"


# --- M6: the identity used by transfers, forwards and spawns is audited -------


async def test_transfer_forward_and_spawn_audit_the_connection_identity(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mcp = build_server(settings)
    relay = mcp.relay  # type: ignore[attr-defined]

    async def boom(*_a: object, **_k: object) -> Any:
        raise OSError("no network in this test")

    monkeypatch.setattr(relay.ssh, "connect", boom)
    ident = {
        "user": "deploy",
        "port": 2222,
        "key_path": "/keys/id_a",
        "jump": "bastion.example",
        "known_hosts": "strict",
    }
    local = tmp_path / "f"
    local.write_text("x")
    await mcp.call_tool(
        "ssh_upload",
        {
            "host": "h",
            "local_path": str(local),
            "remote_path": "/r",
            "recursive": True,
            **ident,
        },
    )
    await mcp.call_tool(
        "ssh_download", {"host": "h", "remote_path": "/r", "local_path": str(local), **ident}
    )
    await mcp.call_tool("ssh_forward", {"host": "h", "spec": "D:1080", **ident})
    await mcp.call_tool("ssh_spawn", {"host": "h", **ident})

    by_tool = {r["tool"]: r["args"] for r in _audit(settings)}
    for tool in ("ssh_upload", "ssh_download", "ssh_forward", "ssh_spawn"):
        args = by_tool[tool]
        assert args["user"] == "deploy", tool
        assert args["port"] == 2222, tool
        assert args["key_path"] == "/keys/id_a", tool
        assert args["jump"] == "bastion.example", tool
        assert args["known_hosts"] == "strict", tool
    assert by_tool["ssh_upload"]["recursive"] is True
    assert by_tool["ssh_download"]["recursive"] is False


async def test_hash_mode_withholds_the_digest_at_a_secret_prompt(settings: Settings) -> None:
    # An unsalted SHA-256 of a typed password is brute-forceable from the audit log.
    from relay_shell.util import sha256_hex

    mcp = build_server(settings.model_copy(update={"audit_session_input": "hash"}))
    sid = _sid(_text(await mcp.call_tool("shell_spawn", {"command": _PROMPT_CMD})))
    try:
        await asyncio.sleep(0.5)
        await mcp.call_tool("session_send", {"session_id": sid, "data": _SECRET})
    finally:
        await mcp.call_tool("session_kill", {"session_id": sid})
    raw = Path(settings.audit_path).read_text(encoding="utf-8")
    assert _SECRET not in raw and sha256_hex(_SECRET) not in raw
    (rec,) = [r for r in _audit(settings) if r["tool"] == "session_send"]
    assert "data_sha256" not in rec["args"]
    assert rec["args"]["data_len"] == len(_SECRET)


# --- ECHO off is not a secret prompt: line editors keep it off while they wait ---

_BASH = "bash --noprofile --norc -i"
# Quoted in two halves so that the echo of a typed command never contains the marker.
_PS1_ENV = json.dumps({"PS1": "ready> ", "TERM": "xterm-256color"})


async def _open(mcp: Any, command: str, ready: str = "", env_json: str = _PS1_ENV) -> str:
    """Spawn ``command`` and wait until its output shows ``ready``."""
    sid = _sid(
        _text(await mcp.call_tool("shell_spawn", {"command": command, "env_json": env_json}))
    )
    if ready:
        await _wait_for(mcp.relay.sessions, sid, ready)
    return sid


def _runtime_env(tmp_path: Path) -> str:
    """The same, with a private place for what a shell writes while it runs (fish)."""
    own = {"TMPDIR": str(tmp_path), "XDG_RUNTIME_DIR": str(tmp_path)}
    return json.dumps(json.loads(_PS1_ENV) | own)


async def _until_secret(reg: SessionRegistry, sid: str) -> None:
    deadline = time.monotonic() + 5
    # Polling a kernel tty state: there is no event to wait on.
    while not await reg.awaiting_secret(sid) and time.monotonic() < deadline:  # noqa: ASYNC110
        await asyncio.sleep(0.05)
    assert await reg.awaiting_secret(sid)


async def _send(mcp: Any, sid: str, data: str, *, enter: bool = True) -> dict[str, Any]:
    """Send through the tool and return the arguments of the audit record it wrote."""
    await mcp.call_tool("session_send", {"session_id": sid, "data": data, "enter": enter})
    records = _audit(mcp.relay.settings)
    args: dict[str, Any] = [r for r in records if r["tool"] == "session_send"][-1]["args"]
    return args


def _python_with_own_editor() -> str:
    """A Python whose REPL edits the line itself without the readline state (3.13+)."""
    if sys.version_info >= (3, 13):
        return sys.executable
    found = shutil.which("python3.13") or shutil.which("python3.14")
    if found is None:
        pytest.skip("needs Python 3.13 or newer")
    return found


async def test_input_at_an_idle_bash_and_a_nested_bash_is_recorded(settings: Settings) -> None:
    mcp = build_server(settings)
    try:
        sid = await _open(mcp, _BASH, "ready> ")
        assert (await _send(mcp, sid, "echo idle-$((1+1))"))["data"] == "echo idle-$((1+1))"
        await _wait_for(mcp.relay.sessions, sid, "idle-2")

        nested = "PS1='in''ner> ' " + _BASH
        assert (await _send(mcp, sid, nested))["data"] == nested
        await _wait_for(mcp.relay.sessions, sid, "inner> ")
        assert (await _send(mcp, sid, "echo nested"))["data"] == "echo nested"
    finally:
        await mcp.relay.sessions.shutdown()


async def test_input_at_an_idle_python_repl_is_recorded(settings: Settings) -> None:
    mcp = build_server(settings)
    command = f"{shlex.quote(_python_with_own_editor())} -I -q"
    try:
        sid = await _open(mcp, command, ">>>")
        assert (await _send(mcp, sid, "print(6*7)"))["data"] == "print(6*7)"
    finally:
        await mcp.relay.sessions.shutdown()


async def _wait_for_editor(fd: int) -> None:
    # Poll until the editor has left the cooked state the PTY starts in.
    deadline = time.monotonic() + 8
    while termios.tcgetattr(fd)[3] & termios.ECHO and time.monotonic() < deadline:  # noqa: ASYNC110
        await asyncio.sleep(0.05)
    assert not termios.tcgetattr(fd)[3] & termios.ECHO


@pytest.mark.parametrize(
    ("program", "args"),
    [("zsh", "-f -i"), ("fish", "--no-config"), ("node", "-i"), ("sqlite3", "")],
)
async def test_input_at_other_line_editors_is_recorded(
    settings: Settings, tmp_path: Path, program: str, args: str
) -> None:
    path = shutil.which(program)
    if path is None:
        pytest.skip(f"{program} is not installed")
    mcp = build_server(settings)
    try:
        command = f"{shlex.quote(path)} {args}"
        sid = await _open(mcp, command, env_json=_runtime_env(tmp_path))
        sess = await mcp.relay.sessions._get(sid)
        await _wait_for_editor(sess.transport._fd)
        assert (await _send(mcp, sid, "1"))["data"] == "1"
    finally:
        await mcp.relay.sessions.shutdown()


async def _withheld_then_recorded(mcp: Any, sid: str, *, enter: bool = True) -> None:
    """At a secret reader the input is withheld; the command after it is recorded."""
    args = await _send(mcp, sid, _SECRET, enter=enter)
    assert args["data"] == "[REDACTED: secret prompt]"
    assert args["data_len"] == len(_SECRET)
    await _wait_for(mcp.relay.sessions, sid, "ready> ")
    assert (await _send(mcp, sid, "echo after"))["data"] == "echo after"
    raw = Path(mcp.relay.settings.audit_path).read_text(encoding="utf-8")
    assert _SECRET[:6] not in raw and _SECRET[-6:] not in raw


@pytest.mark.parametrize(
    "reader",
    [
        "read -s -p 'Vault> ' v",
        "stty -echo; read v; stty echo",
        f"read -s -n {len(_SECRET)} -p 'Vault> ' v",
        f"{shlex.quote(sys.executable)} -I -c \"import getpass; getpass.getpass('Vault> ')\"",
    ],
    ids=["read-s", "stty-echo", "read-s-n", "getpass"],
)
async def test_a_secret_read_under_an_unknown_prompt_is_withheld(
    settings: Settings, reader: str
) -> None:
    assert not _looks_like_secret_prompt(b"Vault> ")
    mcp = build_server(settings)
    try:
        sid = await _open(mcp, _BASH, "ready> ")
        assert (await _send(mcp, sid, reader))["data"] == reader
        await _until_secret(mcp.relay.sessions, sid)
        # `read -n` returns at its count, so the Enter would be a line of its own.
        await _withheld_then_recorded(mcp, sid, enter="-n" not in reader)
    finally:
        await mcp.relay.sessions.shutdown()


_MASKED_READERS = {
    # One character at a time: the modes `sudo` with pwfeedback sets.
    "cbreak-without-iexten": ["/bin/sh", "-c", "stty -echo -icanon -iexten; sleep 30"],
    "getpass-echo-char": [
        "python3.14",
        "-I",
        "-c",
        "import getpass; getpass.getpass('Vault> ', echo_char='*')",
    ],
    "zsh-read-k": ["zsh", "-fc", "read -sk 40 'v?Vault> '"],
    "whiptail": ["whiptail", "--passwordbox", "Vault", "10", "40"],
    "dialog": ["dialog", "--passwordbox", "Vault", "10", "40"],
    "systemd-ask-password": ["systemd-ask-password", "--timeout=30", "Vault> "],
}


@pytest.mark.parametrize("name", list(_MASKED_READERS))
async def test_a_character_at_a_time_secret_reader_is_withheld(
    settings: Settings, name: str
) -> None:
    program, *args = _MASKED_READERS[name]
    path = shutil.which(program)
    if path is None:
        pytest.skip(f"{program} is not installed")
    mcp = build_server(settings)
    try:
        sid = await _open(mcp, shlex.join([path, *args]))
        await _until_secret(mcp.relay.sessions, sid)
        record = await _send(mcp, sid, _SECRET, enter=False)
        assert record["data"] == "[REDACTED: secret prompt]"
    finally:
        await mcp.relay.sessions.shutdown()


_COOKED = "ECHO ICANON ISIG IEXTEN ICRNL OPOST ONLCR"


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        # Measured while each program waits for input.
        (_COOKED, False),  # dash, `cat`, `input()`
        ("ICANON ISIG IEXTEN ICRNL OPOST ONLCR", True),  # read -s, getpass, sudo, su
        ("ICANON IEXTEN ICRNL OPOST ONLCR", True),  # mariadb -p
        ("ISIG IEXTEN ICRNL OPOST ONLCR", True),  # read -s -n, getpass echo_char
        ("ISIG ICRNL OPOST ONLCR", True),  # sudo pwfeedback
        ("ISIG IEXTEN OPOST", True),  # dialog, pinentry-curses
        ("ISIG ONLCR", True),  # whiptail
        ("ISIG IEXTEN OPOST ONLCR", False),  # bash, python 3.12, psql, sqlite3, gdb
        ("ISIG OPOST ONLCR", False),  # fish, irb
        ("ISIG IEXTEN ICRNL INLCR OPOST ONLCR", False),  # zsh
        ("ISIG ICRNL INLCR OPOST ONLCR", False),  # tcsh, pdb, python 3.13 basic REPL
        ("ISIG ICRNL ONLCR", False),  # python 3.13+ REPL
        ("IEXTEN ICRNL OPOST ONLCR", False),  # busybox sh
        ("IEXTEN OPOST ONLCR", False),  # ksh, mksh
        ("OPOST ONLCR", False),  # node, yash
        ("ONLCR", True),  # ssh and tmux clients, sudo with use_pty
        ("OPOST", True),  # vim, screen
        ("", True),  # nano, `stty raw -echo`
    ],
)
def test_terminal_state_that_reads_a_secret(state: str, expected: bool) -> None:
    from relay_shell.sessions import _termios_reads_secret

    iflags, oflags = ("ICRNL", "INLCR"), ("OPOST", "ONLCR")
    words = {"i": 0, "o": 0, "l": 0}
    for name in state.split():
        words["i" if name in iflags else "o" if name in oflags else "l"] |= getattr(termios, name)
    assert _termios_reads_secret(words["i"], words["o"], words["l"]) is expected


# --- A secret split over several sends ------------------------------------


class _PromptOnly:
    """A session without a local terminal (as over SSH): only its output tells."""

    returncode = None

    def __init__(self) -> None:
        self.sink: Any = None
        self.ready = asyncio.Event()

    async def write(self, data: bytes) -> None:
        pass

    def resize(self, cols: int, rows: int) -> None:
        pass

    def signal(self, sig: int) -> None:
        pass

    async def read_loop(self, sink: object) -> None:
        self.sink = sink
        self.ready.set()
        await asyncio.Event().wait()

    async def aclose(self) -> None:
        pass


async def _prompt_only(mcp: Any, output: bytes) -> tuple[str, _PromptOnly]:
    transport = _PromptOnly()
    sess = await mcp.relay.sessions.add(
        kind="ssh", title="t", transport=transport, cols=80, rows=24
    )
    await asyncio.wait_for(transport.ready.wait(), 2)
    transport.sink(output)
    return sess.id, transport


_WITHHELD = "[REDACTED: secret prompt]"


@pytest.mark.parametrize(
    ("first", "echo"),
    [
        ("hunter", b""),
        ("hunter", b"******"),  # masked echo, as `sudo` with pwfeedback prints it
        ("h" * 600, b"\x1b[>4;2m" + b"*" * 600 + b"\x1b[=5u"),
        ("h" * 400, b"*\x1b[A\r\r\n\r\n\r\n" * 400),  # fish redraws every wrapped line
        ("hunter", b"*\x08 \x08*"),  # ... after an erased character
        ("h" * 600, b"*" * 600),  # longer than the output kept for the prompt check
        ("h" * 1200, b"\xe2\x97\x8f" * 1200),  # ... and every piece ends inside a character
        ("hunter2-S3cr3t\nhunter", b""),  # one answer submitted, the repetition only begun
        ("h" * 80, b"\xe2\x97\x8f" * 80 + b"\r\r\n"),  # wrapped, as `fish` prints it
        ("h" * 400, b"\xe2\x97\x8f" * 400 + b"\x1b[A\x1b[A\r\r\n\r\n\x1b[50C"),
        ("h" * 80 + "\x15", b"*" * 80 + b"\r\n\x1b[A\r\x1b[10C\x1b[J"),  # wrapped, then erased
        ("wrong\x15", b""),  # Ctrl-U discards the line; the prompt stays
        ("wrong\x7f\x7f\x7f\x7f\x7f", b""),  # erased; the prompt stays
        ("", b""),  # an empty send answers nothing
    ],
)
async def test_the_rest_of_a_split_secret_is_withheld(
    settings: Settings, first: str, echo: bytes
) -> None:
    mcp = build_server(settings)
    try:
        sid, transport = await _prompt_only(mcp, b"Password: ")
        assert (await _send(mcp, sid, first, enter=False))["data"] == _WITHHELD
        # The terminal may cut the output anywhere, also inside a character or a sequence.
        for start in range(0, len(echo), 7):
            transport.sink(echo[start : start + 7])
        assert (await _send(mcp, sid, "2-S3cr3t", enter=False))["data"] == _WITHHELD
        assert (await _send(mcp, sid, "", enter=True))["data"] == _WITHHELD
        # The line is submitted: the next call is recorded, before any new output.
        assert (await _send(mcp, sid, "uptime"))["data"] == "uptime"
        assert "S3cr3t" not in Path(settings.audit_path).read_text(encoding="utf-8")
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    "shown",
    [
        b"user@host:~$ ",  # `read -s -n` returns at its count and prints nothing
        b"*" * 600 + b"\r\nuser@host:~$ ",
        b"*\r\r\n" * 400 + b"Continue? ",  # keep the new prompt on a separate line
        b"\r\n**** Welcome ****\r\n",
    ],
)
async def test_input_after_a_reader_that_needs_no_enter_is_recorded(
    settings: Settings, shown: bytes
) -> None:
    mcp = build_server(settings)
    try:
        sid, transport = await _prompt_only(mcp, b"Password: ")
        assert (await _send(mcp, sid, "hunter", enter=False))["data"] == _WITHHELD
        transport.sink(shown)
        assert (await _send(mcp, sid, "uptime"))["data"] == "uptime"
    finally:
        await mcp.relay.sessions.shutdown()


async def test_a_line_after_a_submitted_secret_is_not_taken_for_a_prompt(
    settings: Settings,
) -> None:
    mcp = build_server(settings)
    try:
        sid, transport = await _prompt_only(mcp, b"Password: ")
        assert (await _send(mcp, sid, "hunter", enter=False))["data"] == _WITHHELD
        assert (await _send(mcp, sid, "2-S3cr3t"))["data"] == _WITHHELD
        transport.sink(b"\r\nThese hosts still need a password:\r\n")
        assert (await _send(mcp, sid, "uptime"))["data"] == "uptime"
    finally:
        await mcp.relay.sessions.shutdown()


async def test_input_after_a_cancelled_prompt_is_recorded(settings: Settings) -> None:
    mcp = build_server(settings)
    try:
        sid, transport = await _prompt_only(mcp, b"Password: ")
        assert (await _send(mcp, sid, "\x03", enter=False))["data"] == _WITHHELD
        transport.sink(b"^C\r\nuser@host:~$ ")
        assert (await _send(mcp, sid, "uptime"))["data"] == "uptime"
    finally:
        await mcp.relay.sessions.shutdown()


async def test_a_split_secret_at_a_local_text_only_prompt_is_withheld(settings: Settings) -> None:
    """In a line editor's state on a local terminal only the prompt text tells."""
    mcp = build_server(settings)
    state = "stty -echo -icanon -isig -iexten -icrnl"
    command = f"/bin/sh -c \"{state}; printf 'Password: '; head -c 14 >/dev/null; sleep 30\""
    try:
        sid = await _open(mcp, command, "Password: ")
        assert (await _send(mcp, sid, "hunter", enter=False))["data"] == _WITHHELD
        assert (await _send(mcp, sid, "2-S3cr3t"))["data"] == _WITHHELD
        assert "S3cr3t" not in Path(settings.audit_path).read_text(encoding="utf-8")
    finally:
        await mcp.relay.sessions.shutdown()


def _signed(settings: Settings, tmp_path: Path, **update: Any) -> Settings:
    """``settings`` with every Tier-3 call confirmed by an operator's signature."""
    key = asyncssh.generate_private_key("ssh-ed25519")
    signers = tmp_path / "allowed_signers"
    signers.write_text("operator@example " + key.export_public_key().decode())
    signers.chmod(0o644)
    update |= {
        "confirm_tier3": True,
        "confirm_approval": "signature",
        "confirm_allowed_signers": str(signers),
    }
    return settings.model_copy(update=update)


def _challenge(plan: Any) -> dict[str, Any]:
    """The arguments in the line that the operator would sign."""
    (line,) = [ln for ln in _text(plan).splitlines() if ln.startswith(CHALLENGE_PREFIX)]
    args: dict[str, Any] = json.loads(json.loads(line[len(CHALLENGE_PREFIX) :])["args"])
    return args


async def test_signed_challenge_shows_a_command_typed_at_an_idle_bash(
    settings: Settings, tmp_path: Path
) -> None:
    mcp = build_server(_signed(settings, tmp_path))
    command = f"rm -rf {tmp_path / 'victim'}"
    try:
        sid = await _open(mcp, _BASH, "ready> ")
        plan = await mcp.call_tool("session_send", {"session_id": sid, "data": command})
        args = _challenge(plan)
        assert args["data"] == command and "line" not in args
    finally:
        await mcp.relay.sessions.shutdown()


async def _plan(mcp: Any, sid: str, data: str, **extra: Any) -> Any:
    return await mcp.call_tool("session_send", {"session_id": sid, "data": data, **extra})


@pytest.mark.parametrize("mode", ["redacted", "hash"])
async def test_csi_prompt_withholds_input_from_record_and_challenge(
    settings: Settings, tmp_path: Path, mode: str
) -> None:
    mcp = build_server(_signed(settings, tmp_path, audit_session_input=mode))
    try:
        sid, transport = await _prompt_only(mcp, b"Password: \x1b[>")
        transport.sink(b"4;2m\x1b[=5u")
        # A synthetic answer that requires a signature. The transport only collects bytes.
        data = "rm -rf ./victim"
        challenge = _challenge(await _plan(mcp, sid, data))
        (record,) = [r for r in _audit(settings) if r["tool"] == "session_send"]
        for args in (challenge, record["args"]):
            assert args["data"] == _WITHHELD
            assert args["data_len"] == len(data)
            assert "data_sha256" not in args
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize("mode", ["redacted", "hash"])
@pytest.mark.parametrize(
    ("earlier", "data"),
    [
        (["rm -r"], "f ./victim"),
        (["r", "m -rf ./vic"], "tim"),
        (["rm -rf ./victim"], ""),  # Enter alone
        (["ls\nrm -r"], "f ./victim"),  # what Enter submitted is not on the line
        # What an editing key does is up to the program that reads it.
        (["rm -rf ./victim\x17"], "x"),
        (["ls ./other"], "\x15rm -rf ./victim"),
        (["rm -rf ./victim \x08\x08"], "x"),
        (["rm -rf " + "./victim/" * 100], "x"),  # longer than the audit record shows
    ],
)
async def test_signed_challenge_shows_a_line_typed_in_several_calls(
    settings: Settings, tmp_path: Path, earlier: list[str], data: str, mode: str
) -> None:
    mcp = build_server(_signed(settings, tmp_path, audit_session_input=mode))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        for part in earlier:
            await mcp.relay.sessions.send(sid, part.encode())
        args = _challenge(await _plan(mcp, sid, data))
        line = ("".join(earlier) + data).rpartition("\n")[2]
        if mode == "hash":
            assert args["line_sha256"] == hashlib.sha256(line.encode()).hexdigest()
            assert "victim" not in json.dumps(args)
        else:
            assert (args["data"], args["line"]) == (data, line)
        # The record holds the input of its own call, as for every other tool.
        (rec,) = [r for r in _audit(settings) if r["tool"] == "session_send"]
        assert not [name for name in rec["args"] if name.startswith("line")]
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    ("earlier", "data"),
    [
        ([], "rX\x7fm -rf ./victim"),
        (["\x03"], "rm -rf ./victim"),  # nothing was typed that it could discard
        (["ls\n"], "rm -rf ./victim"),
        (["ls\r"], "rm -rf ./victim"),
        (["\x1b[200~ls\nls\x1b[201~\n"], "rm -rf ./victim"),
        # Behind these an Enter submits the line.
        *((["ls ./o" + key + "\r"], "rm -rf ./victim") for key in "\x03\x08\x15\x17\x7f"),
        *((["ls ./o" + key + "\r"], "rm -rf ./victim") for key in ("\x1b[D", "\x1bOH", "\x1b[3~")),
        ([], "rm -rf ./victim # " + "a" * 2200 + "\r\n"),  # it would not fit twice
    ],
)
async def test_a_line_typed_in_one_call_is_shown_once(
    settings: Settings, tmp_path: Path, earlier: list[str], data: str
) -> None:
    mcp = build_server(_signed(settings, tmp_path))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        for part in earlier:
            await mcp.relay.sessions.send(sid, part.encode())
        args = _challenge(await _plan(mcp, sid, data))
        assert args["data"] == data and "line" not in args
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    "text",
    [
        *("\x16\n", "\x16\r", "\x1b\r", "\x1b\n", "\x1b[200~\n\x1b[201~", "\x1b[200~ls\n"),
        # Not text, but a part of the key: bash runs nothing.
        *("\x18\r", "\x18\n", "\x1d\r", "\x1b\x1d\r"),
        *("\x1b[\r", "\x1b[1;5\r", "\x1b[20\n", "\x1bO\r"),
        # The Enter chooses from a menu of `zsh` or `fish`.
        "ls ./o\t\r",
    ],
)
async def test_a_line_break_typed_as_text_does_not_end_the_signed_line(
    settings: Settings, tmp_path: Path, text: str
) -> None:
    mcp = build_server(_signed(settings, tmp_path))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        for part in ("ls\ncd ./other; ", text, "true; "):
            await mcp.relay.sessions.send(sid, part.encode())
        args = _challenge(await _plan(mcp, sid, "rm -rf ./victim"))
        assert args["line"] == f"cd ./other; {text}true; rm -rf ./victim"
    finally:
        await mcp.relay.sessions.shutdown()


async def test_an_interrupt_shows_on_the_signed_line(settings: Settings, tmp_path: Path) -> None:
    """A shell drops the line at SIGINT, but a terminal can keep it."""
    mcp = build_server(_signed(settings, tmp_path))
    try:
        sid = await _open(mcp, _BASH, "ready> ")
        kill = {"session_id": sid, "signal_name": "INT", "close": False}
        await mcp.call_tool("session_kill", kill)  # nothing typed yet
        await _send(mcp, sid, "echo harmless ", enter=False)
        await mcp.call_tool("session_kill", kill | {"signal_name": "WINCH"})
        await mcp.call_tool("session_kill", kill)
        args = _challenge(await _plan(mcp, sid, "rm -rf ./victim"))
        assert args["line"] == "echo harmless \x03rm -rf ./victim"
    finally:
        await mcp.relay.sessions.shutdown()


_WAY_OUT = "Close the session with session_kill, start a new one and send a shorter line, or"


async def test_a_refusal_offers_no_key_that_could_run_the_line(
    settings: Settings, tmp_path: Path
) -> None:
    """Behind a Ctrl-V, Ctrl-U is text, so an Enter would run a line that nobody approved."""
    mcp = build_server(_signed(settings, tmp_path, max_sessions=1))
    marker = tmp_path / "ran"
    try:
        sid = await _open(mcp, _BASH, "ready> ")
        line = f"touch {marker} #" + "a" * 3000
        for part in (line, "a" * 1500 + "\x16"):
            assert "REFUSED" not in _text(await _plan(mcp, sid, part, enter=False))
        body = _text(await _plan(mcp, sid, "; rm -rf ./victim"))
        assert "REFUSED" in body and _WAY_OUT in body and "\\u" not in body
        # Closing the session drops the line, and the next plan is complete.
        await mcp.call_tool("session_kill", {"session_id": sid})
        sid = await _open(mcp, _BASH, "ready> ")
        assert "line" not in _challenge(await _plan(mcp, sid, "rm -rf ./victim"))
        assert not marker.exists()
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize("mode", ["redacted", "hash"])
async def test_a_line_too_long_to_show_is_not_signed(
    settings: Settings, tmp_path: Path, mode: str
) -> None:
    mcp = build_server(_signed(settings, tmp_path, audit_session_input=mode))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        for part in (": " + "a" * 3000, "b" * 1500, "c"):
            await mcp.relay.sessions.send(sid, part.encode())
        body = _text(await _plan(mcp, sid, "; rm -rf ./victim"))
        assert body.startswith("[REFUSED tier 3") and "more characters than the 4096" in body
        assert _audit(settings)[-1]["action"] == "confirm_too_large"
        # A shorter call does not help, the way out that the refusal names does.
        assert "REFUSED" in _text(await _plan(mcp, sid, "\x15rm -rf ./victim"))
        assert _WAY_OUT in body and "shorter calls" not in body
        await mcp.call_tool("session_kill", {"session_id": sid})
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        assert "line" not in _challenge(await _plan(mcp, sid, "rm -rf ./victim"))
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    "earlier",
    [
        ["\x1b[200~: " + "a" * 5000],
        ["\x1b[2", "00~: " + "a" * 5000, "b\r"],  # this Enter does not submit a paste
        ["\x1b[200~: " + "a" * 5000, "b\n" * 9, "\x1b[20"],
    ],
)
async def test_the_refusal_names_a_way_out_of_an_unfinished_paste(
    settings: Settings, tmp_path: Path, earlier: list[str]
) -> None:
    mcp = build_server(_signed(settings, tmp_path))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        for part in earlier:
            await mcp.relay.sessions.send(sid, part.encode())
        body = _text(await _plan(mcp, sid, "; rm -rf ./victim"))
        assert "REFUSED" in body and _WAY_OUT in body
        await _plan(mcp, sid, "\x15", enter=True)  # the paste is still open
        assert "REFUSED" in _text(await _plan(mcp, sid, "rm -rf ./victim"))
        await mcp.call_tool("session_kill", {"session_id": sid})
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        assert "line" not in _challenge(await _plan(mcp, sid, "rm -rf ./victim"))
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    ("earlier", "submitted"),
    [
        (["a" * 5000, "\r"], True),
        (["a" * 5000 + "\x16", "\r"], False),
        (["a" * 5000, "\x1b", "\n"], False),
        (["a" * 5000 + "\x18", "\r"], False),
        (["a" * 5000 + "\x1b[1", ";", "\r"], False),
        (["a" * 5000 + "\x1b[" + "1" * 99, "1", "\r"], False),
        (["a" * 5000 + "\x1b[" + "1" * 99, "A", "\r"], True),
        (["a" * 5000 + "\x1b[1200", "~", "\r"], True),  # not the mark of a paste
        (["a" * 5000 + "\x1b[12345", "00~", "\r"], True),
        (["a" * 5000 + "\x1b[20", "0~", "\n"], False),
        (["a" * 5000 + "\x1b[200~\n\x1b[2", "01~", "\n"], True),
        (["\x1b[200~" + "a" * 5000, "\x1b[201~", "\r"], True),
    ],
)
async def test_a_long_line_stays_unknown_until_it_is_submitted(
    settings: Settings, tmp_path: Path, earlier: list[str], submitted: bool
) -> None:
    mcp = build_server(_signed(settings, tmp_path))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        for part in earlier:
            await mcp.relay.sessions.send(sid, part.encode())
        plan = await _plan(mcp, sid, "rm -rf ./victim")
        assert ("REFUSED" in _text(plan)) is not submitted
        assert not submitted or "line" not in _challenge(plan)
    finally:
        await mcp.relay.sessions.shutdown()


async def test_the_signed_line_is_redacted_as_shell_text(
    settings: Settings, tmp_path: Path
) -> None:
    mcp = build_server(_signed(settings, tmp_path))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        await mcp.relay.sessions.send(sid, b"echo --password ")
        args = _challenge(await _plan(mcp, sid, '"$(rm -rf ./victim)"'))
        assert args["line"] == 'echo --password "$(rm -rf ./victim)"'
        await mcp.relay.sessions.send(sid, b"hunter2 ")
        args = _challenge(await _plan(mcp, sid, "; rm -rf ./victim"))
        assert "hunter2" not in args["line"] and args["line"].endswith("rm -rf ./victim")
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    ("earlier", "data"),
    [
        ([], 'echo --password "\x15rm -rf ./victim #"'),
        ([], "$(('\x03Authorization:;rm -rf ./victim'"),
        (["echo --password ", "\x15rm"], " -rf ./victim"),
        (["echo --password ", "\x7f" * 16], "rm -rf ./victim"),
    ],
)
async def test_a_command_behind_what_looks_like_a_secret_is_shown_and_recorded(
    settings: Settings, tmp_path: Path, earlier: list[str], data: str
) -> None:
    """The key takes the start of the line away, so the command after it is what runs."""
    mcp = build_server(_signed(settings, tmp_path))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        for part in earlier:
            await mcp.relay.sessions.send(sid, part.encode())
        args = _challenge(await _plan(mcp, sid, data))
        assert args.get("line", args["data"]) == "".join(earlier) + data
        (rec,) = [r for r in _audit(settings) if r["tool"] == "session_send"]
        assert rec["args"]["data"] == data
    finally:
        await mcp.relay.sessions.shutdown()


async def test_an_approval_covers_the_line_as_it_was_sent(settings: Settings) -> None:
    mcp = build_server(settings.model_copy(update={"confirm_tier3": True}))
    try:
        sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
        await mcp.relay.sessions.send(sid, b"rm -rf ./vic")
        token = _text(await _plan(mcp, sid, "tim")).split('token="')[1].split('"')[0]
        await mcp.call_tool("operation_confirm", {"token": token})
        # The model of the line is the same again, but not what a program may have read.
        await mcp.relay.sessions.send(sid, b"/etc\x7f\x7f\x7f\x7f")
        assert "CONFIRM REQUIRED" in _text(await _plan(mcp, sid, "tim"))
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize("enter", [True, False])
@pytest.mark.parametrize(
    ("update", "answer"),
    [
        ({"confirm_tier3": True}, "[CONFIRM REQUIRED tier 3"),
        ({"policy_deny": "rm +-rf"}, "[DENIED tier 3"),
        ({"policy_mode": "guarded"}, "[DENIED tier 3"),
    ],
)
async def test_the_start_of_a_long_line_is_checked(
    settings: Settings, update: dict[str, Any], answer: str, enter: bool
) -> None:
    """A24-S17: only the end of a line over 4,096 characters was."""
    mcp = build_server(settings.model_copy(update=update))
    try:
        for typed, data in (
            ("rm -r", "f ./victim #" + "a" * 5000),
            ("rm " + " " * 5000, "-rf ./victim"),
        ):
            sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
            await mcp.relay.sessions.send(sid, typed.encode())
            assert _text(await _plan(mcp, sid, data, enter=enter)).startswith(answer)
            # The same length, but harmless.
            sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
            await mcp.relay.sessions.send(sid, typed.replace("rm ", "ls ").encode())
            result = _text(await _plan(mcp, sid, data.replace("-rf", "-la"), enter=enter))
            assert result.startswith("sent ")
    finally:
        await mcp.relay.sessions.shutdown()


async def test_a_long_line_typed_in_several_calls_stays_bounded(settings: Settings) -> None:
    """A policy keeps all of it up to ``RELAY_SHELL_MAX_INPUT``, by default only its end."""
    for update, kept in (({}, 4097), ({"policy_deny": "mkfs"}, 9000)):
        mcp = build_server(settings.model_copy(update={"max_input": 10_000, **update}))
        try:
            sid, _ = await _prompt_only(mcp, b"user@host:~$ ")
            for _ in range(3):
                assert "sent 3000" in _text(await _plan(mcp, sid, "a" * 3000, enter=False))
            assert len(await mcp.relay.sessions.pending_input(sid)) == kept
            more = _text(await _plan(mcp, sid, "a" * 3000, enter=False))
            assert ("over RELAY_SHELL_MAX_INPUT" in more) is ("policy_deny" in update)
            # Ctrl-C drops the line, so the next call is checked on its own again.
            assert "sent 2 bytes" in _text(await _plan(mcp, sid, "\x03"))
            assert await mcp.relay.sessions.pending_input(sid) == ""
        finally:
            await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    ("update", "sent"),
    [
        ({"confirm_tier3": True}, False),
        ({"policy_deny": "mkfs"}, False),
        ({"policy_mode": "guarded"}, False),
        ({}, True),  # by default nothing is refused (ADR 0013)
    ],
)
async def test_a_text_is_not_sent_behind_a_line_that_nobody_checked(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, update: dict[str, Any], sent: bool
) -> None:
    """A24-S18: another call types between the check of this text and its delivery."""
    mcp = build_server(settings.model_copy(update=update))
    reg = mcp.relay.sessions
    data = "rm -rf ./victim" if "confirm_tier3" in update else "ls ./victim"
    written: list[bytes] = []
    try:
        sid, transport = await _prompt_only(mcp, b"user@host:~$ ")

        async def write(part: bytes) -> None:
            written.append(part)

        monkeypatch.setattr(transport, "write", write)
        if "confirm_tier3" in update:
            token = _text(await _plan(mcp, sid, data)).split('token="')[1].split('"')[0]
            await mcp.call_tool("operation_confirm", {"token": token})
        checked = reg.pending_line

        async def and_another_call_types(session: str) -> Any:
            line = await checked(session)
            await reg.send(session, b"cd /srv; ")
            return line

        monkeypatch.setattr(reg, "pending_line", and_another_call_types)
        result = await _plan(mcp, sid, data)
        assert bool(result.is_error) is not sent
        assert ("nothing was sent" in _text(result)) is not sent
        assert written == [b"cd /srv; "] + [data.encode() + b"\n"] * sent
    finally:
        await reg.shutdown()


# --- A raw client terminal: what reads behind it cannot be seen ------------


@pytest.mark.parametrize(
    ("program", "reader"),
    [
        # Quoted in two halves so that the echo of the command does not contain the prompt.
        ("tmux", "read -s -p 'Vau''lt> ' v"),
        ("tmux", "printf '\\033[1mPass''word:\\033[0m '; read -s v"),
        ("script", "read -s -p 'Vau''lt> ' v"),
    ],
    ids=["tmux-unknown-prompt", "tmux-bold-prompt", "script"],
)
async def test_a_secret_read_behind_a_raw_client_is_withheld(
    settings: Settings, program: str, reader: str
) -> None:
    path = shutil.which(program)
    if path is None:
        pytest.skip(f"{program} is not installed")
    # A socket path has a length limit that a deep temporary directory can exceed.
    sockets = tempfile.TemporaryDirectory(dir="/tmp", prefix="rs-")
    socket = f"{sockets.name}/t"
    # The client's shell drops an inherited PS1, so the inner command sets its own.
    shell = f"env 'PS1=ready> ' {_BASH}"
    # tmux starts the command through $SHELL, which a service account may not have.
    command = (
        ["env", "SHELL=/bin/sh", path, "-S", socket, "-f", "/dev/null", "new-session", shell]
        if program == "tmux"
        else [path, "-q", "-c", shell, "/dev/null"]
    )
    mcp = build_server(settings)
    try:
        sid = await _open(mcp, shlex.join(command), "ready> ")
        await _send(mcp, sid, reader)
        await _wait_for(mcp.relay.sessions, sid, "Password:" if "word:" in reader else "Vault> ")
        assert (await _send(mcp, sid, _SECRET))["data"] == _WITHHELD
        assert _SECRET not in Path(settings.audit_path).read_text(encoding="utf-8")
    finally:
        await mcp.relay.sessions.shutdown()
        if program == "tmux":
            server = await asyncio.create_subprocess_exec(
                path, "-S", socket, "kill-server", stderr=asyncio.subprocess.DEVNULL
            )
            await server.wait()
        sockets.cleanup()


@pytest.mark.parametrize(
    ("prompt", "first"),
    [
        ("read -s -P 'Password: ' v", "hunter"),
        ("read -s -P 'Passphrase? ' v", "hunter"),
        ("read -s -P 'Password: ' v", "h" * 400),  # the mask wraps and exceeds the kept output
    ],
    ids=["password", "passphrase", "long"],
)
async def test_a_secret_read_by_fish_under_a_known_prompt_is_withheld(
    settings: Settings, tmp_path: Path, prompt: str, first: str
) -> None:
    path = shutil.which("fish")
    if path is None:
        pytest.skip("fish is not installed")
    mcp = build_server(settings)
    try:
        command = f"{shlex.quote(path)} --no-config"
        sid = await _open(mcp, command, env_json=_runtime_env(tmp_path))
        sess = await mcp.relay.sessions._get(sid)
        # Enter sends CR. With no config, fish 4.0 does not execute this line on LF.
        await _wait_for_editor(sess.transport._fd)
        await _send(mcp, sid, prompt + "; echo read-''done\r", enter=False)
        deadline = time.monotonic() + 8
        # Polling the output: `recv` would also match the echo of the typed command.
        while (  # noqa: ASYNC110
            not _looks_like_secret_prompt(bytes(sess.tail)) and time.monotonic() < deadline
        ):
            await asyncio.sleep(0.05)
        assert _looks_like_secret_prompt(bytes(sess.tail))
        shown = sess.produced
        assert (await _send(mcp, sid, first, enter=False))["data"] == _WITHHELD
        while (  # noqa: ASYNC110
            sess.produced < shown + 3 * len(first) and time.monotonic() < deadline
        ):
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.3)  # fish moves the cursor after the masked line
        assert (await _send(mcp, sid, "2-S3cr3t\r", enter=False))["data"] == _WITHHELD
        await _wait_for(mcp.relay.sessions, sid, "read-done")
        assert (await _send(mcp, sid, "echo after", enter=False))["data"] == "echo after"
        assert "S3cr3t" not in Path(settings.audit_path).read_text(encoding="utf-8")
    finally:
        await mcp.relay.sessions.shutdown()


# --- Withheld input left on the line ---------------------------------------


@pytest.mark.parametrize("signed", [False, True], ids=["token", "signature"])
async def test_withheld_input_left_on_the_line_stays_out_of_the_next_plan(
    settings: Settings, tmp_path: Path, signed: bool
) -> None:
    token = settings.model_copy(update={"confirm_tier3": True})
    mcp = build_server(_signed(settings, tmp_path) if signed else token)
    # A slash, so that the content binding takes it for a file the line refers to.
    secret = "Zq9/Kp-Secret7;"
    try:
        sid, transport = await _prompt_only(mcp, b"Password: ")
        assert (await _send(mcp, sid, secret, enter=False))["data"] == _WITHHELD
        # The reader returned at its count, so no Enter was ever sent.
        transport.sink(b"\r\nuser@host:~$ ")
        command = "rm -rf ./victim; bash ./s.sh"
        result = await mcp.call_tool("session_send", {"session_id": sid, "data": command})
        plan = _text(result)
        assert "CONFIRM REQUIRED" in plan and "./s.sh" in plan
        if signed:
            assert _challenge(result)["line"] == _WITHHELD
        raw = Path(settings.audit_path).read_text(encoding="utf-8")
        assert "Kp-Secret7" not in plan and "Kp-Secret7" not in raw
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    ("sends", "held"),
    [
        ([("pw", True)], True),
        ([("pw", True), ("more", False)], True),
        ([("pw", True), ("\n", False)], False),  # submitted
        # Ctrl-U may have discarded it, but it is part of what was sent.
        ([("pw", True), ("\x15", False), ("ls", False)], True),
        ([("pw\n", True)], False),
        ([("ls", False)], False),
    ],
)
async def test_the_line_is_marked_while_it_may_hold_withheld_input(
    settings: Settings, sends: list[tuple[str, bool]], held: bool
) -> None:
    mcp = build_server(settings)
    try:
        sid, _ = await _prompt_only(mcp, b"")
        for data, secret in sends:
            await mcp.relay.sessions.send(sid, data.encode(), secret=secret)
        assert (await mcp.relay.sessions.pending_line(sid)).secret is held
    finally:
        await mcp.relay.sessions.shutdown()


# --- A24-C6: a reader need not agree with the relay's line editor ----------


@pytest.mark.parametrize(
    ("prefix", "data"),
    [
        ("pad", "rm -rf ./sample"),  # read without Enter
        ("pad", "rX\x7fm -rf ./sample"),  # corrected after the previous read
        ("", "rm -rf ./sample\x15echo ok"),  # an editing key a reader can ignore
        ("r", "m -rf ./sample\x15echo ok"),  # only the unedited line
        ("rm " + " " * 5000, "-rf ./sample\x15echo ok"),  # beyond the display limit
        ("rX", "\x7fm -rf ./sample"),  # only the edited line
    ],
)
async def test_each_input_view_can_require_confirmation(
    settings: Settings, prefix: str, data: str
) -> None:
    mcp = build_server(settings.model_copy(update={"confirm_tier3": True}))
    try:
        sid, _ = await _prompt_only(mcp, b"")
        await mcp.relay.sessions.send(sid, prefix.encode())
        before = await mcp.relay.sessions.pending_line(sid)
        result = await _plan(mcp, sid, data, enter=False)
        assert _text(result).startswith("[CONFIRM REQUIRED tier 3")
        assert _audit(settings)[-1]["action"] == "confirm_plan"
        assert await mcp.relay.sessions.pending_line(sid) == before
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize(
    ("mode", "allow", "deny", "expected"),
    [
        ("open", "", "^session_send safe$", "matched RELAY_SHELL_POLICY_DENY"),
        ("readonly", "", "^session_send safe$", "matched RELAY_SHELL_POLICY_DENY"),
        ("guarded", "rm ", "^session_send safe$", "matched RELAY_SHELL_POLICY_DENY"),
        ("guarded", "^session_send safe$", "", "guarded mode refuses Tier 3"),
        ("guarded", "rm ", "", "sent "),
        ("open", "", "", "sent "),
    ],
)
async def test_each_input_view_has_its_own_policy_probe(
    settings: Settings, mode: str, allow: str, deny: str, expected: str
) -> None:
    cfg = settings.model_copy(
        update={"policy_mode": mode, "policy_allow": allow, "policy_deny": deny}
    )
    mcp = build_server(cfg)
    try:
        sid, _ = await _prompt_only(mcp, b"")
        await mcp.relay.sessions.send(sid, b"rm -rf ./")
        result = await _plan(mcp, sid, "safe")
        assert expected in _text(result)
        assert _audit(settings)[-1]["tier"] == 3
        assert bool(result.is_error) == (expected != "sent ")
    finally:
        await mcp.relay.sessions.shutdown()


async def test_a_guarded_exception_cannot_cover_another_risky_view(settings: Settings) -> None:
    cfg = settings.model_copy(
        update={"policy_mode": "guarded", "policy_allow": "^session_send echo"}
    )
    mcp = build_server(cfg)
    try:
        sid, _ = await _prompt_only(mcp, b"")
        await mcp.relay.sessions.send(sid, b"echo prefix; ")
        result = await _plan(mcp, sid, "rm -rf ./sample")
        assert _text(result).startswith("[DENIED tier 3")
    finally:
        await mcp.relay.sessions.shutdown()


async def test_the_raw_input_limit_includes_discarded_text(settings: Settings) -> None:
    cfg = settings.model_copy(update={"policy_deny": "^session_send forbidden", "max_input": 1024})
    mcp = build_server(cfg)
    try:
        sid, _ = await _prompt_only(mcp, b"")
        assert "sent 1024" in _text(await _plan(mcp, sid, "x" * 1023 + "\x15", enter=False))
        assert "over RELAY_SHELL_MAX_INPUT" in _text(await _plan(mcp, sid, "x"))
        sid, _ = await _prompt_only(mcp, b"")
        assert "over RELAY_SHELL_MAX_INPUT" in _text(await _plan(mcp, sid, "x" * 1024 + "\x15"))
        await mcp.relay.sessions.send(sid, b"x" * 1024 + b"\x15")
        assert "nothing was sent" in _text(await _plan(mcp, sid, "x"))
    finally:
        await mcp.relay.sessions.shutdown()


@pytest.mark.parametrize("mode", ["redacted", "hash"])
@pytest.mark.parametrize(
    ("prefix", "data", "held"),
    [
        ("", "echo --password SAMPLE \x15rm -rf ./sample", False),
        ("echo --password SAMPLE ", "\x15rm -rf ./sample", False),
        ("echo --password SAMPLE \x15", "rm -rf ./sample", False),
        ("rX\x7f", "m -rf ./sample; echo --password SAMPLE", False),
        ("SAMPLE", "\x15rm -rf ./sample", True),
    ],
)
async def test_edited_masked_input_never_reaches_a_signer(
    settings: Settings, tmp_path: Path, prefix: str, data: str, held: bool, mode: str
) -> None:
    mcp = build_server(_signed(settings, tmp_path, audit_session_input=mode))
    try:
        sid, _ = await _prompt_only(mcp, b"")
        await mcp.relay.sessions.send(sid, prefix.encode(), secret=held)
        before = await mcp.relay.sessions.pending_line(sid)
        result = await _plan(mcp, sid, data)
        body = _text(result)
        assert result.is_error and body.startswith("[REFUSED tier 3")
        assert "session_kill" in body and CHALLENGE_PREFIX not in body and "token=" not in body
        assert "SAMPLE" not in body and "SAMPLE" not in Path(settings.audit_path).read_text()
        assert await mcp.relay.sessions.pending_line(sid) == before
        (rec,) = _audit(settings)
        assert rec["denied"] and rec["action"] == "confirm_ambiguous"
    finally:
        await mcp.relay.sessions.shutdown()


async def test_a_confirmation_binds_input_even_when_withheld(settings: Settings) -> None:
    mcp = build_server(settings.model_copy(update={"confirm_tier3": True}))
    try:
        sid, _ = await _prompt_only(mcp, b"Password: ")
        data = "first\x15rm -rf ./sample"
        token = _text(await _plan(mcp, sid, data)).split('token="')[1].split('"')[0]
        await mcp.call_tool("operation_confirm", {"token": token})
        other = _text(await _plan(mcp, sid, data.replace("first", "other")))
        assert "CONFIRM REQUIRED" in other
        assert "sent " in _text(await _plan(mcp, sid, data))
        raw = Path(settings.audit_path).read_text()
        assert "first" not in raw and "other" not in raw
    finally:
        await mcp.relay.sessions.shutdown()


async def test_a_deny_on_the_unedited_line_beats_an_allow(settings: Settings) -> None:
    cfg = settings.model_copy(
        update={
            "policy_mode": "guarded",
            "policy_allow": ".*",
            "policy_deny": r"^session_send example\x15",
        }
    )
    mcp = build_server(cfg)
    try:
        sid, _ = await _prompt_only(mcp, b"")
        await mcp.relay.sessions.send(sid, b"exam")
        result = await _plan(mcp, sid, "ple\x15rm -rf ./sample")
        assert "DENIED tier 3" in _text(result) and "matched RELAY_SHELL_POLICY_DENY" in _text(
            result
        )
        assert await mcp.relay.sessions.pending_input(sid) == "exam"
    finally:
        await mcp.relay.sessions.shutdown()


async def test_no_incomplete_scan_of_edited_hashed_input_is_signed(
    settings: Settings, tmp_path: Path
) -> None:
    mcp = build_server(_signed(settings, tmp_path, audit_session_input="hash"))
    try:
        sid, _ = await _prompt_only(mcp, b"")
        result = await _plan(mcp, sid, "x" * 25_000 + "\x15rm -rf ./sample")
        assert result.is_error and "incompletely scanned" in _text(result)
        assert _audit(settings)[-1]["action"] == "confirm_ambiguous"
        assert await mcp.relay.sessions.pending_input(sid) == ""
    finally:
        await mcp.relay.sessions.shutdown()
