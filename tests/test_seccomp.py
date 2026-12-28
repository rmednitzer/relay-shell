"""Tests for the opt-in seccomp-notify syscall audit channel (ADR 0006).

Two layers:

* **Portable unit tests**: the BPF assembler/filter, syscall-name mapping,
  notification parsing, platform gating, the cap/overflow dispatch, the
  ContextVar plumbing, and the parent-side arm/stop lifecycle. These run
  anywhere (no privilege, no real filter install).
* **Privileged end-to-end tests**: marked ``seccomp`` and skipped unless
  the host can actually install a USER_NOTIF listener
  (Linux on x86_64 or aarch64, kernel >= 5.5, CAP_SYS_ADMIN). They drive a real child and
  assert the observed syscalls, the fail-open posture, and the audit shape.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import errno
import json
import os
import re
import socket
import struct
import sys
import threading
import time
from array import array
from collections.abc import Callable
from pathlib import Path

import pytest

from relay_shell import seccomp
from relay_shell.config import Settings
from relay_shell.server import build_server
from relay_shell.shelltools import run_command

_SUPPORT = seccomp.platform_support()
requires_seccomp = pytest.mark.skipif(
    not _SUPPORT.ok,
    reason=f"seccomp-notify unsupported here: {_SUPPORT.reason}",
)


# --- portable unit tests ----------------------------------------------------


def test_platform_support_shape() -> None:
    s = seccomp.platform_support()
    assert isinstance(s.ok, bool)
    assert isinstance(s.reason, str) and s.reason
    assert isinstance(s.arch, str)
    assert isinstance(s.kernel, str)


def test_filter_version_is_pinned() -> None:
    assert isinstance(seccomp.SECCOMP_FILTER_VERSION, int)
    # Version 4 added the native AArch64 table (B-025).
    assert seccomp.SECCOMP_FILTER_VERSION >= 4


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_build_filter_is_well_formed(arch: str) -> None:
    prog = seccomp.build_filter(arch)
    assert len(prog) % 8 == 0
    instrs = [struct.unpack_from("HBBI", prog, i) for i in range(0, len(prog), 8)]
    # First instruction loads data.arch (BPF_LD|W|ABS at offset 4).
    assert instrs[0] == (0x20, 0, 0, 4)
    # The two terminals are RET ALLOW (penultimate) and RET USER_NOTIF (last).
    assert instrs[-2] == (0x06, 0, 0, seccomp._SECCOMP_RET_ALLOW)
    assert instrs[-1] == (0x06, 0, 0, seccomp._SECCOMP_RET_USER_NOTIF)
    # Every conditional branch offset stays within range and never targets
    # past the program (the assembler asserts this, but pin it here too).
    for code, jt, jf, _k in instrs:
        assert 0 <= jt <= 255 and 0 <= jf <= 255


def test_build_filter_guards_on_arch() -> None:
    # A wrong arch must route to ALLOW, never into the number table: assert the
    # arch constant is the comparison key of the first JEQ.
    prog = seccomp.build_filter("x86_64")
    instrs = [struct.unpack_from("HBBI", prog, i) for i in range(0, len(prog), 8)]
    jeqs = [k for (code, _jt, _jf, k) in instrs if code == 0x15]
    assert seccomp._AUDIT_ARCH_X86_64 in jeqs


def test_build_filter_covers_every_notified_syscall() -> None:
    prog = seccomp.build_filter("x86_64")
    instrs = [struct.unpack_from("HBBI", prog, i) for i in range(0, len(prog), 8)]
    jeq_keys = {k for (code, _jt, _jf, k) in instrs if code == 0x15}
    table = seccomp._SYSCALLS["x86_64"]
    for spec in seccomp.NOTIFIED_SYSCALLS:
        assert table[spec.name] in jeq_keys, f"{spec.name} not dispatched"


def test_syscall_name_known_and_unknown() -> None:
    assert seccomp.syscall_name("x86_64", 59) == "execve"
    assert seccomp.syscall_name("x86_64", 257) == "openat"
    assert seccomp.syscall_name("x86_64", 157) == "prctl"
    assert seccomp.syscall_name("x86_64", 424242) == "#424242"
    assert seccomp.syscall_name("sparc", 1) == "#1"  # unknown arch -> numeric


def test_build_filter_rejects_empty_eq_values(monkeypatch: pytest.MonkeyPatch) -> None:
    # An eq-any spec with no values would assemble to a bare argument load
    # falling through into the next block; build_filter must refuse.
    bad = (seccomp._Notify("prctl", eq_arg=0, eq_values=()),)
    monkeypatch.setattr(seccomp, "NOTIFIED_SYSCALLS", bad)
    with pytest.raises(ValueError, match="eq_values"):
        seccomp.build_filter("x86_64")


# --- classic-BPF simulator: portable positive / near-miss semantics ----------
#
# The assembled program is pure data; interpreting it over a synthetic
# ``seccomp_data`` asserts the real ALLOW/NOTIFY decision (argument predicates
# included) on any host, without privilege. Implements exactly the opcode set
# the assembler emits (LD_W_ABS, JEQ, JSET, JA, RET).


def _run_bpf(prog: bytes, *, arch: int, nr: int, args: tuple[int, ...] = (0, 0, 0, 0, 0, 0)) -> int:
    data = struct.pack("iIQ6Q", nr, arch, 0, *args)  # struct seccomp_data
    instrs = [struct.unpack_from("HBBI", prog, i) for i in range(0, len(prog), 8)]
    acc = 0
    pc = 0
    while pc < len(instrs):
        code, jt, jf, k = instrs[pc]
        if code == seccomp._LD_W_ABS:
            (acc,) = struct.unpack_from("I", data, k)
            pc += 1
        elif code == seccomp._JEQ_K:
            pc += 1 + (jt if acc == k else jf)
        elif code == seccomp._JSET_K:
            pc += 1 + (jt if acc & k else jf)
        elif code == seccomp._JA:
            pc += 1 + k
        elif code == seccomp._RET_K:
            return k
        else:  # pragma: no cover - the assembler emits no other opcode
            raise AssertionError(f"unexpected BPF opcode {code:#06x} at {pc}")
    raise AssertionError("BPF program fell off the end")


_SIM_ARCH = seccomp._AUDIT_ARCH_X86_64
_SIM_NR = seccomp._SYSCALLS["x86_64"]
_NOTIF = seccomp._SECCOMP_RET_USER_NOTIF
_ALLOW = seccomp._SECCOMP_RET_ALLOW

# Near-miss prctl options: benign / read-only siblings of the notified set,
# including the numerically-adjacent GET twins that would fire on an
# off-by-one in the eq-any keys.
_PR_SET_PDEATHSIG = 1
_PR_GET_DUMPABLE = 3
_PR_SET_NAME = 15
_PR_CAPBSET_READ = 23  # adjacent to PR_CAPBSET_DROP (24)
_PR_GET_SECUREBITS = 27  # adjacent to PR_SET_SECUREBITS (28)
_PR_GET_NO_NEW_PRIVS = 39  # adjacent to PR_SET_NO_NEW_PRIVS (38)


def test_simulated_filter_unconditional_and_arch_guard() -> None:
    prog = seccomp.build_filter("x86_64")
    assert _run_bpf(prog, arch=_SIM_ARCH, nr=_SIM_NR["execve"]) == _NOTIF
    assert _run_bpf(prog, arch=_SIM_ARCH, nr=1) == _ALLOW  # write(2): not in the set
    # A compat/foreign arch must fall to ALLOW even for a notified number.
    assert _run_bpf(prog, arch=0x40000003, nr=_SIM_NR["execve"]) == _ALLOW


def test_aarch64_filter_uses_native_numbers_and_predicates() -> None:
    # Independent Linux UAPI values. Reusing the production table here would
    # let an incorrect syscall number pass both assembly and interpretation.
    arch = 0xC00000B7
    prog = seccomp.build_filter("aarch64")
    assert seccomp._NR_SECCOMP["aarch64"] == 277
    assert set(seccomp._SYSCALLS["aarch64"]) == {
        spec.name for spec in seccomp.NOTIFIED_SYSCALLS
    } - {"open", "creat"}
    for nr, name in (
        (39, "umount2"),
        (40, "mount"),
        (41, "pivot_root"),
        (51, "chroot"),
        (97, "unshare"),
        (117, "ptrace"),
        (143, "setregid"),
        (144, "setgid"),
        (145, "setreuid"),
        (146, "setuid"),
        (147, "setresuid"),
        (149, "setresgid"),
        (221, "execve"),
        (268, "setns"),
        (281, "execveat"),
        (437, "openat2"),
    ):
        assert seccomp.syscall_name("aarch64", nr) == name
        assert _run_bpf(prog, arch=arch, nr=nr) == _NOTIF
        for foreign in (_SIM_ARCH, 0x40000028, 0x800000B7):
            assert _run_bpf(prog, arch=foreign, nr=nr) == _ALLOW
    for nr in (2, 59, 85, 257):  # x86-64 open, execve, creat and openat
        assert _run_bpf(prog, arch=arch, nr=nr, args=(1, 1, 1, 0, 0, 0)) == _ALLOW
    assert seccomp.syscall_name("aarch64", 56) == "openat"
    # Use Linux flag values even when running the interpreter on another OS.
    for flags in (0o1, 0o2, 0o100):
        assert _run_bpf(prog, arch=arch, nr=56, args=(0, 0, flags, 0, 0, 0)) == _NOTIF
    assert _run_bpf(prog, arch=arch, nr=56, args=(0, 1, 0, 0, 0, 0)) == _ALLOW
    assert seccomp.syscall_name("aarch64", 167) == "prctl"
    for opt in seccomp.PRCTL_NOTIFIED_OPTIONS:
        assert _run_bpf(prog, arch=arch, nr=167, args=(opt, 0, 0, 0, 0, 0)) == _NOTIF
    assert _run_bpf(prog, arch=arch, nr=167, args=(_PR_SET_NAME, 0, 0, 0, 0, 0)) == _ALLOW


def test_simulated_open_write_flag_predicate() -> None:
    prog = seccomp.build_filter("x86_64")
    o_rdonly, o_wronly, o_creat = 0o0, 0o1, 0o100
    notify = _run_bpf(prog, arch=_SIM_ARCH, nr=_SIM_NR["openat"], args=(0, 0, o_wronly, 0, 0, 0))
    assert notify == _NOTIF
    silent = _run_bpf(prog, arch=_SIM_ARCH, nr=_SIM_NR["openat"], args=(0, 0, o_rdonly, 0, 0, 0))
    assert silent == _ALLOW
    create = _run_bpf(prog, arch=_SIM_ARCH, nr=_SIM_NR["open"], args=(0, o_creat, 0, 0, 0, 0))
    assert create == _NOTIF


def test_simulated_prctl_notifies_every_listed_option() -> None:
    # Positive half of the B-024 pair: each privilege-relevant option traps.
    prog = seccomp.build_filter("x86_64")
    for opt in seccomp.PRCTL_NOTIFIED_OPTIONS:
        decision = _run_bpf(prog, arch=_SIM_ARCH, nr=_SIM_NR["prctl"], args=(opt, 0, 0, 0, 0, 0))
        assert decision == _NOTIF, f"prctl option {opt} must notify"


def test_simulated_prctl_near_miss_options_fall_to_allow() -> None:
    # Near-miss half: benign / read-only options (including the adjacent GET
    # twins) must NOT notify; that bounds the event volume.
    prog = seccomp.build_filter("x86_64")
    for opt in (
        _PR_SET_PDEATHSIG,
        _PR_GET_DUMPABLE,
        _PR_SET_NAME,
        _PR_CAPBSET_READ,
        _PR_GET_SECUREBITS,
        _PR_GET_NO_NEW_PRIVS,
    ):
        assert opt not in seccomp.PRCTL_NOTIFIED_OPTIONS  # the test's own premise
        decision = _run_bpf(prog, arch=_SIM_ARCH, nr=_SIM_NR["prctl"], args=(opt, 0, 0, 0, 0, 0))
        assert decision == _ALLOW, f"prctl option {opt} must stay silent"


def test_parse_notif_roundtrip() -> None:
    # struct seccomp_notif { id u64; pid u32; flags u32; data{ nr i32; arch u32;
    # ip u64; args[6] u64 } }
    buf = bytearray(80)
    struct.pack_into("QII", buf, 0, 0xDEADBEEF, 4321, 0)  # id, pid, flags
    struct.pack_into("iI", buf, 16, 59, seccomp._AUDIT_ARCH_X86_64)  # nr, arch
    struct.pack_into("6Q", buf, 32, 11, 22, 33, 44, 55, 66)  # args
    notif_id, pid, nr, args = seccomp._parse_notif(buf)
    assert notif_id == 0xDEADBEEF
    assert pid == 4321
    assert nr == 59
    assert args == (11, 22, 33, 44, 55, 66)


def test_dispatch_emits_up_to_cap_then_one_overflow() -> None:
    events: list[str] = []
    overflows: list[int] = []
    m = seccomp.SeccompMonitor(
        cap=3,
        arch="x86_64",
        on_event=lambda e: events.append(e.syscall),
        on_overflow=lambda pid: overflows.append(pid),
    )
    # Five notified execve syscalls; cap=3 -> 3 events, 1 overflow, then silent.
    for _ in range(5):
        m._dispatch(pid=7, nr=59, args=(0, 0, 0, 0, 0, 0))
    assert events == ["execve", "execve", "execve"]
    assert overflows == [7]


def test_dispatch_callback_exception_is_isolated() -> None:
    # A throwing audit sink must never crash the supervisor.
    def boom(_e: seccomp.SyscallEvent) -> None:
        raise RuntimeError("sink down")

    m = seccomp.SeccompMonitor(cap=10, arch="x86_64", on_event=boom, on_overflow=lambda pid: None)
    m._dispatch(pid=1, nr=59, args=(0, 0, 0, 0, 0, 0))  # must not raise
    # The sink was reached (count advanced); _safe_call swallowed its exception.
    assert m._count == 1


def test_contextvar_set_get_clear() -> None:
    assert seccomp.get_active() is None
    m = seccomp.SeccompMonitor(
        cap=1, arch="x86_64", on_event=lambda e: None, on_overflow=lambda p: None
    )
    token = seccomp.set_active(m)
    try:
        assert seccomp.get_active() is m
    finally:
        seccomp.clear_active(token)
    assert seccomp.get_active() is None


def test_arm_then_stop_without_spawn_is_clean() -> None:
    # arm() starts the supervisor thread (it blocks on the handshake); stop()
    # signals + joins it without a real child. Exercises the parent-side
    # lifecycle (and the "no handshake -> degrade" path) with no privilege.
    degraded: list[str] = []
    m = seccomp.SeccompMonitor(
        cap=8,
        arch=_SUPPORT.arch if _SUPPORT.arch in seccomp._SYSCALLS else "x86_64",
        on_event=lambda e: None,
        on_overflow=lambda p: None,
        on_degraded=lambda r: degraded.append(r),
    )
    extras = m.arm()
    try:
        assert "preexec_fn" not in extras and "pass_fds" in extras
        # A second arm() is a no-op (single-use) so a second child runs unaudited.
        assert m.arm() == {}
    finally:
        m.stop()
        m.stop()  # idempotent


# --- PTY session adoption (B-026, portable) ----------------------------------
#
# On an unprivileged host the child-side filter install fails (fail-open: the
# child runs unfiltered, the supervisor degrades) but the parent-side
# lifecycle is identical to the privileged one, which is the
# contract these tests pin: the spawn arms the active monitor, the transport
# adopts it for the session's lifetime, and aclose() stops it.


async def test_pty_spawn_adopts_active_monitor_and_aclose_stops_it() -> None:
    from relay_shell.sessions import LocalPtyTransport

    m = _monitor()
    token = seccomp.set_active(m)
    try:
        tr = await LocalPtyTransport.spawn(
            ["/bin/echo", "hi"], cwd=None, env=dict(os.environ), cols=80, rows=24
        )
    finally:
        seccomp.clear_active(token)
    try:
        assert tr._monitor is m  # the transport owns the monitor now
        assert m._used  # the spawn armed it (single-use consumed)
        assert not m._stopped  # ...and did NOT stop it when the call returned
    finally:
        await tr.aclose()
    assert m._stopped  # the session close released the supervisor (B-026)


async def test_pty_spawn_failure_stops_adopted_monitor() -> None:
    from relay_shell.sessions import LocalPtyTransport

    m = _monitor()
    token = seccomp.set_active(m)
    try:
        with pytest.raises(FileNotFoundError):
            await LocalPtyTransport.spawn(
                ["/nonexistent-relay-shell-binary"], cwd=None, env={}, cols=80, rows=24
            )
    finally:
        seccomp.clear_active(token)
    assert m._stopped  # no child: the supervisor must not outlive the attempt


@pytest.mark.parametrize("audited", [False, True])
async def test_pty_owns_the_controlling_terminal(tmp_path: Path, audited: bool) -> None:
    """A24-S9: the program itself can open /dev/tty and Ctrl-C reaches its group."""
    from relay_shell.sessions import LocalPtyTransport, SessionRegistry

    (tmp_path / "sitecustomize.py").write_text("raise SystemExit(90)\\n")
    (tmp_path / "termios.py").write_text("raise SystemExit(91)\\n")
    code = """
import os, signal, sys
assert os.getcwd() == sys.argv[1]
assert sys.argv[2] == 'literal; $HOME'
assert os.getsid(0) == os.getpid() == os.getpgrp() == os.tcgetpgrp(0)
with open('/dev/tty', 'wb', buffering=0) as tty:
    assert os.tcgetpgrp(tty.fileno()) == os.getpgrp()
    assert os.get_terminal_size(tty.fileno()) == (93, 26)
    def stop(*args):
        tty.write(b'interrupted')
        raise SystemExit(0)
    signal.signal(signal.SIGINT, stop)
    tty.write(b'ready')
    signal.pause()
"""
    reg = SessionRegistry(2, 60, 4096)
    monitor = _monitor() if audited else None
    token = seccomp.set_active(monitor) if monitor else None
    try:
        tr = await LocalPtyTransport.spawn(
            [sys.executable, "-I", "-S", "-c", code, str(tmp_path), "literal; $HOME"],
            cwd=str(tmp_path),
            env={"PYTHONPATH": str(tmp_path)},
            cols=93,
            rows=26,
        )
        sess = await reg.add(kind="local", title="test", transport=tr, cols=93, rows=26)
        async with asyncio.timeout(10):
            for expected in ("ready", "interrupted"):
                text = ""
                while expected not in text:
                    text += await reg.recv(sess.id, timeout=1, max_bytes=4096)
                    assert "ended" not in text and "Traceback" not in text, text
                if expected == "ready":
                    await reg.send(sess.id, b"\x03")
            assert await tr._proc.wait() == 0
    finally:
        if token is not None:
            seccomp.clear_active(token)
        await reg.shutdown()
    if monitor:
        assert monitor._stopped


async def test_no_target_after_controlling_terminal_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from relay_shell import sessions

    # A pipe cannot be acquired as a terminal. No fallback to a plain spawn.
    monkeypatch.setattr(sessions.pty, "openpty", os.pipe)
    marker = tmp_path / "ran"
    try:
        tr = await sessions.LocalPtyTransport.spawn(
            ["/usr/bin/touch", str(marker)], cwd=None, env={}, cols=80, rows=24
        )
    except OSError as exc:
        assert exc.errno == errno.ENOTTY
    else:
        await tr.aclose()
        pytest.fail("the target was started without a controlling terminal")
    assert not marker.exists()


@pytest.mark.parametrize("audited", [False, True])
async def test_a_pty_reports_a_denied_target(tmp_path: Path, audited: bool) -> None:
    from relay_shell.sessions import LocalPtyTransport

    monitor = _monitor() if audited else None
    token = seccomp.set_active(monitor)
    try:
        with pytest.raises(PermissionError):
            await LocalPtyTransport.spawn([str(tmp_path)], cwd=None, env={}, cols=80, rows=24)
    finally:
        seccomp.clear_active(token)
    if monitor:
        assert monitor._stopped


@pytest.mark.parametrize("failure", ["early-exit", "timeout", "cancel"])
async def test_a_pty_never_adopts_an_unconfirmed_launcher(
    failure: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from relay_shell.sessions import LocalPtyTransport

    procs: list[asyncio.subprocess.Process] = []
    waiting = asyncio.Event()
    real_wait = seccomp.Launcher.wait_exec

    async def observe(self: seccomp.Launcher, proc: asyncio.subprocess.Process) -> None:
        procs.append(proc)
        waiting.set()
        await real_wait(self, proc)

    def fake(self: seccomp.Launcher, argv: list[str], *, terminal: bool) -> list[str]:
        assert terminal
        if failure == "early-exit":
            return ["/bin/true"]
        # The marker is not a successful exec until the pipe also closes.
        code = f"import os, time; os.write({self.pass_fds[0]}, b'+'); time.sleep(20)"
        return [sys.executable, "-I", "-S", "-c", code]

    monkeypatch.setattr(seccomp, "_START_HANDSHAKE_TIMEOUT", 1)
    monkeypatch.setattr(seccomp.Launcher, "wrap_argv", fake)
    monkeypatch.setattr(seccomp.Launcher, "wait_exec", observe)
    task = asyncio.create_task(
        LocalPtyTransport.spawn(["unused"], cwd=None, env={}, cols=80, rows=24)
    )
    await asyncio.wait_for(waiting.wait(), 5)
    if failure == "cancel":
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    elif failure == "timeout":
        with pytest.raises(TimeoutError):
            await task
    else:
        with pytest.raises(OSError, match=os.strerror(errno.EIO)):
            await task
    assert len(procs) == 1 and procs[0].returncode is not None


async def test_pty_spawn_without_monitor_is_unchanged() -> None:
    from relay_shell.sessions import LocalPtyTransport

    assert seccomp.get_active() is None
    tr = await LocalPtyTransport.spawn(
        ["/bin/echo", "x"], cwd=None, env=dict(os.environ), cols=80, rows=24
    )
    try:
        assert tr._monitor is None  # default spawn path: nothing attached
    finally:
        await tr.aclose()


# --- supervisor state machine (white-box, no privilege) ---------------------


def _monitor(**kw: object) -> seccomp.SeccompMonitor:
    defaults: dict[str, object] = {
        "cap": 8,
        "arch": "x86_64",
        "on_event": lambda e: None,
        "on_overflow": lambda p: None,
    }
    defaults.update(kw)
    return seccomp.SeccompMonitor(**defaults)  # type: ignore[arg-type]


def _wire(m: seccomp.SeccompMonitor) -> None:
    """Set up the monitor's sockets/pipes as ``arm`` would, without the thread."""
    m._psock, m._csock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    m._stop_r, m._stop_w = os.pipe()


def test_handshake_success_returns_listener_fd() -> None:
    m = _monitor()
    _wire(m)
    sent = os.open(os.devnull, os.O_RDONLY)
    try:
        assert m._csock is not None
        m._csock.sendmsg(
            [seccomp._HANDSHAKE_OK],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [sent]))],
        )
        got = m._handshake()
        assert got is not None and got >= 0
        os.close(got)
    finally:
        os.close(sent)
        m.stop()


def test_handshake_fail_status_returns_none() -> None:
    m = _monitor()
    _wire(m)
    try:
        assert m._csock is not None
        m._csock.sendmsg([seccomp._HANDSHAKE_FAIL])
        assert m._handshake() is None
    finally:
        m.stop()


def test_handshake_stop_signal_returns_none() -> None:
    m = _monitor()
    _wire(m)
    try:
        assert m._stop_w is not None
        os.write(m._stop_w, b"x")  # stop requested before any handshake
        assert m._handshake() is None
    finally:
        m.stop()


def test_handshake_without_sockets_returns_none() -> None:
    assert _monitor()._handshake() is None  # _psock/_stop_r are None


def test_supervise_handshakes_then_drains_to_completion() -> None:
    # Full _supervise: receive a (hung-up) pipe as the fake listener, then
    # _drain sees POLLHUP and returns, covering the success tail with no
    # privilege and no real notification.
    gaps: list[str] = []
    m = _monitor(on_degraded=gaps.append)
    _wire(m)
    lr, lw = os.pipe()
    os.close(lw)  # hang up the read end so _drain breaks immediately
    try:
        assert m._csock is not None
        m._csock.sendmsg(
            [seccomp._HANDSHAKE_OK],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [lr]))],
        )
        m._supervise()
        # No holder remains. Even before stop(), a finished supervisor
        # has already retired the duplicate and closed its control pipe.
        assert not gaps
        assert m._listener_fd is None
        assert m._stop_r is m._stop_w is None
    finally:
        with contextlib.suppress(OSError):
            os.close(lr)
        m.stop()


def test_drain_breaks_on_stop_signal() -> None:
    m = _monitor()
    m._stop_r, m._stop_w = os.pipe()
    lr, lw = os.pipe()
    try:
        os.write(m._stop_w, b"x")  # already-signalled stop
        m._drain(lr)  # stop_r readable -> immediate break
        assert m._count == 0  # broke on the stop signal before any notification
    finally:
        for fd in (lr, lw, m._stop_r, m._stop_w):
            with contextlib.suppress(OSError, TypeError):
                os.close(fd)  # type: ignore[arg-type]


def test_drain_breaks_on_listener_hangup() -> None:
    m = _monitor()
    m._stop_r, m._stop_w = os.pipe()
    lr, lw = os.pipe()
    os.close(lw)  # POLLHUP on lr
    try:
        m._drain(lr)
        assert m._count == 0  # broke on POLLHUP before any notification
    finally:
        for fd in (lr, m._stop_r, m._stop_w):
            with contextlib.suppress(OSError, TypeError):
                os.close(fd)  # type: ignore[arg-type]


def test_drain_breaks_on_recv_error() -> None:
    # A readable non-seccomp fd: POLLIN fires, the RECV ioctl fails (ENOTTY,
    # not ENOENT), and the loop stops rather than spinning.
    m = _monitor()
    m._stop_r, m._stop_w = os.pipe()
    lr, lw = os.pipe()
    os.write(lw, b"data")  # make lr readable
    try:
        m._drain(lr)
        assert m._count == 0  # RECV ioctl failed; no notification was dispatched
    finally:
        for fd in (lr, lw, m._stop_r, m._stop_w):
            with contextlib.suppress(OSError, TypeError):
                os.close(fd)  # type: ignore[arg-type]


def test_respond_continue_swallows_ioctl_error() -> None:
    m = _monitor()
    r, w = os.pipe()
    try:
        # ioctl on a pipe fails; the error is suppressed and the call returns
        # None instead of raising.
        assert m._respond_continue(w, 0xABCDEF) is None
    finally:
        os.close(r)
        os.close(w)


def test_extract_fd_absent_and_present() -> None:
    assert seccomp._extract_fd([]) is None
    assert seccomp._extract_fd([(socket.SOL_SOCKET, 0, b"")]) is None  # wrong cmsg type
    fd = os.open(os.devnull, os.O_RDONLY)
    try:
        data = array("i", [fd]).tobytes()
        assert seccomp._extract_fd([(socket.SOL_SOCKET, socket.SCM_RIGHTS, data)]) == fd
    finally:
        os.close(fd)


def test_safe_call_none_is_noop_and_forwards_args() -> None:
    seccomp._safe_call(None)  # no-op, must not raise
    seen: list[int] = []
    seccomp._safe_call(seen.append, 7)
    assert seen == [7]


def test_assembler_rejects_out_of_range_branch() -> None:
    asm = seccomp._Assembler()
    asm.jump(seccomp._JEQ_K, 0, "far", seccomp._FALL)
    for _ in range(300):  # push "far" past the 8-bit branch-offset ceiling
        asm.stmt(seccomp._LD_W_ABS, 0)
    asm.label("far")
    asm.stmt(seccomp._RET_K, 0)
    with pytest.raises(ValueError):
        asm.assemble()


def test_kernel_at_least_parsing() -> None:
    assert seccomp._kernel_at_least("6.18.5", 5, 5)
    assert seccomp._kernel_at_least("5.5.0", 5, 5)
    assert seccomp._kernel_at_least("6", 5, 5)  # no minor component
    assert not seccomp._kernel_at_least("5.4.99", 5, 5)
    assert not seccomp._kernel_at_least("not-a-version", 5, 5)  # ValueError -> False


def test_has_cap_sys_admin_returns_bool() -> None:
    assert isinstance(seccomp._has_cap_sys_admin(), bool)


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_platform_support_unsupported_reasons(monkeypatch: pytest.MonkeyPatch, arch: str) -> None:
    # Drive every gate in platform_support(). lru_cache is cleared before each
    # branch and once more in finally so the real value is recomputed after.
    try:
        seccomp.platform_support.cache_clear()
        monkeypatch.setattr(seccomp.sys, "platform", "darwin")
        assert "not Linux" in seccomp.platform_support().reason

        monkeypatch.setattr(seccomp.sys, "platform", "linux")
        monkeypatch.setattr(seccomp.platform, "release", lambda: "6.0.0")

        seccomp.platform_support.cache_clear()
        monkeypatch.setattr(seccomp.platform, "machine", lambda: "risc-v")
        assert "unsupported arch" in seccomp.platform_support().reason
        monkeypatch.setattr(seccomp.platform, "machine", lambda: arch)

        with monkeypatch.context() as abi:
            seccomp.platform_support.cache_clear()
            abi.setattr(seccomp.sys, "byteorder", "big")
            assert "unsupported ABI" in seccomp.platform_support().reason

        with monkeypatch.context() as abi:
            seccomp.platform_support.cache_clear()
            abi.setattr(seccomp.ctypes, "c_void_p", ctypes.c_uint32)
            assert "unsupported ABI" in seccomp.platform_support().reason

        seccomp.platform_support.cache_clear()
        monkeypatch.setattr(seccomp.platform, "release", lambda: "4.19.0")
        assert "below 5.5" in seccomp.platform_support().reason
        monkeypatch.setattr(seccomp.platform, "release", lambda: "6.0.0")

        seccomp.platform_support.cache_clear()
        monkeypatch.setattr(seccomp, "_has_cap_sys_admin", lambda: False)
        assert "CAP_SYS_ADMIN" in seccomp.platform_support().reason
        monkeypatch.setattr(seccomp, "_has_cap_sys_admin", lambda: True)

        seccomp.platform_support.cache_clear()
        monkeypatch.setattr(seccomp, "_notif_sizes", lambda: None)
        assert "GET_NOTIF_SIZES" in seccomp.platform_support().reason

        seccomp.platform_support.cache_clear()
        monkeypatch.setattr(seccomp, "_notif_sizes", lambda: seccomp._NotifSizes(1, 2, 3))
        assert "ABI sizes" in seccomp.platform_support().reason

        seccomp.platform_support.cache_clear()
        monkeypatch.setattr(seccomp, "_notif_sizes", lambda: seccomp._NotifSizes(80, 24, 64))
        good = seccomp.platform_support()
        assert good.ok and good.reason == "ok"
    finally:
        seccomp.platform_support.cache_clear()


# --- privileged end-to-end tests (marked + auto-skip) -----------------------


def _settings(tmp_path: Path, **over: object) -> Settings:
    base: dict[str, object] = {
        "transport": "stdio",
        "audit_path": str(tmp_path / "audit.jsonl"),
        "policy_mode": "open",
        "ssh_known_hosts": "ignore",
        "ssh_config": str(tmp_path / "no_ssh_config"),
        "inventory": "",
        "auth_state_dir": str(tmp_path / "oauth"),
        "seccomp_notify": True,
    }
    base.update(over)
    return Settings(**base)  # type: ignore[arg-type]


@pytest.mark.seccomp
@requires_seccomp
async def test_run_command_observes_execve_and_write_open(tmp_path: Path) -> None:
    target = tmp_path / "written"
    events: list[seccomp.SyscallEvent] = []
    monitor = seccomp.SeccompMonitor(
        cap=512,
        arch=_SUPPORT.arch,
        on_event=events.append,
        on_overflow=lambda pid: None,
    )
    token = seccomp.set_active(monitor)
    try:
        out, code = await run_command(
            f"/bin/echo hi > {target} && /bin/echo done", timeout=15, use_shell=True
        )
    finally:
        seccomp.clear_active(token)
    assert code == 0, out
    assert target.exists()  # the child genuinely ran (CONTINUE, not blocked)
    names = {e.syscall for e in events}
    assert "execve" in names
    assert "openat" in names  # the write redirection
    # Every event carries the child pid and six numeric args (no buffer deref).
    for e in events:
        assert e.pid > 0
        assert len(e.args) == 6


@pytest.mark.seccomp
@requires_seccomp
async def test_readonly_open_is_not_notified(tmp_path: Path) -> None:
    # `cat` of an existing file opens it O_RDONLY -> must NOT trap. Only the
    # execve of cat should show up, proving the write-flag predicate works.
    src = tmp_path / "src.txt"
    src.write_text("payload\n")
    events: list[seccomp.SyscallEvent] = []
    monitor = seccomp.SeccompMonitor(
        cap=512, arch=_SUPPORT.arch, on_event=events.append, on_overflow=lambda p: None
    )
    token = seccomp.set_active(monitor)
    try:
        out, code = await run_command(f"/bin/cat {src}", timeout=15, use_shell=False)
    finally:
        seccomp.clear_active(token)
    assert code == 0 and "payload" in out
    opens = [e for e in events if e.syscall in ("open", "openat")]
    assert opens == [], f"read-only open was notified: {opens}"


@pytest.mark.seccomp
@requires_seccomp
async def test_overflow_caps_emission_but_child_completes(tmp_path: Path) -> None:
    events: list[str] = []
    overflows: list[int] = []
    monitor = seccomp.SeccompMonitor(
        cap=1,
        arch=_SUPPORT.arch,
        on_event=lambda e: events.append(e.syscall),
        on_overflow=overflows.append,
    )
    token = seccomp.set_active(monitor)
    try:
        out, code = await run_command(
            "/bin/true; /bin/true; /bin/true; /bin/echo ok", timeout=15, use_shell=True
        )
    finally:
        seccomp.clear_active(token)
    assert code == 0 and "ok" in out  # CONTINUE past the cap -> child finishes
    assert len(events) == 1  # exactly one event emitted before the cap
    assert len(overflows) == 1  # one overflow marker


@pytest.mark.seccomp
@requires_seccomp
async def test_server_writes_syscall_notify_audit_lines(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    mcp = build_server(settings)
    content = (
        await mcp.call_tool("shell_exec", {"command": "/bin/echo seccomp-e2e", "use_shell": True})
    ).content
    text = "".join(getattr(b, "text", "") for b in content)
    assert "seccomp-e2e" in text

    records = [
        json.loads(line)
        for line in Path(settings.audit_path).read_text().splitlines()
        if line.strip()
    ]
    tools = [r["tool"] for r in records]
    assert "shell_exec" in tools  # the tool-call record
    assert "syscall_notify" in tools  # at least one additive syscall event

    syscall_recs = [r for r in records if r["tool"] == "syscall_notify"]
    assert any(r["syscall"] == "execve" for r in syscall_recs)
    for r in syscall_recs:
        assert r["tier"] == 0
        assert isinstance(r["syscall_args"], list) and len(r["syscall_args"]) == 6
        # The output body must never reach the audit log, syscall events included.
        assert "output_sha256" not in r  # distinct shape from a tool-call record


@pytest.mark.seccomp
@requires_seccomp
async def test_server_info_reports_seccomp_block(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    mcp = build_server(settings)
    content = (await mcp.call_tool("server_info", {})).content
    text = "".join(getattr(b, "text", "") for b in content)
    info = json.loads(text)
    assert info["seccomp"]["notify"] is True
    assert info["seccomp"]["supported"] is True
    assert info["seccomp"]["cap"] == settings.seccomp_notify_cap
    assert info["seccomp"]["filter_version"] == seccomp.SECCOMP_FILTER_VERSION


@pytest.mark.seccomp
@requires_seccomp
async def test_prctl_filter_notifies_only_listed_options_live(tmp_path: Path) -> None:
    # The launcher must preserve the parent's no_new_privs state.
    # Reading that state and setting a name must both stay silent.
    inherited = ctypes.CDLL(None).prctl(_PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
    assert inherited in (0, 1)
    events: list[seccomp.SyscallEvent] = []
    monitor = seccomp.SeccompMonitor(
        cap=512, arch=_SUPPORT.arch, on_event=events.append, on_overflow=lambda p: None
    )
    body = (
        "import ctypes; libc = ctypes.CDLL(None); "
        f"assert libc.prctl(39, 0, 0, 0, 0) == {inherited}; "
        "libc.prctl(15, b'relay-nm'); "  # PR_SET_NAME: near-miss, must stay silent
        "libc.prctl(8, 0); "  # PR_SET_KEEPCAPS: notified (harmless no-op value)
        "print('prctl-done')"
    )
    token = seccomp.set_active(monitor)
    try:
        out, code = await run_command(f'{sys.executable} -c "{body}"', timeout=30, use_shell=True)
    finally:
        seccomp.clear_active(token)
    assert code == 0 and "prctl-done" in out
    prctls = [e for e in events if e.syscall == "prctl"]
    assert any(e.args[0] == 8 for e in prctls), f"PR_SET_KEEPCAPS not observed: {prctls}"
    for e in prctls:
        assert e.args[0] in seccomp.PRCTL_NOTIFIED_OPTIONS, f"unlisted option trapped: {e}"


@pytest.mark.seccomp
@requires_seccomp
async def test_shell_spawn_session_emits_syscall_notify_lines(tmp_path: Path) -> None:
    # B-026: a PTY session's child carries the filter for the session's whole
    # life: the spawned shell's own execve and commands run *inside* the
    # session are observed, and closing the session releases the supervisor.
    settings = _settings(tmp_path)
    mcp = build_server(settings)

    def _text(content: object) -> str:
        return "".join(getattr(b, "text", "") for b in content)  # type: ignore[union-attr]

    content = (await mcp.call_tool("shell_spawn", {"command": "/bin/sh"})).content
    spawn_out = _text(content)
    m = re.search(r"session (\S+) started", spawn_out)
    assert m, spawn_out
    sid = m.group(1)

    await mcp.call_tool("session_send", {"session_id": sid, "data": "/bin/echo from-session"})
    seen = ""
    for _ in range(20):
        content = (await mcp.call_tool("session_recv", {"session_id": sid, "timeout": 1})).content
        seen += _text(content)
        if "from-session" in seen:
            break
    assert "from-session" in seen
    # session_kill closes the session; transport.aclose() joins the
    # supervisor, so every dispatched event is on disk after this call.
    await mcp.call_tool("session_kill", {"session_id": sid})

    records = [
        json.loads(line)
        for line in Path(settings.audit_path).read_text().splitlines()
        if line.strip()
    ]
    syscall_recs = [r for r in records if r["tool"] == "syscall_notify"]
    assert any(r["syscall"] == "execve" for r in syscall_recs), (
        f"PTY session left no execve syscall_notify lines: {[r['tool'] for r in records]}"
    )


@pytest.mark.seccomp
@requires_seccomp
async def test_syscall_events_extend_the_audit_chain(tmp_path: Path) -> None:
    # With the tamper-evident chain on, the additive syscall_notify lines must
    # be chained in the same stream as the tool-call record and verify clean.
    from relay_shell.audit import verify_chain

    settings = _settings(tmp_path, audit_chain=True)
    mcp = build_server(settings)
    await mcp.call_tool("shell_exec", {"command": "/bin/echo chain", "use_shell": True})

    result = verify_chain(settings.audit_path)
    assert result.ok, result.reason
    assert result.anchored
    records = [
        json.loads(line)
        for line in Path(settings.audit_path).read_text().splitlines()
        if line.strip()
    ]
    # Both record kinds are present and every line carries chain fields.
    assert {"shell_exec", "syscall_notify"} <= {r["tool"] for r in records}
    assert all("seq" in r and "prev" in r and "chain" in r for r in records)


@pytest.mark.seccomp
@requires_seccomp
async def test_background_process_keeps_working_after_the_call_ends(tmp_path: Path) -> None:
    # A14-R4: stop() used to close the notify listener when the call returned; every
    # process still carrying the filter (a backgrounded job) then got ENOSYS for each
    # notified syscall (here: the write open of the redirection), contradicting
    # ADR 0006 "never blocks / falls back to ALLOW".
    target = tmp_path / "survived"
    events: list[seccomp.SyscallEvent] = []
    monitor = seccomp.SeccompMonitor(
        cap=512, arch=_SUPPORT.arch, on_event=events.append, on_overflow=lambda p: None
    )
    token = seccomp.set_active(monitor)
    try:
        out, code = await run_command(
            f"( /bin/sleep 1.5; /bin/echo ok > {target} ) >/dev/null 2>&1 &",
            timeout=15,
            use_shell=True,
        )
    finally:
        seccomp.clear_active(token)
    assert code == 0, out
    assert monitor._stopped  # the call is over and the monitor was stopped
    # Creation/truncation precedes the write; wait for completed output rather
    # than racing the background process as soon as its directory entry exists.
    assert await asyncio.to_thread(
        _poll_until, lambda: target.exists() and target.read_text() == "ok\n", 8
    )
    assert target.read_text() == "ok\n"
    # Once the last process carrying the filter has exited the kernel reports hang-up
    # and the detached server releases the listener (no fd/entry is kept for ever).
    assert await asyncio.to_thread(_poll_until, lambda: seccomp._DETACHED.count() == 0, 8)


# --- detached listener server (portable: plain pipes stand in for notify fds) ---


def _poll_until(predicate: Callable[[], bool], seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


def _closed(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError:
        return True
    return False


def _wait_closed(fd: int, seconds: float = 5.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if _closed(fd):
            return True
        time.sleep(0.05)
    return _closed(fd)


def test_hung_up_reports_whether_the_filter_holders_are_gone() -> None:
    lr, lw = os.pipe()
    try:
        assert seccomp.SeccompMonitor._hung_up(lr) is False  # a writer still exists
        os.close(lw)
        assert seccomp.SeccompMonitor._hung_up(lr) is True
    finally:
        with contextlib.suppress(OSError):
            os.close(lr)
    assert seccomp.SeccompMonitor._hung_up(987654) is True  # invalid fd: nothing to serve


def test_detached_server_keeps_a_live_listener_and_closes_it_on_hangup() -> None:
    server = seccomp._DetachedServer()
    lr, lw = os.pipe()
    # After adoption the server owns the read end. Closing its number
    # again can affect a descriptor opened by an unrelated test.
    adopted = server.adopt(lr, 0, 0, 80, seccomp._RESP_PACK)
    try:
        assert adopted
        time.sleep(0.3)
        assert not _closed(lr)  # the filter holder (write end) is still alive
        assert server.count() == 1
    finally:
        if not adopted:
            os.close(lr)
        os.close(lw)
    assert _wait_closed(lr)  # hang-up -> listener released
    deadline = time.monotonic() + 3
    while server.count() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.count() == 0


def test_detached_server_closes_the_oldest_beyond_its_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(seccomp, "_DETACHED_MAX", 1)
    server = seccomp._DetachedServer()
    first_r, first_w = os.pipe()
    second_r, second_w = os.pipe()
    owned = {first_r, first_w, second_r, second_w}
    try:
        assert server.adopt(first_r, 0, 0, 80, seccomp._RESP_PACK)
        owned.remove(first_r)
        time.sleep(0.2)
        assert server.adopt(second_r, 0, 0, 80, seccomp._RESP_PACK)
        owned.remove(second_r)
        assert _wait_closed(first_r)  # evicted (with a logged warning)
        assert not _closed(second_r)
    finally:
        # After both adoptions, only the writers are ours. Let the
        # server finish closing the last reader before another test runs.
        for fd in owned:
            os.close(fd)
    assert _wait_closed(second_r)


def test_stop_hands_a_live_listener_to_the_detached_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handed: list[int] = []
    monkeypatch.setattr(seccomp._DETACHED, "adopt", lambda fd, *a: handed.append(fd) or True)  # type: ignore[arg-type]
    m = _monitor()
    _wire(m)
    lr, lw = os.pipe()  # a listener whose writer (a surviving process) is alive
    m._listener_fd = lr
    try:
        m.stop()
        assert handed == [lr]
        assert m._listener_fd is None
        assert not _closed(lr)  # ownership moved: stop() must not close it
        # A hung-up listener has no holders left: closed directly, not handed over.
        hr, hw = os.pipe()
        os.close(hw)
        m2 = _monitor()
        _wire(m2)
        m2._listener_fd = hr
        m2.stop()
        assert handed == [lr] and _closed(hr)
    finally:
        for fd in (lr, lw):
            with contextlib.suppress(OSError):
                os.close(fd)


# --- EINTR handling in the shared RECV + CONTINUE helper (fake libc, no privilege) ---


class _FakeLibc:
    """ioctl stand-in: a scripted list of (return value, errno) per command."""

    def __init__(self, recv: list[tuple[int, int]], send: list[tuple[int, int]]) -> None:
        self.script = {1: list(recv), 2: list(send)}
        self.calls: list[int] = []

    def ioctl(self, _fd: int, cmd: int, _arg: int) -> int:
        self.calls.append(cmd)
        rc, err = self.script[cmd].pop(0)
        ctypes.set_errno(err)
        return rc


def _use_fake_libc(monkeypatch: pytest.MonkeyPatch, fake: _FakeLibc) -> None:
    monkeypatch.setattr(seccomp, "_libc", fake)


def test_recv_is_retried_on_eintr_and_still_answers_continue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeLibc(
        recv=[(-1, errno.EINTR), (-1, errno.EINTR), (0, 0)], send=[(-1, errno.EINTR), (0, 0)]
    )
    _use_fake_libc(monkeypatch, fake)
    keep, parsed = seccomp._recv_and_continue(5, 1, 2, 80, seccomp._RESP_PACK)
    assert keep is True and parsed is not None
    assert fake.calls == [1, 1, 1, 2, 2]  # 3 RECV attempts, then CONTINUE retried once


def test_recv_enoent_keeps_serving_but_a_hard_error_stops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_fake_libc(monkeypatch, _FakeLibc(recv=[(-1, errno.ENOENT)], send=[]))
    assert seccomp._recv_and_continue(5, 1, 2, 80, seccomp._RESP_PACK) == (True, None)
    _use_fake_libc(monkeypatch, _FakeLibc(recv=[(-1, errno.ENOTTY)], send=[]))
    assert seccomp._recv_and_continue(5, 1, 2, 80, seccomp._RESP_PACK) == (False, None)


def test_persistent_eintr_does_not_close_the_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeLibc(recv=[(-1, errno.EINTR)] * seccomp._EINTR_RETRIES, send=[])
    _use_fake_libc(monkeypatch, fake)
    # Gave up retrying, but poll will report the listener again: keep serving it.
    assert seccomp._recv_and_continue(5, 1, 2, 80, seccomp._RESP_PACK) == (True, None)
    assert fake.calls == [1] * seccomp._EINTR_RETRIES


def test_filter_v3_covers_creat_and_all_openat2_calls() -> None:
    assert seccomp.SECCOMP_FILTER_VERSION >= 3
    prog = seccomp.build_filter("x86_64")
    for name in ("creat", "openat2"):
        assert _run_bpf(prog, arch=_SIM_ARCH, nr=_SIM_NR[name]) == _NOTIF
        assert _run_bpf(prog, arch=0x40000003, nr=_SIM_NR[name]) == _ALLOW


async def test_launcher_isolated_from_cwd_and_pythonpath(tmp_path: Path) -> None:
    # A fresh -I -S interpreter cannot import caller-controlled startup code.
    (tmp_path / "sitecustomize.py").write_text("raise SystemExit(91)\n")
    (tmp_path / "socket.py").write_text("raise SystemExit(92)\n")
    m = _monitor()
    token = seccomp.set_active(m)
    try:
        out, code = await run_command(
            "/bin/echo 'literal; $HOME'",
            use_shell=False,
            cwd=str(tmp_path),
            env_json=json.dumps({"PYTHONPATH": str(tmp_path)}),
            timeout=10,
        )
        assert code == 0 and out == "literal; $HOME\n"
        assert m._stopped
    finally:
        seccomp.clear_active(token)
        await m.astop()


async def test_async_stop_keeps_loop_responsive_and_completes_on_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    m = _monitor()
    entered, release = threading.Event(), threading.Event()
    original = m.stop

    def slow_stop() -> None:
        entered.set()
        if not release.wait(2):
            raise AssertionError("event loop failed to release cleanup")
        original()

    monkeypatch.setattr(m, "stop", slow_stop)
    task = asyncio.create_task(m.astop())
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        task.cancel()
        await asyncio.sleep(0.01)
        assert not task.done()
        task.cancel()
        await asyncio.sleep(0.01)
        assert not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert m._stopped
    finally:
        release.set()
        if not task.done():
            await task


@pytest.mark.seccomp
@requires_seccomp
async def test_live_creat_and_openat2_are_observed(tmp_path: Path) -> None:
    from relay_shell.shelltools import run_script

    events: list[seccomp.SyscallEvent] = []
    m = seccomp.SeccompMonitor(
        cap=128, arch=_SUPPORT.arch, on_event=events.append, on_overflow=lambda _: None
    )
    script = r"""
import ctypes, os
lib = ctypes.CDLL(None, use_errno=True)
class How(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64),
                ("resolve", ctypes.c_uint64)]
path = b"creat-proof"
if os.uname().machine == "x86_64":
    fd = lib.syscall(85, path, 0o600)
else:
    assert os.uname().machine == "aarch64"
    fd = lib.creat(path, 0o600)  # libc uses openat on AArch64
assert fd >= 0, ctypes.get_errno()
os.write(fd, b"proof")
os.close(fd)
how = How(os.O_RDONLY, 0, 0)
fd = lib.syscall(437, -100, path, ctypes.byref(how), ctypes.sizeof(how))
assert fd >= 0, ctypes.get_errno()
assert os.read(fd, 5) == b"proof"
os.close(fd)
print("continued")
"""
    token = seccomp.set_active(m)
    try:
        out, code = await run_script(script, interpreter="python", timeout=10, cwd=str(tmp_path))
        assert code == 0 and out == "continued\n"
        created = ("creat", 85) if _SUPPORT.arch == "x86_64" else ("openat", 56)
        assert {created, ("openat2", 437)} <= {(event.syscall, event.nr) for event in events}
        if _SUPPORT.arch == "aarch64":
            assert any(e.nr == 56 and e.args[2] & os.O_CREAT for e in events)
    finally:
        seccomp.clear_active(token)
        await m.astop()


@pytest.mark.parametrize(
    ("abi", "audit", "openat"), [("x86_64", _SIM_ARCH, 257), ("aarch64", 0xC00000B7, 56)]
)
def test_filter_v5_mount_api_and_truncation(abi: str, audit: int, openat: int) -> None:
    program = seccomp.build_filter(abi)
    # Native Linux UAPI numbers, independent of the mapping used to assemble the filter.
    for number, name in (
        (428, "open_tree"),
        (429, "move_mount"),
        (430, "fsopen"),
        (431, "fsconfig"),
        (432, "fsmount"),
        (433, "fspick"),
        (442, "mount_setattr"),
        (467, "open_tree_attr"),
    ):
        assert seccomp.syscall_name(abi, number) == name
        assert _run_bpf(program, arch=audit, nr=number) == _NOTIF
        assert _run_bpf(program, arch=0x40000003, nr=number) == _ALLOW
    for number in (427, 434, 441, 443, 457, 458, 466, 468):
        assert _run_bpf(program, arch=audit, nr=number) == _ALLOW
    for flags, result in ((0o1000, _NOTIF), (0o2000000, _ALLOW), (0, _ALLOW)):
        assert _run_bpf(program, arch=audit, nr=openat, args=(0, 0, flags, 0, 0, 0)) == result
        if abi == "x86_64":
            assert _run_bpf(program, arch=audit, nr=2, args=(0, flags, 0, 0, 0, 0)) == result
    assert seccomp.SECCOMP_FILTER_VERSION >= 5


def test_stop_and_handshake_ready_together(monkeypatch: pytest.MonkeyPatch) -> None:
    m = _monitor()
    _wire(m)
    taken: list[int] = []
    monkeypatch.setattr(seccomp._DETACHED, "adopt", lambda fd, *args: taken.append(fd) or True)
    read, write = os.pipe()
    try:
        assert m._csock is not None and m._stop_w is not None
        m._csock.sendmsg(
            [seccomp._HANDSHAKE_OK],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [read]))],
        )
        os.write(m._stop_w, b"x")
        m._supervise()
        m.stop()
        assert len(taken) == 1
        assert os.fstat(taken[0]).st_ino == os.fstat(read).st_ino
    finally:
        m.stop()
        for fd in [*taken, read, write]:
            os.close(fd)


@pytest.mark.parametrize("stage", ["receive", "audit", "handshake"])
def test_stalled_supervisor_keeps_one_listener_owner(
    stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    entered, resume = threading.Event(), threading.Event()
    transferred: list[int] = []
    calls: list[int] = []
    read, write = os.pipe()
    os.write(write, b"x")

    def hold(where: str) -> None:
        if stage == where:
            entered.set()
            resume.wait(10)

    def handshake() -> int:
        hold("handshake")
        return read

    def recv(fd: int, *args: object) -> tuple[bool, tuple[int, int, int, tuple[int, ...]]]:
        calls.append(fd)
        hold("receive")
        return True, (1, 2, 59, (0,) * 6)

    monkeypatch.setattr(seccomp, "_STOP_JOIN_TIMEOUT", 0.02)
    monkeypatch.setattr(seccomp, "_recv_and_continue", recv)
    monkeypatch.setattr(seccomp._DETACHED, "adopt", lambda fd, *a: transferred.append(fd) or True)
    m = _monitor(on_event=lambda _: hold("audit"))
    _wire(m)
    monkeypatch.setattr(m, "_handshake", handshake)
    m._thread = threading.Thread(target=m._supervise, daemon=True)
    m._thread.start()
    try:
        assert entered.wait(5)
        m.stop()
        m.stop()
        assert m._thread.is_alive()
        assert not _closed(read)
        assert transferred == ([read] if stage == "audit" else [])
        resume.set()
        m._thread.join(5)
        assert not m._thread.is_alive()
        assert calls == ([] if stage == "handshake" else [read])
        assert transferred == [read] and not _closed(read)
        assert m._listener_fd is m._stop_r is m._stop_w is None
    finally:
        resume.set()
        m._thread.join(5)
        m.stop()
        os.close(write)
        if read in transferred:
            os.close(read)


def test_failed_handoff_marks_the_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    gaps: list[str] = []
    m = _monitor(on_degraded=gaps.append)
    read, write = os.pipe()
    m._listener_fd = read
    monkeypatch.setattr(seccomp._DETACHED, "adopt", lambda *a: False)
    try:
        m.stop()
        m.stop()
        assert _closed(read)
        assert len(gaps) == 1 and "listener" in gaps[0]
    finally:
        os.close(write)


@pytest.mark.seccomp
@requires_seccomp
async def test_live_stalled_sink_survivor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Block the callback *after* CONTINUE for the initial exec. A surviving filter
    # holder must be able to write even before that callback returns.
    entered, resume = threading.Event(), threading.Event()

    def hold(event: seccomp.SyscallEvent) -> None:
        entered.set()
        resume.wait(30)

    monkeypatch.setattr(seccomp, "_STOP_JOIN_TIMEOUT", 0.05)
    monitor = _monitor(arch=_SUPPORT.arch, on_event=hold)
    extras = monitor.arm()
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *monitor.wrap_argv(["/bin/sh", "-c", "read line && echo ok > continued"]),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=tmp_path,
            start_new_session=True,
            **extras,  # type: ignore[arg-type]
        )
        await monitor.wait_exec(proc)
        assert await asyncio.to_thread(entered.wait, 5)
        await monitor.astop()
        assert monitor._thread is not None and monitor._thread.is_alive()
        await asyncio.wait_for(proc.communicate(b"go\n"), 8)
        assert proc.returncode == 0 and (tmp_path / "continued").read_text() == "ok\n"
        assert not resume.is_set()
        assert await asyncio.to_thread(_poll_until, lambda: seccomp._DETACHED.count() == 0, 5)
    finally:
        resume.set()
        if proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await asyncio.wait_for(proc.wait(), 5)
        await monitor.astop()
        if monitor._thread is not None:
            await asyncio.to_thread(monitor._thread.join, 5)
            assert not monitor._thread.is_alive()


@pytest.mark.seccomp
@requires_seccomp
async def test_live_mount_api_and_truncating_read(tmp_path: Path) -> None:
    from relay_shell.shelltools import run_script

    (tmp_path / "short").write_text("before")
    events: list[seccomp.SyscallEvent] = []
    monitor = _monitor(arch=_SUPPORT.arch, cap=128, on_event=events.append)
    # No mount is created. Invalid descriptors and null path arguments exercise
    # the notification before the kernel rejects each operation.
    script = """
import ctypes, os
lib = ctypes.CDLL(None)
for nr in (428, 429, 430, 431, 432, 433, 442, 467):
    assert lib.syscall(nr, -1, 0, 0, 0, 0, 0) == -1
os.close(os.open('short', os.O_RDONLY | os.O_TRUNC))
print('continued')
"""
    token = seccomp.set_active(monitor)
    try:
        out, code = await run_script(script, interpreter="python", timeout=15, cwd=str(tmp_path))
        assert code == 0 and out == "continued\n"
        assert (tmp_path / "short").read_bytes() == b""
        assert {428, 429, 430, 431, 432, 433, 442, 467} <= {e.nr for e in events}
        assert any(e.syscall == "openat" and e.args[2] & os.O_TRUNC for e in events)
    finally:
        seccomp.clear_active(token)
        await monitor.astop()


def test_detached_server_can_retry_a_failed_start(monkeypatch: pytest.MonkeyPatch) -> None:
    server = seccomp._DetachedServer()
    read, write = os.pipe()
    owned = True

    def fail(thread: threading.Thread) -> None:
        raise RuntimeError("unavailable")

    try:
        with monkeypatch.context() as blocked:
            blocked.setattr(threading.Thread, "start", fail)
            assert not server.adopt(read, 1, 2, 80, seccomp._RESP_PACK)
        assert not _closed(read)
        assert server._wake_r is server._wake_w is server._thread is None
        assert server.count() == 0
        assert server.adopt(read, 1, 2, 80, seccomp._RESP_PACK)
        owned = False
    finally:
        if owned:
            os.close(read)
        os.close(write)
    assert _wait_closed(read)
    assert _poll_until(lambda: server.count() == 0, 5)
