"""Opt-in, audit-only syscall notification channel (ADR 0006, B-021).

This module observes selected syscalls made by a local child, starting
with the target ``exec``. A ``seccomp-bpf`` filter requests user notifications
(``SECCOMP_RET_USER_NOTIF``). The parent records events up to the configured
cap. Its only response is ``SECCOMP_USER_NOTIF_FLAG_CONTINUE``. The kernel
waits for that response, so listener availability matters.

The filter is installed by a fresh launcher: this file, run by absolute path in
an isolated interpreter (``-I -S``), installs it and then execs the target in
the same process, so no Python callback runs between fork and exec in the
threaded parent (ADR 0014). Every ``openat2`` is reported without
dereferencing its flags.

Posture invariant (ADR 0002 preserved verbatim): a seccomp filter can be
installed with ``CAP_SYS_ADMIN`` or by first latching ``no_new_privs``. Only
the ``CAP_SYS_ADMIN`` path is used. Latching ``no_new_privs`` would silently
disable set-uid escalation in the child (``sudo`` would stop working), a
capability regression this project forbids. So the channel activates **only**
when the server process holds ``CAP_SYS_ADMIN`` (e.g. runs as root, a
supported privileged posture). Without the channel, one-shot commands
launch directly. Local PTYs still use the isolated launcher to claim
the inherited controlling terminal before exec. A failed claim stops
that launch.

Scope: the one-shot local executor (``shell_exec`` / ``shell_script``
/ ``ssh_keyscan`` via :mod:`relay_shell.shelltools`) and long-lived local
PTY sessions (``shell_spawn`` via :mod:`relay_shell.sessions`, where the
monitor's lifetime follows the session, runbook B-026). SSH sessions have
no local child (``asyncssh`` runs in-process), so nothing is observed there.
The channel requires native little-endian 64-bit Linux on ``x86_64`` or
``aarch64`` and a kernel of at least 5.5. Other platforms report
``supported=False`` and no-op.

Filter-installation refusal leaves the target unfiltered and records degraded
auditing. Once installed, the filter requires a live supervisor to answer
CONTINUE: losing every listener makes notified syscalls fail with ENOSYS, rather
than removing the filter. Detached handoff reduces this gap but has a finite cap;
this audit channel is not an availability-independent observer.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import errno
import fcntl
import logging
import os
import platform
import select
import signal
import socket
import struct
import sys
import termios
import threading
from array import array
from collections.abc import Callable
from contextvars import ContextVar, Token
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Final

__all__ = [
    "NOTIFIED_SYSCALLS",
    "PRCTL_NOTIFIED_OPTIONS",
    "SECCOMP_FILTER_VERSION",
    "Launcher",
    "PlatformSupport",
    "SeccompMonitor",
    "SyscallEvent",
    "await_owned",
    "build_filter",
    "clear_active",
    "get_active",
    "platform_support",
    "set_active",
    "syscall_name",
]

_log = logging.getLogger("relay_shell.seccomp")

# Bump whenever the installed filter or the notified-syscall set changes, so
# server_info can identify the filter policy in use.
# Mirrors patterns.PATTERNS_VERSION.
# 5: mount API and truncating opens on both native ABIs.
# 4: native AArch64 support. The x86-64 program is unchanged.
# 3: creat and all openat2 calls joined (pointer flags are not dereferenced).
# 2: prctl joined the notified set, gated on the privilege-relevant
#    PRCTL_NOTIFIED_OPTIONS via the eq-any predicate (runbook B-024).
SECCOMP_FILTER_VERSION: Final = 5

# --- kernel ABI constants (validated against a live host; see ADR 0006) -----

_SECCOMP_SET_MODE_FILTER = 1
_SECCOMP_GET_NOTIF_SIZES = 3
# NEW_LISTENER is (1 << 3); (1 << 4) is TSYNC_ESRCH, an off-by-one that silently
# installs a plain (listener-less) filter.
_SECCOMP_FILTER_FLAG_NEW_LISTENER = 1 << 3
_SECCOMP_USER_NOTIF_FLAG_CONTINUE = 1

_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_USER_NOTIF = 0x7FC00000

# The filter guards on data.arch so a 32-bit/compat syscall on a 64-bit host is
# not misread against the 64-bit number table: it falls through to ALLOW, i.e.
# compat syscalls are not notified (an audit aid, not a sandbox).
_AUDIT_ARCH_X86_64 = 0xC000003E
_AUDIT_ARCH_AARCH64 = 0xC00000B7

# Per-arch syscall numbers. Only validated arches ship here; an unknown arch makes
# platform_support() report unsupported, so a guessed number can never notify the
# wrong syscall.
_SYSCALLS: Final[dict[str, dict[str, int]]] = {
    "x86_64": {
        "execve": 59,
        "execveat": 322,
        "ptrace": 101,
        "mount": 165,
        "umount2": 166,
        "unshare": 272,
        "setns": 308,
        "chroot": 161,
        "pivot_root": 155,
        "setuid": 105,
        "setgid": 106,
        "setreuid": 113,
        "setregid": 114,
        "setresuid": 117,
        "setresgid": 119,
        "openat": 257,
        "open": 2,
        "creat": 85,
        "openat2": 437,
        "open_tree": 428,
        "move_mount": 429,
        "fsopen": 430,
        "fsconfig": 431,
        "fsmount": 432,
        "fspick": 433,
        "mount_setattr": 442,
        "open_tree_attr": 467,
        "prctl": 157,
    },
    # Linux arm64 UAPI (asm/unistd_64.h). libc routes open and creat to openat.
    "aarch64": {
        "execve": 221,
        "execveat": 281,
        "ptrace": 117,
        "mount": 40,
        "umount2": 39,
        "unshare": 97,
        "setns": 268,
        "chroot": 51,
        "pivot_root": 41,
        "setuid": 146,
        "setgid": 144,
        "setreuid": 145,
        "setregid": 143,
        "setresuid": 147,
        "setresgid": 149,
        "openat": 56,
        "openat2": 437,
        "open_tree": 428,
        "move_mount": 429,
        "fsopen": 430,
        "fsconfig": 431,
        "fsmount": 432,
        "fspick": 433,
        "mount_setattr": 442,
        "open_tree_attr": 467,
        "prctl": 167,
    },
}
_AUDIT_ARCH: Final[dict[str, int]] = {
    "x86_64": _AUDIT_ARCH_X86_64,
    "aarch64": _AUDIT_ARCH_AARCH64,
}
# syscall(2) number for seccomp(2) itself, per arch.
_NR_SECCOMP: Final[dict[str, int]] = {"x86_64": 317, "aarch64": 277}

# O_WRONLY | O_RDWR | O_CREAT | O_TRUNC. Even O_RDONLY may truncate.
# Ordinary read-only opens (including library loads) do not trap.
_O_WRITE_MASK = 0o1 | 0o2 | 0o100 | 0o1000

# prctl(2) `option` values that change the privilege / capability / traceability
# posture of the calling process (validated against a live host's
# <linux/prctl.h>; ADR 0006, runbook B-024). The eq-any predicate notifies prctl
# ONLY for these, keeping volume bounded: high-frequency benign options
# (PR_SET_NAME, glibc's PR_SET_VMA tagging, ...) never trap.
_PR_SET_DUMPABLE = 4  # anti-forensics: hides the child from core dumps/ptrace
_PR_SET_KEEPCAPS = 8  # keep permitted caps across a setuid transition
_PR_SET_SECCOMP = 22  # child installing its own (nested) filter
_PR_CAPBSET_DROP = 24  # drop a capability from the bounding set
_PR_SET_SECUREBITS = 28  # rewire the capability inheritance rules
_PR_SET_NO_NEW_PRIVS = 38  # never *set* by this module (see docstring); audited
_PR_CAP_AMBIENT = 47  # raise/lower ambient capabilities

PRCTL_NOTIFIED_OPTIONS: Final[tuple[int, ...]] = (
    _PR_SET_DUMPABLE,
    _PR_SET_KEEPCAPS,
    _PR_SET_SECCOMP,
    _PR_CAPBSET_DROP,
    _PR_SET_SECUREBITS,
    _PR_SET_NO_NEW_PRIVS,
    _PR_CAP_AMBIENT,
)


@dataclass(frozen=True)
class _Notify:
    """One notified syscall: unconditional, or gated on one argument predicate.

    ``flag_arg``/``flag_mask`` notify when the argument has any masked bit
    set (the write-open detection). ``eq_arg``/``eq_values`` notify when the
    argument equals any listed value (the prctl option filter). At most one
    predicate kind per entry; both ``None`` means unconditional.
    """

    name: str
    flag_arg: int | None = None  # None => no flag predicate; else seccomp_data arg index
    flag_mask: int = 0
    eq_arg: int | None = None  # None => no eq-any predicate; else seccomp_data arg index
    eq_values: tuple[int, ...] = ()


# The forensically-interesting set: process execution, privilege/identity
# changes, namespace/mount manipulation, debugger attach, *writing* file
# opens (plus every creat and openat2, read-only ones included), and
# privilege-relevant prctl options. Each is low-volume and
# high-signal; none requires dereferencing a user buffer (we record only the
# raw scalar register arguments). 32-bit compat syscalls remain deferred
# (ADR 0006).
NOTIFIED_SYSCALLS: Final[tuple[_Notify, ...]] = (
    _Notify("execve"),
    _Notify("execveat"),
    _Notify("ptrace"),
    _Notify("mount"),
    _Notify("umount2"),
    _Notify("open_tree"),
    _Notify("move_mount"),
    _Notify("fsopen"),
    _Notify("fsconfig"),
    _Notify("fsmount"),
    _Notify("fspick"),
    _Notify("mount_setattr"),
    _Notify("open_tree_attr"),
    _Notify("unshare"),
    _Notify("setns"),
    _Notify("chroot"),
    _Notify("pivot_root"),
    _Notify("setuid"),
    _Notify("setgid"),
    _Notify("setreuid"),
    _Notify("setregid"),
    _Notify("setresuid"),
    _Notify("setresgid"),
    _Notify("openat", flag_arg=2, flag_mask=_O_WRITE_MASK),
    _Notify("open", flag_arg=1, flag_mask=_O_WRITE_MASK),
    # openat2 flags live behind a pointer: record every call without dereferencing.
    _Notify("creat"),
    _Notify("openat2"),
    _Notify("prctl", eq_arg=0, eq_values=PRCTL_NOTIFIED_OPTIONS),
)

_CAP_SYS_ADMIN = 21  # capability bit number


# --- libc handle ------------------------------------------------------------
#
# One process-wide handle. The variadic ``syscall(2)`` and ``ioctl(2)`` wrappers
# MUST have argtypes pinned or ctypes mis-marshals the flag/request word (which
# silently drops NEW_LISTENER and yields ENOTTY on the notify ioctls).
try:
    _lib = ctypes.CDLL("libc.so.6", use_errno=True)
    _lib.syscall.restype = ctypes.c_long
    _lib.syscall.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p]
    _lib.ioctl.restype = ctypes.c_int
    _lib.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
    _libc: ctypes.CDLL | None = _lib
except OSError:  # pragma: no cover - only on exotic libc-less hosts
    _libc = None


def _ioc(direction: int, typ: int, nr: int, size: int) -> int:
    """Linux ``_IOC`` request-number encoder (asm-generic layout)."""
    return (direction << 30) | (size << 16) | (typ << 8) | nr


# --- struct geometry --------------------------------------------------------
#
# struct seccomp_notif { __u64 id; __u32 pid; __u32 flags; struct seccomp_data data; }
# struct seccomp_data  { int nr; __u32 arch; __u64 ip; __u64 args[6]; }
# struct seccomp_notif_resp { __u64 id; __s64 val; __s32 error; __u32 flags; }
_NOTIF_DATA_OFFSET = 16  # seccomp_data starts here within seccomp_notif
_DATA_ARGS_OFFSET = 16  # args[] start within seccomp_data
_EXPECTED_NOTIF_SIZE = 80
_EXPECTED_RESP_SIZE = 24
_EXPECTED_DATA_SIZE = 64
_RESP_PACK = "QqiI"  # id(u64), val(s64), error(s32), flags(u32)


@dataclass(frozen=True)
class _NotifSizes:
    notif: int
    resp: int
    data: int


@dataclass(frozen=True)
class PlatformSupport:
    """Whether the seccomp-notify channel can run on this host."""

    ok: bool
    reason: str
    arch: str
    kernel: str


@dataclass(frozen=True)
class SyscallEvent:
    """One observed (and allowed-to-continue) syscall. No buffers dereferenced."""

    pid: int
    syscall: str
    nr: int
    args: tuple[int, int, int, int, int, int]


def syscall_name(arch: str, nr: int) -> str:
    """Map a syscall number back to its name for the audit event, or ``"#<nr>"``."""
    table = _SYSCALLS.get(arch, {})
    for name, num in table.items():
        if num == nr:
            return name
    return f"#{nr}"


# --- BPF filter assembly ----------------------------------------------------

_BPF_LD = 0x00
_BPF_W = 0x00
_BPF_ABS = 0x20
_BPF_JMP = 0x05
_BPF_JEQ = 0x10
_BPF_JSET = 0x40
_BPF_JA = 0x00
_BPF_K = 0x00
_BPF_RET = 0x06
_LD_W_ABS = _BPF_LD | _BPF_W | _BPF_ABS  # 0x20
_JEQ_K = _BPF_JMP | _BPF_JEQ | _BPF_K  # 0x15
_JSET_K = _BPF_JMP | _BPF_JSET | _BPF_K  # 0x45
_JA = _BPF_JMP | _BPF_JA | _BPF_K  # 0x05
_RET_K = _BPF_RET | _BPF_K  # 0x06

_FALL = "@fall"  # sentinel label meaning "the next instruction" (offset 0)


class _Assembler:
    """A two-pass label assembler for the tiny classic-BPF filter program.

    Jump targets are labels resolved to offsets at the end, which keeps the
    filter readable and unit-testable instead of hand-counted offsets.
    """

    def __init__(self) -> None:
        self._ins: list[tuple[str, int, int, str, str]] = []
        self._labels: dict[str, int] = {}

    def label(self, name: str) -> None:
        self._labels[name] = len(self._ins)

    def stmt(self, code: int, k: int) -> None:
        self._ins.append(("stmt", code, k, "", ""))

    def jump(self, code: int, k: int, jt: str, jf: str) -> None:
        self._ins.append(("jump", code, k, jt, jf))

    def ja(self, target: str) -> None:
        self._ins.append(("ja", _JA, 0, target, ""))

    def assemble(self) -> bytes:
        out = bytearray()
        for idx, (kind, code, k, jt, jf) in enumerate(self._ins):
            if kind == "stmt":
                out += struct.pack("HBBI", code, 0, 0, k & 0xFFFFFFFF)
            elif kind == "ja":
                off = self._labels[jt] - (idx + 1)
                if not 0 <= off <= 0xFFFFFFFF:  # pragma: no cover - forward JA is always small
                    raise ValueError(f"JA target out of range at {idx}")
                out += struct.pack("HBBI", code, 0, 0, off)
            else:  # conditional jump
                jt_off = 0 if jt == _FALL else self._labels[jt] - (idx + 1)
                jf_off = 0 if jf == _FALL else self._labels[jf] - (idx + 1)
                if not (0 <= jt_off <= 255 and 0 <= jf_off <= 255):
                    raise ValueError(f"branch offset out of range at instruction {idx}")
                out += struct.pack("HBBI", code, jt_off, jf_off, k & 0xFFFFFFFF)
        return bytes(out)


def build_filter(arch: str) -> bytes:
    """Build the classic-BPF program for ``arch`` as packed ``sock_filter[]``.

    Shape: guard on ``data.arch`` (anything else -> ALLOW), then dispatch on
    ``data.nr``. Unconditional syscalls branch straight to NOTIFY; ``open`` /
    ``openat`` first load their flags argument and NOTIFY only when a
    write/create/truncate bit is set; ``prctl`` loads its ``option`` argument and
    NOTIFYs only when it equals one of :data:`PRCTL_NOTIFIED_OPTIONS`.
    Anything unmatched falls to ALLOW.
    """
    table = _SYSCALLS[arch]
    arch_const = _AUDIT_ARCH[arch]
    asm = _Assembler()

    asm.stmt(_LD_W_ABS, 4)  # A = data.arch
    asm.jump(_JEQ_K, arch_const, _FALL, "allow")  # wrong arch -> ALLOW
    asm.stmt(_LD_W_ABS, 0)  # A = data.nr

    conditional: list[_Notify] = []
    for spec in NOTIFIED_SYSCALLS:
        if spec.name not in table:  # No native open or creat on AArch64.
            continue
        if spec.eq_arg is not None and not spec.eq_values:
            # An empty eq-any set would assemble to a bare argument load that
            # falls through into the NEXT conditional block, silently testing
            # the wrong syscall's predicate. Refuse to build instead.
            raise ValueError(f"{spec.name}: eq_arg set but eq_values is empty")
        if spec.flag_arg is None and spec.eq_arg is None:
            asm.jump(_JEQ_K, table[spec.name], "notify", _FALL)
        else:
            conditional.append(spec)
    # nr matched none of the unconditional set; route the conditional ones,
    # then fall to ALLOW.
    for i, spec in enumerate(conditional):
        asm.jump(_JEQ_K, table[spec.name], f"ck{i}", _FALL)
    asm.ja("allow")

    for i, spec in enumerate(conditional):
        asm.label(f"ck{i}")
        # args[] are 64-bit; the low 32 bits carry the open flags / prctl option
        # (both well under 2^32), at the slot's start on little-endian hosts.
        if spec.flag_arg is not None:
            asm.stmt(_LD_W_ABS, _DATA_ARGS_OFFSET + spec.flag_arg * 8)
            asm.jump(_JSET_K, spec.flag_mask, "notify", "allow")
        else:
            # eq-any (B-024): any listed value -> NOTIFY, else ALLOW.
            asm.stmt(_LD_W_ABS, _DATA_ARGS_OFFSET + (spec.eq_arg or 0) * 8)
            for j, val in enumerate(spec.eq_values):
                jf = "allow" if j == len(spec.eq_values) - 1 else _FALL
                asm.jump(_JEQ_K, val, "notify", jf)

    asm.label("allow")
    asm.stmt(_RET_K, _SECCOMP_RET_ALLOW)
    asm.label("notify")
    asm.stmt(_RET_K, _SECCOMP_RET_USER_NOTIF)
    return asm.assemble()


# --- platform capability check ----------------------------------------------


def _kernel_at_least(release: str, major: int, minor: int) -> bool:
    parts = release.split("-", 1)[0].split(".")
    try:
        kmaj = int(parts[0])
        kmin = int(parts[1]) if len(parts) > 1 else 0
    except (ValueError, IndexError):
        return False
    return (kmaj, kmin) >= (major, minor)


def _has_cap_sys_admin() -> bool:
    """True iff the calling process holds CAP_SYS_ADMIN in its effective set.

    Parsed from ``/proc/self/status`` (``CapEff``) so it is accurate under
    file/ambient capabilities, not just a ``euid == 0`` proxy.
    """
    try:
        with Path("/proc/self/status").open(encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("CapEff:"):
                    mask = int(line.split()[1], 16)
                    return bool((mask >> _CAP_SYS_ADMIN) & 1)
    except (OSError, ValueError):
        return False
    return False


def _notif_sizes() -> _NotifSizes | None:
    """Query the kernel's notify struct sizes (SECCOMP_GET_NOTIF_SIZES)."""
    if _libc is None:
        return None

    class _S(ctypes.Structure):
        _fields_ = [
            ("notif", ctypes.c_uint16),
            ("resp", ctypes.c_uint16),
            ("data", ctypes.c_uint16),
        ]

    s = _S()
    rc = _libc.syscall(
        _NR_SECCOMP.get(platform.machine(), -1),
        _SECCOMP_GET_NOTIF_SIZES,
        0,
        ctypes.byref(s),
    )
    if rc != 0:
        return None
    return _NotifSizes(int(s.notif), int(s.resp), int(s.data))


@lru_cache(maxsize=1)
def platform_support() -> PlatformSupport:
    """Whether the seccomp-notify channel can run here (cached for the process).

    ``ok`` means the static prerequisites hold (Linux, a known arch, kernel
    >= 5.5, ``CAP_SYS_ADMIN``, and a notify ABI matching what this module
    encodes). A runtime that still blocks ``seccomp(2)`` (e.g. a restrictive
    container profile) degrades gracefully per-call rather than failing here.
    """
    arch = platform.machine()
    kernel = platform.release()
    if not sys.platform.startswith("linux"):
        return PlatformSupport(False, f"not Linux ({sys.platform})", arch, kernel)
    if _libc is None:
        return PlatformSupport(False, "libc unavailable", arch, kernel)
    if arch not in _SYSCALLS:
        return PlatformSupport(False, f"unsupported arch {arch!r}", arch, kernel)
    # uname alone cannot identify a 32-bit process on a 64-bit kernel.
    # The filter reads the low word at the start of each argument slot.
    if sys.byteorder != "little" or ctypes.sizeof(ctypes.c_void_p) != 8:
        return PlatformSupport(False, "unsupported ABI (need 64-bit little-endian)", arch, kernel)
    if not _kernel_at_least(kernel, 5, 5):
        return PlatformSupport(False, f"kernel {kernel} below 5.5 floor", arch, kernel)
    if not _has_cap_sys_admin():
        # Deliberate (see module docstring): without CAP_SYS_ADMIN we would have
        # to latch no_new_privs, so we refuse rather than change posture.
        return PlatformSupport(False, "requires CAP_SYS_ADMIN", arch, kernel)
    sizes = _notif_sizes()
    if sizes is None:
        return PlatformSupport(False, "SECCOMP_GET_NOTIF_SIZES unavailable", arch, kernel)
    if (sizes.notif, sizes.resp, sizes.data) != (
        _EXPECTED_NOTIF_SIZE,
        _EXPECTED_RESP_SIZE,
        _EXPECTED_DATA_SIZE,
    ):
        return PlatformSupport(
            False,
            f"notify ABI sizes {sizes} differ from expected "
            f"({_EXPECTED_NOTIF_SIZE}/{_EXPECTED_RESP_SIZE}/{_EXPECTED_DATA_SIZE})",
            arch,
            kernel,
        )
    return PlatformSupport(True, "ok", arch, kernel)


# --- per-call monitor -------------------------------------------------------

_START_HANDSHAKE_TIMEOUT = 5.0  # seconds to wait for the child's status byte
_STOP_JOIN_TIMEOUT = 5.0  # seconds to wait for the supervisor thread to exit
_HANDSHAKE_OK = b"\x01"
_HANDSHAKE_FAIL = b"\x00"


_DEAD_POLL: Final = select.POLLHUP | select.POLLERR | select.POLLNVAL
# Listeners kept alive after their call/session ended (see _DetachedServer). Beyond
# this the oldest is closed with a warning: its surviving processes then get ENOSYS
# for notified syscalls, the same gap this mechanism exists to avoid, so the cap is
# generous (one fd and one dict entry each, served by a single shared thread).
_DETACHED_MAX: Final = 1024


_EINTR_RETRIES: Final = 8


def _ioctl_retry(fd: int, cmd: int, arg: int) -> int:
    """``ioctl`` retried on ``EINTR``; ``0`` on success, ``-1`` with errno left set."""
    assert _libc is not None
    for _ in range(_EINTR_RETRIES):
        ctypes.set_errno(0)
        if _libc.ioctl(fd, cmd, arg) == 0:
            return 0
        if ctypes.get_errno() != errno.EINTR:
            return -1
    return -1


def _recv_and_continue(
    fd: int, recv_cmd: int, send_cmd: int, size: int, resp_pack: str
) -> tuple[bool, tuple[int, int, int, tuple[int, ...]] | None]:
    """RECV one notification on ``fd`` and answer CONTINUE.

    Returns ``(keep_serving, parsed)``; ``parsed`` is ``(id, pid, nr, args)`` or
    ``None`` when nothing was received. A signal interrupting either ioctl (``EINTR``)
    is retried: giving up on RECV would close a listener that surviving processes
    still need, and giving up on the CONTINUE reply would leave the child blocked.
    """
    assert _libc is not None
    notif = bytearray(size)  # MUST be zeroed before each RECV (else EINVAL)
    buf = (ctypes.c_char * size).from_buffer(notif)
    if _ioctl_retry(fd, recv_cmd, ctypes.addressof(buf)) != 0:
        # ENOENT: this target vanished between poll and recv - keep serving others.
        # EINTR that outlived the retries: poll will report the listener again.
        # Any other error: stop serving this listener.
        return ctypes.get_errno() in (errno.ENOENT, errno.EINTR), None
    parsed = _parse_notif(notif)
    resp = struct.pack(resp_pack, parsed[0], 0, 0, _SECCOMP_USER_NOTIF_FLAG_CONTINUE)
    rbuf = (ctypes.c_char * len(resp)).from_buffer_copy(resp)
    with contextlib.suppress(Exception):
        _ioctl_retry(fd, send_cmd, ctypes.addressof(rbuf))
    return True, parsed


class _DetachedServer:
    """Keeps answering CONTINUE on listeners whose monitor has already stopped.

    A USER_NOTIF filter is inherited by every descendant. When a call returns (or a
    PTY session closes) its monitor stops, but a backgrounded job may still be
    running with the filter; if nobody answers, the kernel fails each notified
    syscall with ENOSYS and the job breaks. ADR 0006 promises the channel never
    blocks, so the stopped monitor hands its listener here. One shared daemon thread
    answers CONTINUE (no audit: the call is over) and closes each listener when the
    kernel reports hang-up, i.e. the last process carrying the filter has exited.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: list[tuple[int, int, int, int, str]] = []
        self._entries: dict[int, tuple[int, int, int, str]] = {}
        self._order: list[int] = []
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        self._thread: threading.Thread | None = None

    def adopt(self, fd: int, recv_cmd: int, send_cmd: int, size: int, resp_pack: str) -> bool:
        """Take ownership of ``fd``. Returns ``False`` (caller keeps ownership) if the
        server cannot run."""
        with self._lock:
            try:
                if self._thread is None:
                    self._wake_r, self._wake_w = os.pipe()
                    self._thread = threading.Thread(
                        target=self._run, name="relay-seccomp-detached", daemon=True
                    )
                    self._thread.start()
                # One wake per batch. A full pipe must never block adoption
                # while the thread needs this same lock to take the batch.
                if not self._pending:
                    assert self._wake_w is not None
                    os.write(self._wake_w, b"x")
                self._pending.append((fd, recv_cmd, send_cmd, size, resp_pack))
            except Exception:  # noqa: BLE001 - never raise into stop()
                if self._thread is None or not self._thread.is_alive():
                    # Retry a failed first start on the next adoption.
                    self._thread = None
                    for end in (self._wake_r, self._wake_w):
                        if end is not None:
                            with contextlib.suppress(OSError):
                                os.close(end)
                    self._wake_r = self._wake_w = None
                return False
        return True

    def _close(self, fd: int, poller: select.poll) -> None:
        with contextlib.suppress(Exception):
            poller.unregister(fd)
        with contextlib.suppress(Exception):
            os.close(fd)
        self._entries.pop(fd, None)
        with contextlib.suppress(ValueError):
            self._order.remove(fd)

    def _run(self) -> None:  # pragma: no cover - needs a live notify fd
        assert self._wake_r is not None
        poller = select.poll()
        poller.register(self._wake_r, select.POLLIN)
        while True:
            try:
                events = poller.poll()
            except Exception:  # noqa: BLE001
                continue
            for fd, rev in events:
                if fd == self._wake_r:
                    with contextlib.suppress(Exception):
                        os.read(self._wake_r, 4096)
                    with self._lock:
                        taken, self._pending = self._pending, []
                    for new_fd, recv_cmd, send_cmd, size, resp_pack in taken:
                        while len(self._order) >= _DETACHED_MAX:
                            _log.warning(
                                "seccomp-notify: detached listener cap reached; "
                                "closing the oldest (its surviving processes lose "
                                "notified syscalls)"
                            )
                            self._close(self._order[0], poller)
                        self._entries[new_fd] = (recv_cmd, send_cmd, size, resp_pack)
                        self._order.append(new_fd)
                        poller.register(new_fd, select.POLLIN)
                    continue
                entry = self._entries.get(fd)
                if entry is None:
                    continue
                # Serve a pending notification before honouring hang-up so a final
                # blocked syscall is still answered.
                if rev & select.POLLIN:
                    keep, _ = _recv_and_continue(fd, *entry)
                    if not keep:
                        self._close(fd, poller)
                        continue
                elif rev & _DEAD_POLL:
                    self._close(fd, poller)

    def count(self) -> int:
        """Listeners currently kept (tests, diagnostics)."""
        with self._lock:
            return len(self._entries) + len(self._pending)


_DETACHED = _DetachedServer()


async def await_owned[T](task: asyncio.Task[T]) -> T:
    """Finish an owned worker even if its caller is cancelled repeatedly."""
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    result = task.result()
    if cancelled:
        raise asyncio.CancelledError
    return result


class Launcher:
    """One isolated exec, optionally with a listener socket (ADR 0014)."""

    def __init__(self, channel: int = -1, arch: str = "") -> None:
        self._channel = channel
        self._arch = arch
        self._read, self._write = os.pipe()
        self.pass_fds = (self._write,) if channel < 0 else (channel, self._write)

    def wrap_argv(self, argv: list[str], *, terminal: bool = False) -> list[str]:
        return [
            sys.executable,
            "-I",
            "-S",
            str(Path(__file__).resolve()),
            str(self._channel),
            str(self._write),
            self._arch,
            "--pty" if terminal else "--",
            *argv,
        ]

    def close(self) -> None:
        for fd in (self._read, self._write):
            if fd >= 0:
                os.close(fd)
        self._read = self._write = -1

    async def _status(self) -> bytes:
        # A successful exec closes the pipe. Require the launcher's marker too:
        # the interpreter could have exited before terminal setup even began.
        loop = asyncio.get_running_loop()
        ready = asyncio.Event()
        os.set_blocking(self._read, False)
        loop.add_reader(self._read, ready.set)
        try:
            status = b""
            while len(status) < 32:
                await ready.wait()
                ready.clear()
                try:
                    block = os.read(self._read, 32)
                except BlockingIOError:  # stale readiness after a partial status
                    continue
                if not block:
                    return status
                status += block
            raise OSError(errno.EIO, "invalid launcher status")
        finally:
            loop.remove_reader(self._read)

    async def wait_exec(self, proc: asyncio.subprocess.Process) -> None:
        os.close(self._write)
        self._write = -1
        try:
            async with asyncio.timeout(_START_HANDSHAKE_TIMEOUT):
                status = await self._status()
                if status != b"+":
                    raw = status.removeprefix(b"+")
                    code = int(raw) if raw.isdigit() and len(raw) < 6 else errno.EIO
                    raise OSError(code, os.strerror(code))
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            await await_owned(asyncio.create_task(proc.wait()))
            raise


class SeccompMonitor:
    """Installs the filter on one child and supervises its notifications.

    Single-use: at most one child is audited per monitor. Filter-installation
    refusal leaves the child unfiltered; an installed filter depends on listener
    availability. Arming starts the supervisor before the isolated launcher
    installs the filter; no Python post-fork callback is used.
    """

    def __init__(
        self,
        *,
        cap: int,
        arch: str,
        on_event: Callable[[SyscallEvent], None],
        on_overflow: Callable[[int], None],
        on_degraded: Callable[[str], None] | None = None,
    ) -> None:
        self._cap = max(1, int(cap))
        self._arch = arch
        self._on_event = on_event
        self._on_overflow = on_overflow
        self._on_degraded = on_degraded

        self._sizes = _notif_sizes() or _NotifSizes(
            _EXPECTED_NOTIF_SIZE, _EXPECTED_RESP_SIZE, _EXPECTED_DATA_SIZE
        )
        typ = ord("!")
        self._recv_cmd = _ioc(3, typ, 0, self._sizes.notif)
        self._send_cmd = _ioc(3, typ, 1, self._sizes.resp)

        # Pre-built so the post-fork child does as little as possible.
        self._prog_buf: ctypes.Array[ctypes.c_char] | None = None
        self._fprog: ctypes.Structure | None = None
        self._psock: socket.socket | None = None
        self._csock: socket.socket | None = None
        self.launcher: Launcher | None = None
        self._used = False

        # Supervisor state.
        self._listener_fd: int | None = None
        self._stop_r: int | None = None
        self._stop_w: int | None = None
        self._thread: threading.Thread | None = None
        # Never hold this lock across poll, an ioctl, a join or a log callback.
        self._state = threading.Lock()
        self._receiving = False
        self._stopped = False
        self._count = 0

    # -- pre-spawn ----------------------------------------------------------

    def arm(self) -> dict[str, object]:
        """Prepare the child filter, start the supervisor, return ``Popen`` kwargs.

        The supervisor starts before the fresh launcher process installs the
        filter. No Python callback runs between fork and exec in the threaded
        parent. The launcher sends its listener before execing the target.

        Single-use: a second call (a tool spawning more than one local child)
        returns ``{}`` so the extra child runs unaudited rather than reusing a
        spent socketpair.
        """
        if self._used or _libc is None:
            return {}
        self._used = True
        prog = build_filter(self._arch)
        self._prog_buf = (ctypes.c_char * len(prog)).from_buffer_copy(prog)

        class _Fprog(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

        self._fprog = _Fprog(len(prog) // 8, ctypes.cast(self._prog_buf, ctypes.c_void_p))
        self._psock, self._csock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._stop_r, self._stop_w = os.pipe()
        self.launcher = Launcher(self._csock.fileno(), self._arch)
        self._thread = threading.Thread(
            target=self._supervise, name="relay-seccomp-notify", daemon=True
        )
        self._thread.start()
        return {"pass_fds": self.launcher.pass_fds}

    def wrap_argv(self, argv: list[str]) -> list[str]:
        return self.launcher.wrap_argv(argv) if self.launcher else argv

    async def wait_exec(self, proc: asyncio.subprocess.Process) -> None:
        if self.launcher is not None:
            await self.launcher.wait_exec(proc)

    async def astop(self) -> None:
        """Complete owned cleanup off the event loop, including on cancellation."""
        await await_owned(asyncio.create_task(asyncio.to_thread(self.stop)))

    def _install_in_child(self) -> None:  # pragma: no cover
        """Install in a fresh launcher interpreter, never a post-fork callback.

        Installation failure signals degraded auditing and executes the target
        unfiltered. This path is exercised by subprocess and privileged tests.
        """
        csock = self._csock
        nr_seccomp = _NR_SECCOMP.get(self._arch, -1)
        fd = -1
        with contextlib.suppress(Exception):
            assert _libc is not None and self._fprog is not None
            fd = int(
                _libc.syscall(
                    nr_seccomp,
                    _SECCOMP_SET_MODE_FILTER,
                    _SECCOMP_FILTER_FLAG_NEW_LISTENER,
                    ctypes.byref(self._fprog),
                )
            )
        if csock is None:
            return
        if fd < 0:
            with contextlib.suppress(Exception):
                csock.sendmsg([_HANDSHAKE_FAIL])
            with contextlib.suppress(Exception):
                csock.close()
            return
        with contextlib.suppress(Exception):
            csock.sendmsg(
                [_HANDSHAKE_OK],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [fd]))],
            )
        with contextlib.suppress(Exception):
            os.close(fd)
        with contextlib.suppress(Exception):
            csock.close()

    # -- supervisor (own daemon thread, started by arm) ---------------------

    def _supervise(self) -> None:
        """Handshake for the listener fd, then drain notifications.

        Phase 1 waits (interruptibly) for the child's handshake datagram;
        phase 2 answers CONTINUE for every notification and audits up to the
        per-call cap. A missing handshake or ioctl error records a gap. After
        filter installation, continued child execution depends on a listener;
        stop() hands surviving holders to the bounded detached server.
        """
        try:
            listener = self._handshake()
            if self._psock is not None:
                with contextlib.suppress(OSError):
                    self._psock.close()
            if listener is None:
                self._degrade("no usable seccomp handshake from child")
                return
            with self._state:
                self._listener_fd = listener
                if self._stopped:
                    return
            self._drain(listener)
        finally:
            # Also cover a late handshake or a drain failure before stop().
            self._retire_listener()
            with self._state:
                self._close_controls()

    def _handshake(self) -> int | None:
        """Wait for the child's status datagram; return the listener fd or None."""
        if self._psock is None or self._stop_r is None:
            return None
        poller = select.poll()
        poller.register(self._psock.fileno(), select.POLLIN)
        poller.register(self._stop_r, select.POLLIN)
        events = dict(poller.poll(_START_HANDSHAKE_TIMEOUT * 1000))
        # A queued descriptor wins over a simultaneous stop. Dropping
        # that datagram could close the only listener of a surviving job.
        if not events.get(self._psock.fileno(), 0) & select.POLLIN:
            return None
        try:
            msg, ancdata, _flags, _addr = self._psock.recvmsg(
                1, socket.CMSG_SPACE(struct.calcsize("i"))
            )
        except OSError:
            return None
        if msg != _HANDSHAKE_OK:
            return None  # child signalled it could not install the filter
        return _extract_fd(ancdata)

    def _drain(self, fd: int) -> None:
        assert self._stop_r is not None and _libc is not None
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        poller.register(self._stop_r, select.POLLIN)
        dead = select.POLLHUP | select.POLLERR | select.POLLNVAL
        while True:
            try:
                events = dict(poller.poll())
            except Exception:  # noqa: BLE001 - any poll failure -> stop draining
                break
            if self._stop_r in events:
                break
            rev = events.get(fd, 0)
            if rev & dead:
                break
            if not rev & select.POLLIN:
                continue
            if not self._receive_and_continue(fd):
                break

    def _receive_and_continue(self, fd: int) -> bool:  # pragma: no cover
        """RECV one notification, answer CONTINUE, then dispatch it for audit.

        Returns ``True`` to keep draining, ``False`` to stop. Requires a live
        notify fd, so it is exercised by the ``seccomp``-marked end-to-end
        tests on a privileged host, not the portable unit suite.
        """
        assert _libc is not None
        # Answers CONTINUE first so the child unblocks with minimal latency;
        # auditing the (already-permitted) syscall happens after.
        with self._state:
            if self._stopped:
                return False
            self._receiving = True
        try:
            keep, parsed = _recv_and_continue(
                fd, self._recv_cmd, self._send_cmd, self._sizes.notif, _RESP_PACK
            )
        finally:
            with self._state:
                self._receiving = False
                stopping = self._stopped
            if stopping:
                # The audit callback can stall. Transfer before invoking it.
                self._retire_listener()
        if parsed is not None:
            _notif_id, pid, nr, args = parsed
            self._dispatch(pid, nr, args)
        return keep

    def _respond_continue(self, fd: int, notif_id: int) -> None:
        resp = struct.pack(_RESP_PACK, notif_id, 0, 0, _SECCOMP_USER_NOTIF_FLAG_CONTINUE)
        rbuf = (ctypes.c_char * len(resp)).from_buffer_copy(resp)
        ctypes.set_errno(0)
        assert _libc is not None
        with contextlib.suppress(Exception):
            _libc.ioctl(fd, self._send_cmd, ctypes.addressof(rbuf))

    def _dispatch(self, pid: int, nr: int, args: tuple[int, ...]) -> None:
        self._count += 1
        if self._count <= self._cap:
            name = syscall_name(self._arch, nr)
            event = SyscallEvent(
                pid=pid,
                syscall=name,
                nr=nr,
                args=(args[0], args[1], args[2], args[3], args[4], args[5]),
            )
            _safe_call(self._on_event, event)
        elif self._count == self._cap + 1:
            _safe_call(self._on_overflow, pid)
        # beyond the cap: still CONTINUE every syscall, but stop emitting.

    def _retire_listener(self) -> None:
        """Take the fd exactly once, never between RECV and CONTINUE."""
        with self._state:
            if self._receiving:
                return
            listener, self._listener_fd = self._listener_fd, None
        if listener is None:
            return
        live = not self._hung_up(listener)
        if live and _DETACHED.adopt(
            listener, self._recv_cmd, self._send_cmd, self._sizes.notif, _RESP_PACK
        ):
            return
        with contextlib.suppress(OSError):
            os.close(listener)
        if live:
            self._degrade("failed to hand off a live seccomp listener")

    def _close_controls(self) -> None:
        """Called under _state only when the supervisor has finished with poll."""
        for fd in (self._stop_r, self._stop_w):
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self._stop_r = self._stop_w = None
        if self._psock is not None:
            with contextlib.suppress(OSError):
                self._psock.close()
            self._psock = None

    def stop(self) -> None:
        """Stop auditing. A live supervisor retains any resources it still needs."""
        with self._state:
            if self._stopped:
                return
            self._stopped = True
            if self._stop_w is not None:
                with contextlib.suppress(OSError):
                    os.write(self._stop_w, b"x")
        # No new receive can start. Do not wait on a stalled callback before
        # transferring a live listener. An in-progress receive does its own handoff.
        self._retire_listener()
        if self.launcher is not None:
            self.launcher.close()
            self.launcher = None
        if self._csock is not None:
            with contextlib.suppress(OSError):
                self._csock.close()
            self._csock = None
        if self._thread is None or self._thread.ident is None:
            with self._state:
                self._close_controls()
        elif self._thread is not threading.current_thread():
            self._thread.join(timeout=_STOP_JOIN_TIMEOUT)

    @staticmethod
    def _hung_up(fd: int) -> bool:
        """True if no process carries the filter any more (poll reports hang-up)."""
        try:
            poller = select.poll()
            poller.register(fd, select.POLLIN)
            return any(rev & _DEAD_POLL for _fd, rev in poller.poll(0))
        except Exception:  # noqa: BLE001 - unknown state: treat as still in use
            return False

    def _degrade(self, reason: str) -> None:
        _log.warning("seccomp-notify degraded: %s", reason)
        _safe_call(self._on_degraded, reason)


def _extract_fd(ancdata: list[tuple[int, int, bytes]]) -> int | None:
    for level, ctype, data in ancdata:
        if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
            fds = array("i")
            count = len(data) - (len(data) % fds.itemsize)
            fds.frombytes(data[:count])
            if len(fds) >= 1:
                return int(fds[0])
    return None


def _parse_notif(buf: bytearray) -> tuple[int, int, int, tuple[int, ...]]:
    notif_id, pid = struct.unpack_from("QI", buf, 0)
    (nr,) = struct.unpack_from("i", buf, _NOTIF_DATA_OFFSET)
    args = struct.unpack_from("6Q", buf, _NOTIF_DATA_OFFSET + _DATA_ARGS_OFFSET)
    return int(notif_id), int(pid), int(nr), tuple(int(a) for a in args)


def _safe_call(fn: Callable[..., object] | None, *fnargs: object) -> None:
    if fn is None:
        return
    with contextlib.suppress(Exception):
        fn(*fnargs)


# --- ambient per-call activation -------------------------------------------
#
# Relay.run() sets the active monitor for the duration of a single tool call;
# the local executor (shelltools) consults it when spawning. A ContextVar
# keeps concurrent tool calls isolated (each request task has its own context)
# without threading the monitor through every tool's zero-arg work closure.

_active: ContextVar[SeccompMonitor | None] = ContextVar("relay_shell_seccomp", default=None)


def set_active(monitor: SeccompMonitor | None) -> Token[SeccompMonitor | None]:
    return _active.set(monitor)


def get_active() -> SeccompMonitor | None:
    return _active.get()


def clear_active(token: Token[SeccompMonitor | None]) -> None:
    with contextlib.suppress(Exception):
        _active.reset(token)


def _install_filter(fd: int, arch: str) -> None:  # pragma: no cover - child process
    monitor = SeccompMonitor(cap=1, arch=arch, on_event=lambda _: None, on_overflow=lambda _: None)
    prog = build_filter(arch)
    monitor._prog_buf = (ctypes.c_char * len(prog)).from_buffer_copy(prog)

    class Fprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    monitor._fprog = Fprog(len(prog) // 8, ctypes.cast(monitor._prog_buf, ctypes.c_void_p))
    monitor._csock = socket.socket(fileno=fd)
    monitor._install_in_child()


def _launch() -> None:  # pragma: no cover - isolated subprocess entry
    fd, error_fd = int(sys.argv[1]), int(sys.argv[2])
    os.set_inheritable(error_fd, False)
    if sys.argv[4] not in ("--", "--pty") or len(sys.argv) < 6:
        raise SystemExit(2)
    target = sys.argv[5:]
    try:
        if sys.argv[4] == "--pty":
            # Popen created a fresh session. Claim only the inherited slave.
            # Zero forbids stealing a terminal from another session.
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        if fd >= 0:
            _install_filter(fd, sys.argv[3])
        # Match subprocess restore_signals=True after Python ignored SIGPIPE.
        for name in ("SIGPIPE", "SIGXFZ", "SIGXFSZ"):
            sig = getattr(signal, name, None)
            if sig is not None:
                signal.signal(sig, signal.SIG_DFL)
        os.write(error_fd, b"+")
        os.execvpe(target[0], target, os.environ)
    except OSError as exc:
        os.write(error_fd, str(exc.errno or errno.EIO).encode("ascii"))
        raise SystemExit(127) from None


if __name__ == "__main__":  # pragma: no cover - isolated subprocess entry
    _launch()
