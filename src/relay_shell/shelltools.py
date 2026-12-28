"""Local command and script execution.

Helpers return ``(body, exit_code)`` and do not raise for ordinary failures
(timeouts, bad cwd, decode issues); the server wrapper adds the ``[exit N]``
prefix, truncation, policy and audit. Interactive PTYs live in
:mod:`relay_shell.sessions`; this module covers one-shot runs.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shlex
import signal
import sys
from collections.abc import Coroutine
from typing import Any

from anyio import CancelScope

from . import seccomp
from .errors import fmt_exc
from .util import CaptureBudget, StreamCapture, prepend

__all__ = ["build_env", "run_command", "run_script", "spawn_argv"]


def build_env(overlay_json: str = "") -> dict[str, str]:
    """Inherited environment plus deterministic defaults and an optional overlay.

    ``overlay_json`` may be empty or a JSON object. Keys map to string values;
    a ``null`` value removes the variable from the environment. Non-object JSON
    and malformed input are ignored - tools must not crash on a bad overlay.
    """
    env = dict(os.environ)
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if not overlay_json.strip():
        return env
    try:
        extra = json.loads(overlay_json)
    except json.JSONDecodeError:
        return env
    if not isinstance(extra, dict):
        return env
    for key, val in extra.items():
        name = str(key)
        if val is None:
            env.pop(name, None)
        else:
            env[name] = str(val)
    return env


def _kill_tree(proc: asyncio.subprocess.Process) -> None:
    # All one-shot calls start a new session. Its group can still hold the
    # output pipes after asyncio has reaped the leader and getpgid would fail.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        # Only fall back when the group signal failed. Popen.kill() may
        # collect an already dead leader ahead of asyncio's child watcher.
        with contextlib.suppress(OSError):
            proc.kill()


async def _kill_and_wait(proc: asyncio.subprocess.Process) -> None:
    _kill_tree(proc)
    # A descendant that left the group can keep a pipe open after the
    # leader exits. Use the same cleanup budget as a command timeout.
    with contextlib.suppress(TimeoutError, OSError):
        await asyncio.wait_for(proc.wait(), 3)


async def _kill_spawned(spawn: asyncio.Task[asyncio.subprocess.Process]) -> None:
    try:
        proc = await spawn
    except Exception:  # noqa: BLE001 - late launch failure, preserve the caller's cancellation
        return
    await _kill_and_wait(proc)


async def _spawn(
    creating: Coroutine[Any, Any, asyncio.subprocess.Process],
) -> asyncio.subprocess.Process:
    """Await a child's creation without letting a cancel interrupt it.

    Cancelled part-way, asyncio kills the direct child only, so whatever a shell had
    already started would run on. The spawn finishes instead and its group is killed.
    """
    spawn = asyncio.create_task(creating)
    try:
        return await asyncio.shield(spawn)
    except asyncio.CancelledError:
        # Do not let the runner give this slot to another call while
        # asyncio still owns a launch. Shield both AnyIO scope cancellation
        # and repeated Task.cancel() until the child has been handled.
        with CancelScope(shield=True):
            await seccomp.await_owned(asyncio.create_task(_kill_spawned(spawn)))
        raise


async def _feed_stdin(proc: asyncio.subprocess.Process, data: bytes | None) -> None:
    """Write ``data`` to the child's stdin and close it, concurrently with the
    output drain so a large stdin cannot deadlock against a full stdout pipe.
    A child that exits early or closes its stdin is not an error."""
    stdin = proc.stdin
    if stdin is None:
        return
    try:
        if data:
            stdin.write(data)
            await stdin.drain()
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        with contextlib.suppress(Exception):
            stdin.close()


async def _drain_capped(stream: asyncio.StreamReader, capture: StreamCapture) -> int:
    """Read ``stream`` to EOF into ``capture`` and return the true bytes seen.

    ``capture`` keeps a head within the budget it shares with the other stream
    and a bounded rolling tail (:class:`relay_shell.util.CaptureBudget`).
    Draining to EOF rather than stopping at the cap lets the child run to
    completion, so its exit code and the true output length survive while relay
    memory stays bounded (as in ``SshPool.run``)."""
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return capture.seen
        capture.feed(chunk)


async def _drive(
    proc: asyncio.subprocess.Process,
    stdin_data: bytes | None,
    timeout: int,
    merge_stderr: bool,
    output_cap: int | None = None,
) -> tuple[str, int | None]:
    # PERF-4: buffer at most ``output_cap`` (the server passes ``max_output_hard``)
    # instead of accumulating everything via ``communicate()``. A high-volume
    # producer (`cat /dev/zero`, a runaway build log) could otherwise grow the
    # long-lived relay process without limit: a memory DoS reachable by a Tier-1
    # command that even ``guarded`` mode permits. A successful call returns the
    # kept head (the server truncates to ``clamp_output(max_output) <= output_cap``
    # anyway); a failed one also gets the kept tail (ADR 0018). Either way text
    # that left bytes out carries the true total, so the server marks it even when
    # the head fits its limit (SC-4). ``output_cap is None`` keeps the unbounded path.
    budget = CaptureBudget(output_cap)
    out = budget.stream()
    err = budget.stream("stderr")

    def _text(*, keep_tail: bool) -> str:
        # With merge_stderr the stderr stream is never fed and adds nothing.
        return budget.text(keep_tail=keep_tail)

    async def _collect() -> int:
        readers = [_drain_capped(proc.stdout, out)]  # type: ignore[arg-type]
        if not merge_stderr and proc.stderr is not None:
            readers.append(_drain_capped(proc.stderr, err))
        # One gather so a wait_for timeout cancels the stdin writer too.
        results = await asyncio.gather(_feed_stdin(proc, stdin_data), *readers)
        await proc.wait()
        return sum(r for r in results[1:] if isinstance(r, int))

    try:
        await asyncio.wait_for(_collect(), timeout)
    except TimeoutError:
        with CancelScope(shield=True):
            await seccomp.await_owned(asyncio.create_task(_kill_and_wait(proc)))
        # What the command printed before the deadline shows where it stalled
        # (ADR 0018); the marker stays first, it is the documented prefix.
        partial = _text(keep_tail=True)
        marker = f"[TIMEOUT after {timeout}s]"
        return (prepend(f"{marker}\n", partial) if partial else marker, None)
    except asyncio.CancelledError:
        # Caller went away (client disconnect / MCP cancel): kill the process
        # group rather than leave the command unsupervised, then propagate so
        # the runner can audit the cancellation.
        with CancelScope(shield=True):
            await seccomp.await_owned(asyncio.create_task(_kill_and_wait(proc)))
        raise
    # A failed command keeps the end of its output, where the cause usually is.
    return (_text(keep_tail=proc.returncode != 0), proc.returncode)


async def run_command(
    command: str,
    *,
    timeout: int,
    cwd: str = "",
    stdin: str = "",
    merge_stderr: bool = True,
    use_shell: bool = True,
    env_json: str = "",
    output_cap: int | None = None,
) -> tuple[str, int | None]:
    """Run a single command and return ``(combined_output, exit_code)``.

    ``output_cap`` bounds the bytes buffered in relay memory (the server passes
    ``max_output_hard``); the child still runs to completion (PERF-4)."""
    env = build_env(env_json)
    stdin_data = stdin.encode("utf-8") if stdin else None
    stderr_dst = asyncio.subprocess.STDOUT if merge_stderr else asyncio.subprocess.PIPE
    common = {
        "cwd": cwd or None,
        "env": env,
        "stdin": asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
        "stdout": asyncio.subprocess.PIPE,
        "stderr": stderr_dst,
        "start_new_session": True,
    }
    argv: list[str] = []
    if not use_shell:
        argv = await asyncio.to_thread(shlex.split, command)
        if not argv:
            return ("[ERROR: empty command]", None)
    # Opt-in seccomp-notify audit channel (ADR 0006). `extras` is {} unless the
    # active monitor armed (CAP_SYS_ADMIN + enabled). arm() must precede the
    # spawn; stop() tears the supervisor down once the child is reaped.
    monitor = seccomp.get_active()
    extras = monitor.arm() if monitor is not None else {}
    try:
        try:
            if extras and monitor is not None:
                target = ["/bin/sh", "-c", command] if use_shell else argv
                proc = await _spawn(
                    asyncio.create_subprocess_exec(
                        *monitor.wrap_argv(target),
                        **common,  # type: ignore[arg-type]
                        **extras,  # type: ignore[arg-type, misc]
                    )
                )
            elif use_shell:
                proc = await _spawn(
                    asyncio.create_subprocess_shell(command, **common, **extras)  # type: ignore[arg-type]
                )
            else:
                proc = await _spawn(
                    asyncio.create_subprocess_exec(*argv, **common, **extras)  # type: ignore[arg-type, misc]
                )
            if extras and monitor is not None:
                await monitor.wait_exec(proc)
        except (OSError, ValueError) as exc:
            return (fmt_exc(exc), None)
        return await _drive(proc, stdin_data, timeout, merge_stderr, output_cap)
    finally:
        if monitor is not None:
            await monitor.astop()


async def run_script(
    script: str,
    *,
    interpreter: str = "bash",
    strict: bool = True,
    timeout: int,
    cwd: str = "",
    env_json: str = "",
    output_cap: int | None = None,
) -> tuple[str, int | None]:
    """Run a multi-line script via the chosen interpreter (fed on stdin).

    ``output_cap`` bounds the bytes buffered in relay memory (PERF-4), like
    :func:`run_command`."""
    interp = interpreter.strip().lower()
    if interp in {"bash", "sh"}:
        binary = "/bin/bash" if interp == "bash" else "/bin/sh"
        argv = [binary, "-s"]
        body = script
        if strict:
            # dash (/bin/sh on Debian/Ubuntu) rejects `pipefail`; POSIX sh gets -eu only.
            body = ("set -euo pipefail\n" if interp == "bash" else "set -eu\n") + script
    elif interp in {"python", "python3", "py"}:
        argv = [sys.executable or "python3", "-"]
        body = script
    else:
        return (f"[ERROR: unsupported interpreter: {interpreter}]", None)

    env = build_env(env_json)
    monitor = seccomp.get_active()
    extras = monitor.arm() if monitor is not None else {}
    if extras and monitor is not None:
        argv = monitor.wrap_argv(argv)
    try:
        try:
            proc = await _spawn(
                asyncio.create_subprocess_exec(
                    *argv,
                    cwd=cwd or None,
                    env=env,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    start_new_session=True,
                    **extras,  # type: ignore[arg-type]
                )
            )
            if extras and monitor is not None:
                await monitor.wait_exec(proc)
        except (OSError, ValueError) as exc:
            return (fmt_exc(exc), None)
        return await _drive(
            proc, body.encode("utf-8"), timeout, merge_stderr=True, output_cap=output_cap
        )
    finally:
        if monitor is not None:
            await monitor.astop()


def spawn_argv(command: str) -> list[str]:
    """Resolve the argv for an interactive local PTY session."""
    if not command.strip():
        return ["/bin/bash"]
    return shlex.split(command)
