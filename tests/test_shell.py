from __future__ import annotations

import asyncio
import signal
from unittest.mock import Mock, patch

import pytest

from relay_shell.shelltools import _kill_tree, build_env, run_command, run_script, spawn_argv


@pytest.mark.parametrize("failed", [False, True])
def test_direct_kill_is_only_a_fallback(failed: bool) -> None:
    proc = Mock(spec=asyncio.subprocess.Process)
    proc.pid = 42
    with patch(
        "relay_shell.shelltools.os.killpg", side_effect=OSError if failed else None
    ) as group:
        _kill_tree(proc)
    group.assert_called_once_with(proc.pid, signal.SIGKILL)
    if failed:
        proc.kill.assert_called_once_with()
    else:
        proc.kill.assert_not_called()


async def test_run_command_echo() -> None:
    out, code = await run_command("echo hello-world", timeout=5)
    assert code == 0
    assert "hello-world" in out


async def test_run_command_nonzero() -> None:
    _out, code = await run_command("exit 7", timeout=5)
    assert code == 7


async def test_run_command_timeout() -> None:
    out, code = await run_command("sleep 5", timeout=1)
    assert code is None
    assert "TIMEOUT" in out


async def test_run_command_stdin_and_no_shell() -> None:
    out, code = await run_command("cat", timeout=5, stdin="piped-in\n")
    assert code == 0 and "piped-in" in out
    out2, code2 = await run_command("/bin/echo argv-mode", timeout=5, use_shell=False)
    assert code2 == 0 and "argv-mode" in out2


async def test_run_command_env_overlay() -> None:
    out, code = await run_command("echo $OVL_VAR", timeout=5, env_json='{"OVL_VAR": "zzz"}')
    assert code == 0 and "zzz" in out


async def test_run_script_bash_strict_aborts() -> None:
    out, code = await run_script(
        "false\necho SHOULD_NOT_PRINT", interpreter="bash", strict=True, timeout=5
    )
    assert code != 0
    assert "SHOULD_NOT_PRINT" not in out


async def test_run_script_python() -> None:
    out, code = await run_script("print('from-python')", interpreter="python", timeout=5)
    assert code == 0 and "from-python" in out


async def test_run_script_bad_interpreter() -> None:
    out, code = await run_script("noop", interpreter="malbolge", timeout=5)
    assert code is None and "unsupported interpreter" in out


def test_build_env_defaults() -> None:
    env = build_env()
    assert env["DEBIAN_FRONTEND"] == "noninteractive"
    assert "PATH" in env


def test_build_env_overlay_removes_with_null() -> None:
    env = build_env('{"GIT_TERMINAL_PROMPT": null, "MY_VAR": "ok"}')
    assert "GIT_TERMINAL_PROMPT" not in env
    assert env["MY_VAR"] == "ok"


def test_build_env_ignores_non_object_overlay() -> None:
    # Arrays, primitives and malformed JSON are dropped without raising; the
    # defaults (DEBIAN_FRONTEND, GIT_TERMINAL_PROMPT, ...) still apply.
    for overlay in ("[1, 2]", "true", "42", "not json"):
        env = build_env(overlay)
        assert env["DEBIAN_FRONTEND"] == "noninteractive"
        assert env["GIT_TERMINAL_PROMPT"] == "0"


def test_build_env_overlay_coerces_values_to_strings() -> None:
    env = build_env('{"PORT": 8080, "FLAG": true}')
    assert env["PORT"] == "8080"
    assert env["FLAG"] == "True"


def test_spawn_argv() -> None:
    assert spawn_argv("") == ["/bin/bash"]
    assert spawn_argv("python3 -i") == ["python3", "-i"]


# --- PERF-4: bounded output buffering (memory cap on the one-shot exec path) ---


async def test_run_command_output_cap_bounds_buffer() -> None:
    # Far more output than the cap: only `cap` bytes are buffered and returned,
    # yet the command runs to completion (memory is bounded, not the command).
    out, code = await run_command(
        "head -c 200000 /dev/zero | tr '\\0' x", timeout=10, output_cap=1000
    )
    assert code == 0
    assert len(out.encode("utf-8")) <= 1000


async def test_run_command_output_cap_none_is_unbounded() -> None:
    # No cap supplied: output is unbounded.
    out, code = await run_command(
        "head -c 5000 /dev/zero | tr '\\0' y", timeout=10, output_cap=None
    )
    assert code == 0
    assert out.count("y") == 5000


async def test_run_command_output_cap_preserves_exit_code() -> None:
    # Lots of output, then a nonzero exit: the exit code must survive the cap
    # (the child is drained to EOF and reaped, not killed at the cap).
    out, code = await run_command(
        "head -c 80000 /dev/zero | tr '\\0' z; exit 3", timeout=10, output_cap=500
    )
    assert code == 3
    # A failed command also returns a bounded tail (ADR 0018): the head stays
    # within the cap, the tail within cap // 8, and the gap is named exactly.
    head, marker_and_tail = out.split("\n\n[... ", 1)
    gap, tail = marker_and_tail.split(" bytes not kept ...]\n\n", 1)
    assert len(head.encode("utf-8")) <= 500
    assert len(tail.encode("utf-8")) <= 500 // 8
    assert len(head) + int(gap) + len(tail) == 80000


async def test_run_command_failure_keeps_the_last_lines() -> None:
    # The error a long failing command prints last survives the output cap.
    cmd = "for i in $(seq 1 5000); do echo line-$i; done; echo FINAL-ERROR >&2; exit 2"
    out, code = await run_command(cmd, timeout=10, output_cap=1000)
    assert code == 2
    assert out.startswith("line-1\n")
    assert out.rstrip().endswith("FINAL-ERROR")
    assert "bytes not kept" in out


async def test_run_command_success_over_cap_stays_head_only() -> None:
    # A successful command is unchanged by ADR 0018: the kept head, no tail.
    out, code = await run_command(
        "for i in $(seq 1 5000); do echo line-$i; done", timeout=10, output_cap=1000
    )
    assert code == 0
    assert "bytes not kept" not in out
    assert "line-5000" not in out
    assert len(out.encode("utf-8")) <= 1000


async def test_run_command_timeout_returns_partial_output() -> None:
    # What a command printed before its deadline is returned after the marker.
    out, code = await run_command("echo started; sleep 5", timeout=1)
    assert code is None
    assert out.startswith("[TIMEOUT after 1s]\n")
    assert "started" in out


async def test_run_command_output_cap_with_stdin() -> None:
    # stdin still feeds under a cap (feed and drain run concurrently).
    out, code = await run_command("cat", timeout=10, stdin="piped-in\n", output_cap=1000)
    assert code == 0
    assert "piped-in" in out


async def test_run_command_large_stdin_with_cap_no_deadlock() -> None:
    # A stdin larger than a pipe buffer must not deadlock a bounded output drain.
    big = "A" * 500000
    out, code = await run_command("cat", timeout=15, stdin=big, output_cap=2000)
    assert code == 0
    assert len(out.encode("utf-8")) <= 2000


async def test_run_command_output_cap_shared_across_streams() -> None:
    # merge_stderr=False: stdout and stderr share one budget.
    cmd = "head -c 8000 /dev/zero | tr '\\0' o; head -c 8000 /dev/zero | tr '\\0' e 1>&2"
    out, code = await run_command(cmd, timeout=10, merge_stderr=False, output_cap=4000)
    assert code == 0
    assert len(out.encode("utf-8")) <= 4000


async def test_run_script_output_cap_bounds_buffer() -> None:
    out, code = await run_script(
        "head -c 200000 /dev/zero | tr '\\0' X",
        interpreter="bash",
        timeout=15,
        output_cap=1000,
    )
    assert code == 0
    assert len(out.encode("utf-8")) <= 1000


async def test_run_script_sh_strict_works_on_dash() -> None:
    # dash rejects `set -o pipefail`; strict mode for `sh` must not depend on it.
    out, code = await run_script("echo ok-from-sh", interpreter="sh", strict=True, timeout=5)
    assert code == 0 and "ok-from-sh" in out
    out, code = await run_script("false\necho NOPE", interpreter="sh", strict=True, timeout=5)
    assert code != 0 and "NOPE" not in out
