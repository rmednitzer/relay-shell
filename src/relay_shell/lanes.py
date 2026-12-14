"""Bounded execution lane for run-to-completion calls (ADR 0017).

``shell_exec``, ``ssh_exec`` and the other tools that run a command or a
transfer to completion buffer up to ``max_output_hard`` bytes each while they
run. Nothing bounded how many of them ran at once, so a burst of calls could
grow memory and child processes without limit. The execution lane admits at
most ``RELAY_SHELL_MAX_CONCURRENT_CALLS`` of them; the rest wait their turn
(FIFO). Nothing is refused for being over the limit.

Every other tool (session I/O and kill, listings, ``server_info``,
``audit_tail``, ``operation_confirm``, spawns and forwards, which have their
own caps) is outside the lane and never waits, so an operator can still see
and stop work while the lane is full.

The lane lives on one event loop (the server's). Counters are plain integers:
every update runs on that loop with no ``await`` between read and write.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

__all__ = ["EXECUTION_LANE_TOOLS", "ExecutionLane"]

# Tools that run a command or a transfer to completion and buffer its output.
# Pinned by tests/test_execution_lane.py against the registered tool set.
EXECUTION_LANE_TOOLS: frozenset[str] = frozenset(
    {
        "shell_exec",
        "shell_script",
        "ssh_exec",
        "ssh_fanout",
        "ssh_check",
        "ssh_keyscan",
        "ssh_upload",
        "ssh_download",
    }
)


class ExecutionLane:
    """A FIFO admission gate with live counters for ``server_info`` and ``/metrics``."""

    def __init__(self, limit: int) -> None:
        if limit < 1:
            raise ValueError("execution lane limit must be at least 1")
        self.limit = limit
        self.in_flight = 0
        self.queued = 0
        self.queued_total = 0
        self.queue_wait_max_s = 0.0
        self._semaphore: asyncio.Semaphore | None = None

    def _sem(self) -> asyncio.Semaphore:
        # Created on first use, inside the running loop.
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self.limit)
        return self._semaphore

    async def acquire(self) -> float:
        """Wait for a slot; return the seconds spent waiting (0.0 when one was free).

        A call cancelled while waiting takes no slot and leaves the counters as
        they were before it arrived, apart from ``queued_total`` and the max wait.
        """
        sem = self._sem()
        if not sem.locked():
            # A free slot and no one ahead: Semaphore.acquire returns without suspending.
            await sem.acquire()
            self.in_flight += 1
            return 0.0
        self.queued += 1
        self.queued_total += 1
        started = time.monotonic()
        try:
            await sem.acquire()
        finally:
            self.queued -= 1
            waited = time.monotonic() - started
            self.queue_wait_max_s = max(self.queue_wait_max_s, waited)
        self.in_flight += 1
        return waited

    def release(self) -> None:
        """Give back a slot taken by :meth:`acquire`."""
        if self.in_flight <= 0:
            raise RuntimeError("execution lane released more often than acquired")
        self.in_flight -= 1
        self._sem().release()

    def snapshot(self) -> dict[str, Any]:
        return {
            "limit": self.limit,
            "in_flight": self.in_flight,
            "queued": self.queued,
            "queued_total": self.queued_total,
            "queue_wait_max_s": round(self.queue_wait_max_s, 3),
        }
