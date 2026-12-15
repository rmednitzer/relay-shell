"""Bounded execution lane for run-to-completion calls (ADR 0017).

``shell_exec``, ``ssh_exec`` and the other tools that run a command or a
transfer to completion buffer up to ``max_output_hard`` bytes each while they
run. Nothing bounded how many of them ran at once, so a burst of calls could
grow memory and child processes without limit. The execution lane admits at
most ``RELAY_SHELL_MAX_CONCURRENT_CALLS`` of them; the rest wait their turn
(FIFO). A waiting call still holds its arguments, so the number that may wait is
bounded too: a call that would join ``RELAY_SHELL_MAX_QUEUED_CALLS`` waiters is
refused at once (:class:`LaneFull`) instead of being retained.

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
from collections.abc import Callable
from typing import Any

__all__ = ["EXECUTION_LANE_TOOLS", "ExecutionLane", "LaneFull"]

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


class LaneFull(Exception):
    """Every slot is held and the queue is at its bound: the call was not admitted."""


class ExecutionLane:
    """A bounded FIFO admission gate with live counters for ``server_info`` and ``/metrics``."""

    def __init__(self, limit: int, max_queued: int) -> None:
        if limit < 1:
            raise ValueError("execution lane limit must be at least 1")
        if max_queued < 0:
            raise ValueError("execution lane queue bound must not be negative")
        self.limit = limit
        self.max_queued = max_queued
        self.in_flight = 0
        self.queued = 0
        self.queued_total = 0
        self.refused_total = 0
        self.queue_wait_max_s = 0.0
        self._semaphore: asyncio.Semaphore | None = None

    def _sem(self) -> asyncio.Semaphore:
        # Created on first use, inside the running loop.
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self.limit)
        return self._semaphore

    async def acquire(self, on_wait: Callable[[], None] | None = None) -> float:
        """Wait for a slot; return the seconds spent waiting (0.0 when one was free).

        ``on_wait`` is called once, as the call joins the queue, so a waiter is
        counted whether it is later admitted or cancelled. A call that would join
        ``max_queued`` waiters raises :class:`LaneFull` without waiting. A call
        cancelled while waiting takes no slot and leaves the counters as they were
        before it arrived, apart from ``queued_total`` and the max wait.
        """
        sem = self._sem()
        if not sem.locked():
            # A free slot and no one ahead: Semaphore.acquire returns without suspending.
            await sem.acquire()
            self.in_flight += 1
            return 0.0
        if self.queued >= self.max_queued:
            self.refused_total += 1
            raise LaneFull
        self.queued += 1
        self.queued_total += 1
        if on_wait is not None:
            on_wait()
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
            "max_queued": self.max_queued,
            "in_flight": self.in_flight,
            "queued": self.queued,
            "queued_total": self.queued_total,
            "refused_total": self.refused_total,
            "queue_wait_max_s": round(self.queue_wait_max_s, 3),
        }
