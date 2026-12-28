"""Small helpers shared by several test modules (importable as ``helpers``)."""

from __future__ import annotations

import gc
import json
from collections.abc import Callable
from pathlib import Path
from time import thread_time
from typing import Any


def text(content: object) -> str:
    """Concatenate the text blocks of an MCP ``call_tool(...).content`` list."""
    return "".join(b.text for b in content if getattr(b, "type", "") == "text")  # type: ignore[attr-defined]


def audit_lines(path: Path) -> list[dict[str, Any]]:
    """Parsed audit records at ``path`` ([] when the file does not exist yet)."""
    if not path.is_file():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def assert_linear[T, R](run: Callable[[T], R], small: T, large: T) -> R:
    """Check fourfold growth on this runner. Return the original large case's result."""
    # All probes run synchronously in one thread. Measure the CPU work
    # as input grows, excluding time descheduled or waiting on the disk.

    def sample(value: T) -> tuple[float, R]:
        # Batch very fast probes to keep clock noise small.
        # As in timeit, exclude cyclic collections of unrelated fixture data.
        # Restore the caller's setting even if the operation raises.
        enabled = gc.isenabled()
        gc.disable()
        try:
            start = thread_time()
            count = 0
            while True:
                result = run(value)
                count += 1
                elapsed = thread_time() - start
                if elapsed >= 0.02 or count == 64:
                    return elapsed / count, result
        finally:
            if enabled:
                gc.enable()

    # Alternate sizes. Measuring both small batches first can put them
    # entirely on one side of a speed change. Take the faster batch at
    # each size so a cold cache or single interruption has less influence.
    def pair() -> tuple[float, float, R]:
        baseline, _ = sample(small)
        cost, result = sample(large)
        other_baseline, _ = sample(small)
        other_cost, _ = sample(large)
        return min(baseline, other_baseline), min(cost, other_cost), result

    # Linear work grows 4x, quadratic work 16x. Allow a factor of two for noise.
    # Confirm a failure in at least two of three pairs.
    baseline, cost, result = pair()
    if cost > 8 * baseline:
        samples = [(baseline, cost), pair()[:2], pair()[:2]]
        assert sum(b > 8 * a for a, b in samples) < 2, f"4x input: {samples!r}"
    return result


def assert_linear_text[R](run: Callable[[str], R], text: str) -> R:
    """For a repeated unit or a fixed prefix followed by a repeated unit."""
    return assert_linear(run, text[: len(text) // 4], text)
