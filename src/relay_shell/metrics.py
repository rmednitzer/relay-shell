"""In-memory Prometheus registry (counters, histograms, gauges) for the HTTP transport.

The audit log is the source of truth for what happened (one record per tool
call, output-hashed). Metrics are *only* for dashboards: low-cardinality
counters for tool-call volume by tool / tier / mode / outcome (a timeout or a
contained failure is ``outcome="error"``, matching ``isError``), seccomp-notify
events and calls that waited for an execution slot; histograms of call duration
and execution-slot wait (ADR 0021); and gauges (active sessions, active forwards,
audit-degraded, execution-lane occupancy). They live in process memory, reset on
restart, and are exposed at ``GET /metrics`` on the HTTP transport only.

Exposition is hand-rolled (no `prometheus_client` dependency; the format is
simple and there are few metrics). The escape rules match the spec (`\\`, `\"`,
`\n` only inside label values; metric values are floats or integers serialised
with `repr`).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from threading import Lock

# Public metric names, shared with docs and tests.
TOOL_CALLS_TOTAL = "relay_shell_tool_calls_total"
SECCOMP_NOTIFY_EVENTS_TOTAL = "relay_shell_seccomp_notify_events_total"
SECCOMP_NOTIFY_OVERFLOW_TOTAL = "relay_shell_seccomp_notify_overflow_total"
ACTIVE_SESSIONS = "relay_shell_active_sessions"
ACTIVE_FORWARDS = "relay_shell_active_forwards"
AUDIT_DEGRADED = "relay_shell_audit_degraded"
EXECUTION_QUEUED_TOTAL = "relay_shell_execution_queued_total"
EXECUTION_IN_FLIGHT = "relay_shell_execution_in_flight"
EXECUTION_QUEUED = "relay_shell_execution_queued"
TOOL_CALL_DURATION_SECONDS = "relay_shell_tool_call_duration_seconds"
EXECUTION_WAIT_SECONDS = "relay_shell_execution_wait_seconds"

# Fixed histogram buckets (upper bounds in seconds; +Inf is implicit). A call
# runs from milliseconds (a read) to the one-shot timeout ceiling; a wait for an
# execution slot is usually zero and long only under load (ADR 0017).
DURATION_BUCKETS: tuple[float, ...] = (
    0.005,
    0.025,
    0.1,
    0.25,
    1.0,
    2.5,
    10.0,
    30.0,
    60.0,
    300.0,
    900.0,
    3600.0,
)
WAIT_BUCKETS: tuple[float, ...] = (0.01, 0.1, 0.5, 1.0, 5.0, 15.0, 60.0, 300.0)

# One row per metric, in exposition order (counters first). The lookups below
# derive from this table.
_METRICS: tuple[tuple[str, str, str], ...] = (
    (
        TOOL_CALLS_TOTAL,
        "counter",
        "Total tool invocations, labelled by tool/tier/mode/outcome.",
    ),
    (
        SECCOMP_NOTIFY_EVENTS_TOTAL,
        "counter",
        "Total seccomp-notify syscall observations, labelled by syscall.",
    ),
    (
        SECCOMP_NOTIFY_OVERFLOW_TOTAL,
        "counter",
        "Total tool calls whose syscall-notify per-call cap was hit.",
    ),
    (
        EXECUTION_QUEUED_TOTAL,
        "counter",
        "Total run-to-completion calls that joined the execution-lane queue.",
    ),
    (
        TOOL_CALL_DURATION_SECONDS,
        "histogram",
        "Seconds from admission to result of a tool call, labelled by tool/outcome.",
    ),
    (
        EXECUTION_WAIT_SECONDS,
        "histogram",
        "Seconds a run-to-completion call waited for an execution slot.",
    ),
    (ACTIVE_SESSIONS, "gauge", "Current count of live local/SSH PTY sessions."),
    (ACTIVE_FORWARDS, "gauge", "Current count of live SSH port forwards."),
    (AUDIT_DEGRADED, "gauge", "1 if the audit sink is degraded; 0 otherwise."),
    (EXECUTION_IN_FLIGHT, "gauge", "Run-to-completion calls holding an execution slot."),
    (EXECUTION_QUEUED, "gauge", "Run-to-completion calls waiting for an execution slot."),
)
_HELP: dict[str, str] = {name: text for name, _kind, text in _METRICS}
_TYPES: dict[str, str] = {name: kind for name, kind, _text in _METRICS}
_COUNTER_ORDER: tuple[str, ...] = tuple(n for n, kind, _t in _METRICS if kind == "counter")
_GAUGE_ORDER: tuple[str, ...] = tuple(n for n, kind, _t in _METRICS if kind == "gauge")
_HISTOGRAM_ORDER: tuple[str, ...] = tuple(n for n, kind, _t in _METRICS if kind == "histogram")
_BUCKETS: dict[str, tuple[float, ...]] = {
    TOOL_CALL_DURATION_SECONDS: DURATION_BUCKETS,
    EXECUTION_WAIT_SECONDS: WAIT_BUCKETS,
}

_LabelKey = tuple[tuple[str, str], ...]


def _escape_label_value(value: str) -> str:
    # The Prometheus text format escapes only these three characters in a label value.
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    parts = [f'{k}="{_escape_label_value(v)}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(parts) + "}"


class Metrics:
    """Thread-safe in-memory counter + gauge-provider registry.

    Counters are stored as ``{metric_name: {label_tuple: count}}``. Gauges are
    callables: the renderer pulls the live value at scrape time so the metric
    cannot drift from the underlying source of truth.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._counters: dict[str, dict[_LabelKey, int]] = defaultdict(lambda: defaultdict(int))
        self._gauge_providers: dict[str, Callable[[], float]] = {}
        # {metric: {labels: [per-bucket counts..., +Inf count]}} and the sums.
        self._hist_counts: dict[str, dict[_LabelKey, list[int]]] = defaultdict(dict)
        self._hist_sums: dict[str, dict[_LabelKey, float]] = defaultdict(lambda: defaultdict(float))

    # --- writers -----------------------------------------------------------

    def inc_tool_call(
        self, *, tool: str, tier: int, mode: str, outcome: str, duration: float | None = None
    ) -> None:
        """Bump the per-tool counter, and observe ``duration`` (seconds) when given.

        ``outcome`` is one of ``ok|denied|error|confirm_required|cancelled|
        cancelled_queued|queue_full`` - a fixed, bounded label set
        (``confirm_required`` is the Tier-3 broker's challenge phase, ADR 0009;
        ``cancelled`` is a call whose caller went away mid-flight;
        ``cancelled_queued`` one whose caller went away while it waited for an
        execution slot, so it never started; ``queue_full`` one refused because
        the lane's queue was full, so it never started either, ADR 0017), never a
        user-controlled string, so the counter's label cardinality stays bounded.
        The duration histogram carries only ``tool`` and ``outcome`` (ADR 0021),
        so its series count stays a small multiple of the tool count.
        """
        labels: _LabelKey = (
            ("mode", mode),
            ("outcome", outcome),
            ("tier", str(int(tier))),
            ("tool", tool),
        )
        with self._lock:
            self._counters[TOOL_CALLS_TOTAL][labels] += 1
            if duration is not None:
                self._observe(
                    TOOL_CALL_DURATION_SECONDS, (("outcome", outcome), ("tool", tool)), duration
                )

    def observe_execution_wait(self, seconds: float) -> None:
        """Record one execution-slot wait in seconds (0.0 when a slot was free; ADR 0021)."""
        with self._lock:
            self._observe(EXECUTION_WAIT_SECONDS, (), seconds)

    def _observe(self, name: str, labels: _LabelKey, value: float) -> None:
        # Caller holds the lock. Counts are per bucket here; render() accumulates.
        value = max(0.0, float(value))
        buckets = _BUCKETS[name]
        counts = self._hist_counts[name].setdefault(labels, [0] * (len(buckets) + 1))
        index = next((i for i, bound in enumerate(buckets) if value <= bound), len(buckets))
        counts[index] += 1
        self._hist_sums[name][labels] += value

    def inc_seccomp_event(self, *, syscall: str) -> None:
        """Bump the per-syscall seccomp-notify counter. ``syscall`` is from the
        fixed notified set (see :data:`relay_shell.seccomp.NOTIFIED_SYSCALLS`),
        never a user-controlled string, so label cardinality stays bounded."""
        labels: _LabelKey = (("syscall", syscall),)
        with self._lock:
            self._counters[SECCOMP_NOTIFY_EVENTS_TOTAL][labels] += 1

    def inc_seccomp_overflow(self) -> None:
        """Bump the seccomp-notify per-call-cap-exceeded counter (no labels)."""
        with self._lock:
            self._counters[SECCOMP_NOTIFY_OVERFLOW_TOTAL][()] += 1

    def inc_execution_queued(self) -> None:
        """Count a call joining the execution-lane queue (no labels; ADR 0017)."""
        with self._lock:
            self._counters[EXECUTION_QUEUED_TOTAL][()] += 1

    def register_gauge(self, name: str, provider: Callable[[], float]) -> None:
        if name not in _TYPES or _TYPES[name] != "gauge":
            raise ValueError(f"unknown or non-gauge metric: {name!r}")
        with self._lock:
            self._gauge_providers[name] = provider

    # --- readers -----------------------------------------------------------

    def snapshot_counters(self) -> dict[str, dict[_LabelKey, int]]:
        with self._lock:
            return {name: dict(values) for name, values in self._counters.items()}

    def snapshot_histograms(self) -> dict[str, dict[_LabelKey, tuple[list[int], float]]]:
        """``{metric: {labels: (per-bucket counts incl. +Inf, sum)}}``, a copy."""
        with self._lock:
            return {
                name: {
                    labels: (list(counts), self._hist_sums[name][labels])
                    for labels, counts in rows.items()
                }
                for name, rows in self._hist_counts.items()
            }

    def render(self) -> str:
        """Return the Prometheus text exposition (UTF-8, trailing newline)."""
        lines: list[str] = []

        # Counter block(s).
        counters = self.snapshot_counters()
        for name in _COUNTER_ORDER:
            lines.append(f"# HELP {name} {_HELP[name]}")
            lines.append(f"# TYPE {name} {_TYPES[name]}")
            for label_tuple, value in sorted(counters.get(name, {}).items()):
                labels = dict(label_tuple)
                lines.append(f"{name}{_format_labels(labels)} {value}")

        # Histogram block(s): cumulative `_bucket{le=...}` series, then `_sum` and
        # `_count`, per label set.
        histograms = self.snapshot_histograms()
        for name in _HISTOGRAM_ORDER:
            lines.append(f"# HELP {name} {_HELP[name]}")
            lines.append(f"# TYPE {name} {_TYPES[name]}")
            bounds = [*(repr(b) for b in _BUCKETS[name]), "+Inf"]
            for label_tuple, (counts, total) in sorted(histograms.get(name, {}).items()):
                labels = dict(label_tuple)
                running = 0
                for bound, count in zip(bounds, counts, strict=True):
                    running += count
                    bucket_labels = _format_labels({**labels, "le": bound})
                    lines.append(f"{name}_bucket{bucket_labels} {running}")
                lines.append(f"{name}_sum{_format_labels(labels)} {total!r}")
                lines.append(f"{name}_count{_format_labels(labels)} {running}")

        # Gauge block(s). Each metric appears even if no provider is
        # registered so dashboards see the metric exists (samples omitted).
        with self._lock:
            providers = dict(self._gauge_providers)
        for name in _GAUGE_ORDER:
            lines.append(f"# HELP {name} {_HELP[name]}")
            lines.append(f"# TYPE {name} {_TYPES[name]}")
            provider = providers.get(name)
            if provider is None:
                continue
            try:
                gauge_value = float(provider())
            except Exception:  # noqa: BLE001
                # A gauge source that misbehaves must not break the scrape:
                # emit nothing for this metric this scrape and continue.
                continue
            lines.append(f"{name} {gauge_value}")

        lines.append("")  # trailing newline required by the exposition format
        return "\n".join(lines)
