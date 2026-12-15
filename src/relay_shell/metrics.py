"""In-memory Prometheus counter + gauge registry for the HTTP transport.

The audit log is the source of truth for what happened (one JSONL record per
tool call, output-hashed). Metrics are *only* for dashboards: low-cardinality
counters for tool-call volume by tool / tier / mode / outcome, plus liveness
gauges (active sessions, active forwards, audit-degraded, execution-lane
occupancy). They live
in process memory, reset on restart, and are exposed at ``GET /metrics`` on
the HTTP transport only.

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

    # --- writers -----------------------------------------------------------

    def inc_tool_call(self, *, tool: str, tier: int, mode: str, outcome: str) -> None:
        """Bump the per-tool counter.

        ``outcome`` is one of ``ok|denied|error|confirm_required|cancelled|
        cancelled_queued|queue_full`` - a fixed, bounded label set
        (``confirm_required`` is the Tier-3 broker's challenge phase, ADR 0009;
        ``cancelled`` is a call whose caller went away mid-flight;
        ``cancelled_queued`` one whose caller went away while it waited for an
        execution slot, so it never started; ``queue_full`` one refused because
        the lane's queue was full, so it never started either, ADR 0017), never a
        user-controlled string, so the counter's label cardinality stays bounded.
        """
        labels: _LabelKey = (
            ("mode", mode),
            ("outcome", outcome),
            ("tier", str(int(tier))),
            ("tool", tool),
        )
        with self._lock:
            self._counters[TOOL_CALLS_TOTAL][labels] += 1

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
