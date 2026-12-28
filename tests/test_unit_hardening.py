"""SC-9: the audit-evidence job is hardened at least as far as the metrics job."""

from __future__ import annotations

from configparser import ConfigParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "deploy" / "evidence" / "relay-audit-evidence.service"
METRICS = ROOT / "deploy" / "monitoring" / "relay-health-metrics.service"

# Settings whose value must be identical in both oneshot units. Paths, the
# environment file, ProtectHome (the evidence job reads its ssh key) and UMask
# legitimately differ.
SHARED = (
    "NoNewPrivileges",
    "PrivateTmp",
    "PrivateDevices",
    "ProtectSystem",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectKernelLogs",
    "ProtectControlGroups",
    "ProtectClock",
    "ProtectHostname",
    "RestrictSUIDSGID",
    "RestrictRealtime",
    "RestrictNamespaces",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "SystemCallArchitectures",
    "RestrictAddressFamilies",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
)


def _service_settings(path: Path) -> dict[str, str]:
    settings: dict[str, str] = {}
    section = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            section = line
            continue
        if section == "[Service]":
            key, _, value = line.partition("=")
            assert key not in settings, f"{path.name}: {key} set twice"
            settings[key] = value
    return settings


def test_evidence_unit_matches_metrics_unit_hardening() -> None:
    evidence = _service_settings(EVIDENCE)
    metrics = _service_settings(METRICS)
    for key in SHARED:
        assert key in metrics, f"{METRICS.name} lost {key}"
        assert evidence.get(key) == metrics[key], key


def test_evidence_unit_keeps_what_the_job_needs() -> None:
    evidence = _service_settings(EVIDENCE)
    # It writes the anchor and verification records beside the audit log ...
    assert evidence["ReadWritePaths"] == "/var/log/relay-shell"
    # ... reaches the backup host over ssh ...
    assert set(evidence["RestrictAddressFamilies"].split()) >= {"AF_INET", "AF_INET6"}
    # ... reads its key under the service home (/var/lib, not /home) ...
    assert evidence["ProtectHome"] in {"read-only", "yes"}
    assert evidence["User"] == "relay-shell"
    # ... and keeps the stricter umask for the evidence it writes.
    assert evidence["UMask"] == "0077"


def test_node_exporter_can_query_network_state_without_capabilities() -> None:
    # ExecStart is reset before being set again in this drop-in.
    parser = ConfigParser(interpolation=None, strict=False)
    parser.read(ROOT / "deploy/monitoring/prometheus-node-exporter.service.d/override.conf")
    service = parser["Service"]
    assert set(service["RestrictAddressFamilies"].split()) == {
        "AF_UNIX",
        "AF_INET",
        "AF_INET6",
        "AF_NETLINK",
    }
    assert service["NoNewPrivileges"] == "yes"
    assert service["CapabilityBoundingSet"] == service["AmbientCapabilities"] == ""
    assert "--web.listen-address=192.0.2.10:9100" in service["ExecStart"]
    for path in (METRICS, EVIDENCE):
        assert "AF_NETLINK" not in _service_settings(path)["RestrictAddressFamilies"].split()
