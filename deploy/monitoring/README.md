# Relay host monitoring

This deployment adds host metrics without exposing the exporter publicly.

- Restrict TCP/9100 in the host firewall to the monitoring scraper's source
  address on the relay's private interface (nftables.conf.snippet; replace its
  placeholder interface and `192.0.2.20`, and see "Firewall" below). Do this first:
  the package starts the exporter on all addresses, and it listens there until the
  drop-in below is active. Binding to the private address remains mandatory defense
  in depth.
- Install the distribution-signed prometheus-node-exporter package at an
  operator-pinned version.
- Copy the exporter hardening drop-in to
  /etc/systemd/system/prometheus-node-exporter.service.d/override.conf.
  It binds the relay's private address only; replace the placeholder
  `192.0.2.10` with that address.
- Create /var/lib/prometheus/node-exporter as relay-shell:prometheus mode 0750.
  The health collector writes one atomic, non-sensitive relay.prom file;
  node_exporter only reads it.
- Create /usr/local/libexec if it is missing (install -d -m 0755), then
  install relay-health-metrics.py as /usr/local/libexec/relay-health-metrics,
  its service/timer under /etc/systemd/system, and a root-owned mode 0644
  /etc/relay-shell/relay-monitoring.env based on the example.
- Activate: run systemctl daemon-reload, then
  systemctl restart prometheus-node-exporter and
  systemctl enable --now relay-health-metrics.timer.
- Validate with systemd-analyze verify, ss -lntp, a scrape of the private
  address, and a rejected connection to the public address.

**Not in v0.7.0.** The node exporter drop-in permits `AF_NETLINK` for the
ARP and network device collectors. This lets the unprivileged exporter
query the local kernel. It does not open a new listener. After an upgrade,
check that `node_scrape_collector_success{collector="arp"}` and
`node_scrape_collector_success{collector="netdev"}` are both 1 and that
`node_network_receive_bytes_total` includes the expected interfaces.
An empty ARP cache need not produce any `node_arp_entries` series. A
successful HTTP scrape alone does not confirm that these collectors work.

The collector runs every minute and validates the Relay units (`relay_service_up` for
`relay-shell.service`, `caddy.service` and `relay-audit-evidence.timer`), the canonical HTTP
redirect, OAuth metadata, the rejection of an incomplete `/authorize` request (HTTP 400),
expected unauthenticated MCP rejection (HTTP 401 from the app, or 403 from the
edge CIDR gate when the probing host's own address is not in
`RELAY_SHELL_EDGE_CLIENT_CIDRS`; `relay_mcp_probe_http_status` says which), HSTS and the other
security headers, verified TLS certificate expiry, the latest retained audit-chain evidence
anchor (`RELAY_MONITOR_AUDIT_ANCHOR`, written by `deploy/evidence`), and the
application's own readiness from `/readyz` on the relay host
(`RELAY_MONITOR_READY_URL`, exported as `relay_app_ready`;
[ADR 0021](https://github.com/rmednitzer/relay-shell/blob/main/docs/adr/0021-readiness-and-call-latency.md)).
`relay_app_ready` is 0 when `/readyz` answers 503 (a degraded audit sink or, with OAuth on, an
unusable token store), when the relay does not serve HTTP, and on a relay older than
`/readyz`; upgrade the relay before the collector. `relay_monitor_collection_success` and
`relay_monitor_collection_errors` report the collection itself.

**Not in v0.7.0.** When an HTTP probe raises a protocol error, the collector
reports the probe as failed, records an error and continues with the remaining
checks. The diagnostic names the probe and exception class, omitting response text.

A collector that stops early
leaves the old file in place, so also alert on the age of
`relay_monitor_generated_timestamp_seconds`. The collector
never exports OAuth tokens, command data, certificate keys, or audit payloads.

**The OAuth probes assume that OAuth is enabled.** With it off, the metadata and `/authorize`
routes answer 404, so `relay_oauth_metadata_ok`, `relay_authorize_validation_ok`,
`relay_hsts_ok`, `relay_security_headers_ok` and `relay_monitor_collection_success` read 0.
`relay_mcp_unauthenticated_rejected` also reads 0 unless the edge CIDR gate refuses the probing
host.

**Some network metrics are missing.** The exporter drop-in does not allow netlink sockets, so
`node_network_receive_*`, `node_network_transmit_*` and `node_arp_entries` are not exported.

Rollback: disable the health timer and exporter, restore the backed-up systemd
and nftables files, reload systemd/nftables, and remove the distribution
package only after confirming no other service depends on it.

**Firewall.** The persistent line is in nftables.conf.snippet. It only accepts the
scraper, so it restricts nothing unless the input chain drops everything else. The
/etc/nftables.conf that Ubuntu ships has no such drop, and its service is off.

- If the input chain ends in a drop or has `policy drop`, install the line inside it, after
  invalid-state rejection and before the final drop.
- If it does not, add `tcp dport 9100 drop` directly after the line.

Validate the complete file with nft -c -f /etc/nftables.conf before changing the live
ruleset. The file starts with `flush ruleset`: loading it, or enabling nftables.service,
removes rules that ufw or Docker have loaded. On such a host do not load this file. Add the
accept and the drop with ufw, or in a way that keeps the rules of Docker. Only where no other
program loads firewall rules, run systemctl enable nftables.service, which loads the file at
every start, and systemctl reload-or-restart nftables.service, which loads it now. Then check
that a connection from another address is refused, also after a restart.
