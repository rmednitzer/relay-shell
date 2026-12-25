from __future__ import annotations

import json
from pathlib import Path

import asyncssh
import pytest

from relay_shell.inventory import Inventory


def test_parse_ssh_config(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.write_text(
        "Host web1\n"
        "    HostName 10.0.0.1\n"
        "    User deploy\n"
        "    Port 2222\n"
        "    IdentityFile ~/.ssh/id_web\n"
        "Host bastion\n"
        "    HostName bastion.example.com\n"
        "Host db1\n"
        "    HostName 10.0.0.2\n"
        "    ProxyJump bastion\n"
        "Host *\n"
        "    ServerAliveInterval 30\n",
        encoding="utf-8",
    )
    inv = Inventory(str(cfg), "").load()
    hosts = {h.name: h for h in inv.hosts()}
    assert set(hosts) == {"web1", "bastion", "db1"}  # wildcard skipped
    assert hosts["web1"].hostname == "10.0.0.1"
    assert hosts["web1"].user == "deploy"
    assert hosts["web1"].port == 2222
    assert hosts["db1"].jump == "bastion"
    assert inv.ssh_config_file == str(cfg)


def test_inventory_file_overrides(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.write_text("Host web1\n  HostName 10.0.0.1\n", encoding="utf-8")
    invf = tmp_path / "inv.json"
    invf.write_text(
        json.dumps(
            {
                "web1": {"hostname": "192.168.1.1", "user": "root"},
                "edge": {"host": "edge.local", "port": 22, "jump": "bastion"},
            }
        ),
        encoding="utf-8",
    )
    inv = Inventory(str(cfg), str(invf)).load()
    by = {h.name: h for h in inv.hosts()}
    assert by["web1"].hostname == "192.168.1.1"  # overridden
    assert by["web1"].source == "inventory"
    assert by["edge"].jump == "bastion"


def test_resolve_passthrough_and_userhost(tmp_path: Path) -> None:
    inv = Inventory(str(tmp_path / "none"), "").load()
    assert inv.resolve("h1.example.com").hostname == "h1.example.com"
    spec = inv.resolve("alice@h2")
    assert spec.user == "alice" and spec.hostname == "h2"
    assert inv.ssh_config_file is None


def test_match_block_is_not_merged_into_the_preceding_host(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.write_text(
        "Host web\n"
        "    HostName 10.0.0.1\n"
        "Match host db\n"
        "    User dbadmin\n"
        "    IdentityFile ~/.ssh/db_key\n"
        "Host app\n"
        "    HostName 10.0.0.3\n",
        encoding="utf-8",
    )
    hosts = {h.name: h for h in Inventory(str(cfg), "").load().hosts()}
    assert set(hosts) == {"web", "app"}
    assert hosts["web"].user is None and hosts["web"].identity_file is None


@pytest.mark.parametrize(
    ("config", "hostname", "port"),
    [
        (
            "Host box\n  HostName 192.0.2.1\nHost db  # replaced box\n  HostName 192.0.2.2\n",
            "192.0.2.1",
            22,
        ),
        (
            "Host box\n  HostName 192.0.2.1 # was 192.0.2.2\n  Port 2222 # container\n",
            "192.0.2.1",
            2222,
        ),
        ("Host box\n  HostName 192.0.2.1\t# was 192.0.2.2\n", "192.0.2.1", 22),
        ("Host box\n  HostName box#1\n", "box#1", 22),
        ("Host box\n  User u\nHost\tdb\n  HostName 192.0.2.2\n  Port 2222\n", "box", 22),
        ("Host box\n  User u\nMatch=host db\n  HostName 192.0.2.2\n  Port 2222\n", "box", 22),
    ],
    ids=[
        "comment-names-another-alias",
        "comment-after-a-value",
        "comment-after-a-tab",
        "hash-inside-a-value",
        "tab-after-host",
        "equals-after-match",
    ],
)
def test_an_alias_reaches_the_host_that_asyncssh_would_reach(
    tmp_path: Path, config: str, hostname: str, port: int
) -> None:
    cfg = tmp_path / "config"
    cfg.write_text(config, encoding="utf-8")
    options = asyncssh.SSHClientConnectionOptions(config=[str(cfg)], host="box", client_keys=None)
    assert (options.host, options.port) == (hostname, port)
    spec = Inventory(str(cfg), "").load().resolve("box")
    assert (spec.hostname, spec.port or 22) == (hostname, port)


def test_non_ascii_digit_port_is_ignored_not_a_crash(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.write_text("Host odd\n    HostName 10.0.0.9\n    Port ²\n", encoding="utf-8")
    hosts = {h.name: h for h in Inventory(str(cfg), "").load().hosts()}
    assert hosts["odd"].port is None
