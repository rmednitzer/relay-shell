"""Host inventory: ``~/.ssh/config`` plus an optional JSON inventory file.

``ssh_hosts`` lists literal entries. A JSON inventory can add or override
aliases. For a mapped SSH alias the pool also asks AsyncSSH to read its
configuration on each new connection. That preserves the alias's identity,
jump host and verification name when connecting to the resolved address.
"""

from __future__ import annotations

import getpass
import json
from dataclasses import dataclass, field, replace
from pathlib import Path

from asyncssh.config import SSHClientConfig, _split_config_line

__all__ = ["HostSpec", "Inventory"]


@dataclass(frozen=True)
class HostSpec:
    name: str
    hostname: str
    user: str | None = None
    port: int | None = None
    identity_file: str | None = None
    jump: str | None = None
    known_hosts: str | None = None
    source: str = "explicit"

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "hostname": self.hostname,
            "user": self.user,
            "port": self.port,
            "identity_file": self.identity_file,
            "jump": self.jump,
            "source": self.source,
        }


def _expand(path: str) -> Path:
    return Path(path).expanduser()


def _ascii_port(value: str) -> int | None:
    # str.isdigit() is true for non-ASCII digits such as "²", which int() rejects.
    digits = value.lstrip("0") if value.isascii() and value.isdigit() else ""
    if not digits or len(digits) > 5:
        return None
    port = int(digits)
    return port if port <= 65535 else None


def _proxyjump(value: str | None) -> str | None:
    """``ProxyJump none`` means "no jump host", not a host called ``none``."""
    return None if value is None or value.strip().lower() == "none" else value


class _AliasReader(SSHClientConfig):
    """Only the alias options that the relay forwards and their selectors (ADR 0024)."""

    _handlers = {  # noqa: RUF012 - overrides an attribute of the base class
        name: handler
        for name, handler in SSHClientConfig._handlers.items()
        if name
        in {
            "host",
            "match",
            "include",
            "tag",
            "hostname",
            "user",
            "port",
            "identityfile",
            "proxyjump",
            "hostkeyalias",
        }
    }


class _UncheckedAliasReader(_AliasReader):
    # As before, a malformed HostKeyAlias is immaterial in ignore mode.
    _handlers = {  # noqa: RUF012
        name: handler for name, handler in _AliasReader._handlers.items() if name != "hostkeyalias"
    }


def _parse_ssh_config(path: Path) -> dict[str, HostSpec]:
    """Static view of literal Host blocks. Never run Match exec to build a listing."""
    if not path.is_file():
        return {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}

    entries: dict[str, dict[str, str]] = {}
    aliases: list[str] = []
    for line in lines:
        try:
            words = _split_config_line(line.strip())
        except ValueError:
            aliases = []
            continue
        if not words:
            continue
        # The same optional '=' and quoting rules as asyncssh's SSHConfig.parse.
        name, sep, first = words[0].partition("=")
        key = name.lower()
        args = words[1:]
        if not sep and args and args[0].startswith("="):
            first = args.pop(0)[1:]
        if first:
            args.insert(0, first)

        if key == "host":
            aliases = [a for a in args if a and not any(c in a for c in "*?!")]
            for alias in aliases:
                entries.setdefault(alias, {})
        elif key == "match":
            aliases = []
        elif key in {"hostname", "user", "port", "identityfile", "proxyjump"} and args:
            for alias in aliases:
                entries[alias].setdefault(key, args[0])

    return {
        alias: HostSpec(
            name=alias,
            hostname=values.get("hostname", alias),
            user=values.get("user"),
            port=_ascii_port(values.get("port", "")),
            identity_file=values.get("identityfile"),
            jump=_proxyjump(values.get("proxyjump")),
            source="ssh_config",
        )
        for alias, values in entries.items()
    }


def _load_inventory_file(path: Path) -> dict[str, HostSpec]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, HostSpec] = {}
    for name, spec in data.items():
        if not isinstance(spec, dict):
            continue
        port_val = spec.get("port")
        out[name] = HostSpec(
            name=name,
            hostname=str(spec.get("hostname", spec.get("host", name))),
            user=spec.get("user"),
            port=int(port_val)
            if isinstance(port_val, (int, str)) and str(port_val).isdigit()
            else None,
            identity_file=spec.get("identity_file") or spec.get("identityfile"),
            jump=_proxyjump(spec.get("jump") or spec.get("proxyjump")),
            known_hosts=spec.get("known_hosts"),
            source="inventory",
        )
    return out


@dataclass
class Inventory:
    ssh_config: str
    inventory_path: str
    _hosts: dict[str, HostSpec] = field(default_factory=dict)
    # Raw ssh_config parse, kept so `ssh_config_aliases()` reports aliases the
    # file declares even when an inventory entry overrides them.
    _ssh_config_hosts: dict[str, HostSpec] = field(default_factory=dict)

    def load(self) -> Inventory:
        ssh_config_hosts = _parse_ssh_config(_expand(self.ssh_config))
        merged = dict(ssh_config_hosts)
        if self.inventory_path:
            merged.update(_load_inventory_file(_expand(self.inventory_path)))
        self._hosts = merged
        self._ssh_config_hosts = ssh_config_hosts
        return self

    @property
    def ssh_config_file(self) -> str | None:
        """Resolved ssh_config path, or None when no file exists there.

        The expanded form of the ``ssh_config`` constructor argument, returned
        only if the file exists. ``sshpool``, ``server_info`` and the
        ``ssh-config`` MCP resource use it so an absent file is a ``None``
        check instead of a late ``FileNotFoundError``.
        """
        p = _expand(self.ssh_config)
        return str(p) if p.is_file() else None

    def ssh_config_aliases(self) -> list[str]:
        """Sorted aliases that appear in the active ssh_config file.

        Unlike filtering ``hosts()`` by ``source == "ssh_config"``, this also
        reports aliases overridden by an inventory entry, so it reflects what
        the file declares.
        """
        return sorted(self._ssh_config_hosts.keys())

    def resolve(self, alias: str) -> HostSpec:
        """Return a known spec or a passthrough spec (asyncssh resolves it)."""
        if alias in self._hosts:
            return self._hosts[alias]
        if "@" in alias:
            user, _, host = alias.partition("@")
            if user and host in self._hosts:
                return replace(self._hosts[host], user=user)
            return HostSpec(name=alias, hostname=host, user=user or None)
        return HostSpec(name=alias, hostname=alias)

    def alias_options(
        self, alias: str, user: str = "", port: int = 0, *, verify: bool = True
    ) -> tuple[str, dict[str, object]]:
        """Read a mapped alias once per new connection, off the event loop.

        Resolve User and Port in context for Match and %r/%p. Keep options
        absent from the alias unset so the dialled host's own blocks apply.
        """
        path = self.ssh_config_file
        if path is None:
            raise FileNotFoundError("SSH configuration for the alias is missing")
        reader = _AliasReader if verify else _UncheckedAliasReader
        config = reader.load(
            None, path, False, False, True, getpass.getuser(), user or (), alias, port or ()
        )
        opts: dict[str, object] = {}
        if username := config.get("User"):
            opts["username"] = username
        number = config.get("Port")
        if number is not None:
            if not isinstance(number, int) or not 1 <= number <= 65535:
                raise ValueError("invalid SSH alias port")
            opts["port"] = number
        identities = config.get("IdentityFile")
        if isinstance(identities, list):
            # One identity per alias, as before. Do not start loading every
            # wildcard IdentityFile, which could include nonexistent files.
            opts["client_keys"] = [str(_expand(identities[0]))] if identities else None
        jump = config.get("ProxyJump", ())
        if jump != ():
            opts["tunnel"] = jump  # explicit none prevents a fallback jump
        key = config.get("HostKeyAlias", ())
        if key != ():
            opts["host_key_alias"] = str(key or "")
        # No fallback to a bare name if a previously mapped alias disappeared.
        return str(config.get("Hostname") or ""), opts

    def host_key_alias(self, alias: str, user: str = "") -> str | None:
        """Return the configured HostKeyAlias, empty for none, off the event loop."""
        if self.ssh_config_file is None:
            return None
        _, opts = self.alias_options(alias, user)
        value = opts.get("host_key_alias")
        return str(value) if value is not None else None

    def knows(self, target: str) -> bool:
        """True if ``target`` is an inventory alias or the hostname of an entry."""
        return target in self._hosts or any(h.hostname == target for h in self._hosts.values())

    def hosts(self) -> list[HostSpec]:
        return sorted(self._hosts.values(), key=lambda h: h.name)
