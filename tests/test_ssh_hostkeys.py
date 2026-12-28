"""accept-new against real asyncssh servers: the verified name decides first contact."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import threading
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from relay_shell.config import Settings
from relay_shell.inventory import Inventory
from relay_shell.sshpool import SshPool, _conn_key


class _Server:
    """A loopback server that counts authentication attempts."""

    def __init__(self) -> None:
        self.auth_attempts = 0
        self.port = 0
        self._server: Any = None

    async def start(self, key: Any, port: int = 0, cert: Any = None) -> _Server:
        owner = self

        class _Auth(asyncssh.SSHServer):
            def begin_auth(self, username: str) -> bool:
                owner.auth_attempts += 1
                return False

            def connection_requested(self, *args: Any) -> bool:
                return True  # so that it can be a jump host

        def _process(process: Any) -> None:
            process.stdout.write("ok\n")
            process.exit(0)

        self._server = await asyncssh.create_server(
            _Auth,
            "127.0.0.1",
            port,
            server_host_keys=[(key, cert) if cert else key],
            process_factory=_process,
        )
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        self._server.close()
        await self._server.wait_closed()


Start = Callable[..., Any]


@pytest.fixture
async def start() -> AsyncIterator[Start]:
    servers: list[_Server] = []

    async def _start(key: Any, port: int = 0, cert: Any = None) -> _Server:
        server = await _Server().start(key, port, cert)
        servers.append(server)
        return server

    yield _start
    for server in servers:
        with contextlib.suppress(Exception):
            await server.stop()


@pytest.fixture
def known_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    return tmp_path / ".ssh" / "known_hosts"


def _key() -> Any:
    return asyncssh.generate_private_key("ssh-ed25519")


def _public(key: Any) -> str:
    """``algorithm base64`` as it appears on a known_hosts line."""
    return " ".join(key.export_public_key("openssh").decode().split()[:2])


async def _connect(
    tmp_path: Path,
    target: str,
    port: int = 0,
    config: str = "",
    timeout: int = 5,
    mode: str = "accept-new",
    user: str = "tester",
    inventory: str = "",
) -> None:
    """One connection through a fresh pool, so the key is checked again."""
    cfg = tmp_path / "ssh_config"
    cfg.write_text(config, encoding="utf-8")
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts=mode,
        ssh_connect_timeout=timeout,
        ssh_keepalive=0,
        ssh_config=str(cfg),
    )
    pool = SshPool(settings=settings, inventory=Inventory(str(cfg), inventory).load())
    try:
        await pool.connect(target, user=user, port=port)
    finally:
        await pool.close_all()


# --- the name and port that ssh_config makes AsyncSSH verify -------------------

_CONFIGS = {
    "include": ("box", "Include {extra}\n", "[127.0.0.1]:{port}"),
    "wildcard": ("box", "Host bo*\n  HostName 127.0.0.1\n  Port {port}\n", "[127.0.0.1]:{port}"),
    "star-port": ("127.0.0.1", "Host *\n  Port {port}\n", "[127.0.0.1]:{port}"),
    "tab": ("box", "Host box\n\tHostName\t127.0.0.1\n\tPort\t{port}\n", "[127.0.0.1]:{port}"),
    "alias": (
        "box",
        "Host box\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias The-Alias\n",
        "the-alias",
    ),
    "wildcard-alias": (
        "box",
        "Host bo*\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias The-Alias\n",
        "the-alias",
    ),
    "no-alias": (
        "box",
        "Host box\n  HostName 127.0.0.1\n  Port {port}\n  HostKeyAlias none\n"
        "Host *\n  HostKeyAlias default\n",
        "[127.0.0.1]:{port}",
    ),
    "alias-from-another-block": (
        "box",
        "Host box\n  HostName 127.0.0.1\n  Port {port}\nHost bo*\n  HostKeyAlias The-Alias\n",
        "the-alias",
    ),
}


@pytest.mark.parametrize("case", sorted(_CONFIGS))
async def test_changed_key_is_refused_under_the_name_ssh_config_chooses(
    tmp_path: Path, known_hosts: Path, start: Start, case: str
) -> None:
    target, template, pattern = _CONFIGS[case]
    key = _key()
    first = await start(key)
    extra = tmp_path / "extra"
    extra.write_text(f"Host box\n  HostName 127.0.0.1\n  Port {first.port}\n", encoding="utf-8")
    config = template.format(port=first.port, extra=extra)

    await _connect(tmp_path, target, config=config)  # a missing file: first contact
    recorded = known_hosts.read_text(encoding="utf-8")
    assert recorded == f"{pattern.format(port=first.port)} {_public(key)}\n"
    await _connect(tmp_path, target, config=config)  # verified against the record
    assert known_hosts.read_text(encoding="utf-8") == recorded

    await first.stop()
    changed = await start(_key(), port=first.port)
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, target, config=config)
    assert known_hosts.read_text(encoding="utf-8") == recorded
    assert changed.auth_attempts == 0  # refused before any authentication


@pytest.mark.parametrize("mode", ["accept-new", "strict"])
async def test_the_entry_ssh_wrote_for_a_host_key_alias_counts(
    tmp_path: Path, known_hosts: Path, start: Start, mode: str
) -> None:
    """Like the relay, OpenSSH records a HostKeyAlias without the port."""
    key = _key()
    server = await start(key)
    config = f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias the-alias\n"
    known_hosts.write_text(f"the-alias {_public(key)}\n", encoding="utf-8")
    await _connect(tmp_path, "box", config=config, mode=mode)

    line = f"the-alias {_public(_key())}\n"
    known_hosts.write_text(line, encoding="utf-8")
    before = server.auth_attempts
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "box", config=config, mode=mode)
    assert known_hosts.read_text(encoding="utf-8") == line
    assert server.auth_attempts == before


@pytest.mark.parametrize(
    ("mode", "target"), [("accept-new", "box"), ("strict", "box"), ("accept-new", "localhost")]
)
async def test_the_dialled_name_counts_until_the_alias_has_an_entry(
    tmp_path: Path, known_hosts: Path, start: Start, mode: str, target: str
) -> None:
    """v0.6.0 knew an alias only under its HostName. An upgrade must not make it new."""
    key = _key()
    server = await start(key)
    config = (
        f"Host {target}\n  HostName localhost\n  Port {server.port}\n  HostKeyAlias the-alias\n"
    )
    dialled = f"[localhost]:{server.port}"
    known_hosts.write_text(f"{dialled} {_public(key)}\n", encoding="utf-8")
    await _connect(tmp_path, target, config=config, mode=mode)
    assert known_hosts.read_text(encoding="utf-8") == f"{dialled} {_public(key)}\n"

    before = server.auth_attempts
    for text in (
        f"{dialled} {_public(_key())}\n",
        f"{dialled} {_public(key)}\nthe-alias {_public(_key())}\n",
        f"{dialled} {_public(key)}\nthe-alias ssh-ed25519 !!!not-base64!!!\n",
        f"the-alias {_public(key)}\n@revoked {dialled} {_public(key)}\n",
        f"{dialled} {_public(key)}\n@revoked the-alias {_public(key)}\n",
        f"@revoked {dialled} {_public(key)}\n",
    ):
        known_hosts.write_text(text, encoding="utf-8")
        with pytest.raises(asyncssh.HostKeyNotVerifiable):
            await _connect(tmp_path, target, config=config, mode=mode)
        assert known_hosts.read_text(encoding="utf-8") == text
    assert server.auth_attempts == before


async def test_an_authority_for_the_alias_does_not_hide_the_recorded_key(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """v0.6.0 recorded the HostName. The alias can match a pattern of an authority."""
    ca, key = _key(), _key()
    server = await start(key)
    config = f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias the-alias\n"
    authority = f"@cert-authority the-* {_public(ca)}\n"
    text = f"{authority}[127.0.0.1]:{server.port} {_public(key)}\n"
    known_hosts.write_text(text, encoding="utf-8")
    for mode in ("accept-new", "strict"):
        await _connect(tmp_path, "box", config=config, mode=mode)
    assert known_hosts.read_text(encoding="utf-8") == text

    before = server.auth_attempts
    for text in (
        authority,  # without a recorded key the plain one is refused
        f"{authority}[127.0.0.1]:{server.port} {_public(_key())}\n",
        f"{authority}the-alias {_public(_key())}\n[127.0.0.1]:{server.port} {_public(key)}\n",
    ):
        known_hosts.write_text(text, encoding="utf-8")
        with pytest.raises((asyncssh.HostKeyNotVerifiable, asyncssh.KeyExchangeFailed)):
            await _connect(tmp_path, "box", config=config)
        assert known_hosts.read_text(encoding="utf-8") == text
    assert server.auth_attempts == before


async def test_a_host_key_alias_covers_every_port_of_the_host(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """The port of a call does not make the host a new one, as with ``ssh -p``."""
    key = _key()
    one, two, other = await start(key), await start(key), await start(_key())
    config = f"Host box\n  HostName 127.0.0.1\n  Port {one.port}\n  HostKeyAlias the-alias\n"
    await _connect(tmp_path, "box", config=config)
    recorded = f"the-alias {_public(key)}\n"
    assert known_hosts.read_text(encoding="utf-8") == recorded
    await _connect(tmp_path, "box", port=two.port, config=config)
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "box", port=other.port, config=config)
    assert known_hosts.read_text(encoding="utf-8") == recorded
    assert other.auth_attempts == 0


async def test_the_user_of_the_call_selects_the_host_key_alias(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """Only the relay sees the option: AsyncSSH does not know that the host is ``box``."""
    key = _key()
    server = await start(key)
    config = (
        f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n  User other\n"
        "Match originalhost box user tester\n  HostKeyAlias the-alias\n"
    )
    await _connect(tmp_path, "box", config=config)
    await _connect(tmp_path, "box", config=config, user="")
    assert known_hosts.read_text(encoding="utf-8").splitlines() == [
        f"the-alias {_public(key)}",
        f"[127.0.0.1]:{server.port} {_public(key)}",
    ]


async def test_an_inventory_entry_does_not_take_the_alias_of_ssh_config(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """The entry replaces the ``ssh_config`` alias of the same name, options included."""
    key = _key()
    server = await start(key)
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"box": {"hostname": "127.0.0.1", "port": server.port}}))
    config = "Host box\n  HostName 192.0.2.1\n  HostKeyAlias the-alias\n"
    await _connect(tmp_path, "box", config=config, inventory=str(inventory))
    recorded = f"[127.0.0.1]:{server.port} {_public(key)}\n"
    assert known_hosts.read_text(encoding="utf-8") == recorded


async def test_two_aliases_of_one_address_are_verified_separately(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """The second alias must not reuse the connection the first one opened."""
    key = _key()
    server = await start(key)
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        "".join(
            f"Host {name}\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias {name}\n"
            for name in ("one", "two")
        ),
        encoding="utf-8",
    )
    known_hosts.write_text(f"one {_public(key)}\ntwo {_public(_key())}\n", encoding="utf-8")
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"), ssh_known_hosts="accept-new", ssh_config=str(cfg)
    )
    pool = SshPool(settings=settings, inventory=Inventory(str(cfg), "").load())
    try:
        await pool.connect("one", user="tester")
        with pytest.raises(asyncssh.HostKeyNotVerifiable):
            await pool.connect("two", user="tester")
    finally:
        await pool.close_all()


async def test_a_jump_host_and_its_target_are_verified_under_their_own_names(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    hop_key, key = _key(), _key()
    hop, target = await start(hop_key), await start(key)
    config = (
        f"Host box\n  HostName 127.0.0.1\n  Port {target.port}\n  HostKeyAlias the-alias\n"
        f"  ProxyJump tester@127.0.0.1:{hop.port}\n"
    )
    hop_line = f"[127.0.0.1]:{hop.port} {_public(hop_key)}\n"
    known_hosts.write_text(hop_line, encoding="utf-8")
    await _connect(tmp_path, "box", config=config)
    recorded = known_hosts.read_text(encoding="utf-8")
    assert recorded == hop_line + f"the-alias {_public(key)}\n"

    before = target.auth_attempts
    known_hosts.write_text(hop_line + f"the-alias {_public(_key())}\n", encoding="utf-8")
    with pytest.raises(asyncssh.HostKeyNotVerifiable, match="with alias the-alias"):
        await _connect(tmp_path, "box", config=config)
    # A jump host must be in the file already.
    known_hosts.write_text(f"the-alias {_public(key)}\n", encoding="utf-8")
    with pytest.raises(asyncssh.HostKeyNotVerifiable, match=r"for host 127\.0\.0\.1$"):
        await _connect(tmp_path, "box", config=config)
    assert target.auth_attempts == before


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ("Host box\n  HostKeyAlias a\n", "a"),
        ('Host box\n\thostkeyalias\t"a"\n', "a"),
        ("Host box\n  HostKeyAlias = a\n", "a"),
        ("Host box\n  HostKeyAlias 'a'\n", "a"),
        ('Host box\n  HostKeyAlias a"b"c\n', "abc"),
        ("Host box\n  HostKeyAlias a # not b\n", "a"),
        ("Host box\n  HostKeyAlias a\n  HostKeyAlias b\n", "a"),
        ("Host box\n  HostKeyAlias none\nHost *\n  HostKeyAlias b\n", ""),
        ("Host box\n  HostKeyAlias a\nHost *\n  HostKeyAlias b\n", "a"),
        ("Host b?x\n  HostKeyAlias a\nHost box\n  HostKeyAlias b\n", "a"),
        ("HostKeyAlias a\nHost box\n  HostKeyAlias b\n", "a"),
        ("Host box\n  User u\nHost other BO*\n  HostKeyAlias a\n", "a"),
        ("Host box\n  User u\nHost\tbo*\n  HostKeyAlias a\n", "a"),
        ('Host box\n  User u\nHost "bo*"\n  HostKeyAlias a\n', "a"),
        ("Host box\n  User u\nHost * # !box\n  HostKeyAlias a\n", "a"),
        ("Host box\n  User u\nHost * !box\n  HostKeyAlias a\n", None),
        ("Host box\n  User u\nHost bo[x]\n  HostKeyAlias a\n", None),
        ("Host box\n  User u\nHost other\n  HostKeyAlias a\n", None),
        ("Host other # box\n  HostKeyAlias a\nHost box\n  User u\n", None),
        ("Host box\n  User u\nHost\tother\n  HostKeyAlias a\n", None),
        ("Host box\n  User u\nMatch host other\n  HostKeyAlias a\n", None),
        ("Host box\n  HostName h\nMatch host h\n  HostKeyAlias a\n", "a"),
        ("Host box\n  User u\nMatch user u\n  HostKeyAlias a\n", "a"),
        ("Host box\n  Tag t\nMatch tagged t\n  HostKeyAlias a\n", "a"),
        ("Match all\n  HostKeyAlias a\nHost box\n  HostKeyAlias b\n", "a"),
        ("Match final\n  HostKeyAlias a\nHost box\n  HostKeyAlias b\n", "a"),
        ("Include {extra}\nHost box\n  HostKeyAlias b\n", "a"),
    ],
)
def test_host_key_alias_is_the_one_asyncssh_would_use(
    tmp_path: Path, config: str, expected: str | None
) -> None:
    cfg, extra = tmp_path / "ssh_config", tmp_path / "extra"
    cfg.write_text(config.replace("{extra}", str(extra)), encoding="utf-8")
    extra.write_text("HostKeyAlias a\n", encoding="utf-8")
    options = asyncssh.SSHClientConnectionOptions(
        config=[str(cfg)], host="box", client_keys=None, final=True
    )
    assert options.host_key_alias == (expected or None)
    assert Inventory(str(cfg), "").load().host_key_alias("box") == expected


def test_host_key_alias_depends_on_the_user_of_the_call(tmp_path: Path) -> None:
    cfg = tmp_path / "ssh_config"
    cfg.write_text("Host box\n  User u\nMatch user u\n  HostKeyAlias a\n", encoding="utf-8")
    inventory = Inventory(str(cfg), "").load()
    assert inventory.host_key_alias("box") == "a"
    assert inventory.host_key_alias("box", "other") is None


@pytest.mark.parametrize("option", ["  HostKeyAlias the-alias\n", ""])
async def test_strict_still_trusts_an_entry_for_the_address(
    tmp_path: Path, known_hosts: Path, start: Start, option: str
) -> None:
    """While the name has no entry. ``accept-new`` records the new name instead."""
    key = _key()
    server = await start(key)
    config = f"Host box\n  HostName localhost\n  Port {server.port}\n{option}"
    line = f"[127.0.0.1]:{server.port} {_public(key)}\n"
    known_hosts.write_text(line, encoding="utf-8")
    await _connect(tmp_path, "box", config=config, mode="strict")
    assert known_hosts.read_text(encoding="utf-8") == line
    await _connect(tmp_path, "box", config=config)
    name = "the-alias" if option else f"[localhost]:{server.port}"
    assert known_hosts.read_text(encoding="utf-8") == f"{line}{name} {_public(key)}\n"


@pytest.mark.parametrize(
    ("mode", "options"),
    [
        ("accept-new", "HostName localhost"),
        ("accept-new", "HostName localhost\n  HostKeyAlias the-alias"),
        ("accept-new", "HostName 127.0.0.1\n  HostKeyAlias the-alias"),
        ("strict", "HostName localhost"),
        ("strict", "HostName 127.0.0.1\n  HostKeyAlias the-alias"),
    ],
)
async def test_an_entry_for_the_address_does_not_decide_about_a_known_name(
    tmp_path: Path, known_hosts: Path, start: Start, mode: str, options: str
) -> None:
    key, old = _key(), _key()
    server = await start(key)
    config = f"Host box\n  Port {server.port}\n  {options}\n"
    name = "the-alias" if "the-alias" in options else f"[localhost]:{server.port}"
    address = f"[127.0.0.1]:{server.port}"
    text = f"{name} {_public(key)}\n{address} {_public(old)}\n"
    known_hosts.write_text(text, encoding="utf-8")
    await _connect(tmp_path, "box", config=config, mode=mode)

    before = server.auth_attempts
    for text in (
        f"{name} {_public(old)}\n{address} {_public(key)}\n",
        f"{name} {_public(key)}\n@revoked {address} {_public(key)}\n",
    ):
        known_hosts.write_text(text, encoding="utf-8")
        with pytest.raises(asyncssh.HostKeyNotVerifiable):
            await _connect(tmp_path, "box", config=config, mode=mode)
        assert known_hosts.read_text(encoding="utf-8") == text
    assert server.auth_attempts == before


async def test_ssh_config_is_read_off_the_event_loop(
    tmp_path: Path, known_hosts: Path, start: Start, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reader opens files and runs ``Match exec`` commands."""
    server = await start(_key())
    threads: list[int] = []

    original = Inventory.alias_options

    def _alias(self: Inventory, *args: Any, **kwargs: Any) -> tuple[str, dict[str, object]]:
        threads.append(threading.get_ident())
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Inventory, "alias_options", _alias)
    config = f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n"
    await _connect(tmp_path, "box", config=config)
    assert threads and threading.get_ident() not in threads


async def test_an_unreadable_host_key_alias_refuses_unless_keys_are_ignored(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    server = await start(_key())
    config = f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias a b\n"
    for mode in ("accept-new", "strict"):
        with pytest.raises(asyncssh.ConfigParseError, match="line 4"):
            await _connect(tmp_path, "box", config=config, mode=mode)
    assert server.auth_attempts == 0
    await _connect(tmp_path, "box", config=config, mode="ignore")


@pytest.mark.parametrize(
    "extra", ["  ConnectTimeout 10s\n", "Host *\n  IdentityFile ~/.ssh/missing\n"]
)
async def test_an_alias_connects_despite_a_line_that_asyncssh_rejects(
    tmp_path: Path, known_hosts: Path, start: Start, extra: str
) -> None:
    """``ssh`` accepts both lines. AsyncSSH refuses to connect if it reads them."""
    server = await start(_key())
    (tmp_path / "id").write_bytes(_key().export_private_key())
    (tmp_path / "id").chmod(0o600)
    config = (
        f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n"
        f"  IdentityFile {tmp_path / 'id'}\n  HostKeyAlias the-alias\n{extra}"
    )
    await _connect(tmp_path, "box", config=config)
    assert known_hosts.read_text(encoding="utf-8").startswith("the-alias ")


def test_an_unset_port_is_not_port_22_for_the_connection_cache() -> None:
    assert _conn_key("h", "u", None) != _conn_key("h", "u", 22)


# --- what counts as an entry ----------------------------------------------------


async def test_a_revocation_alone_does_not_make_a_host_known(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    revoked = _key()
    server = await start(revoked)
    line = f"@revoked [127.0.0.1]:{server.port} {_public(revoked)}\n"
    known_hosts.write_text(line, encoding="utf-8")
    with pytest.raises(asyncssh.HostKeyNotVerifiable, match="revoked"):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8") == line
    assert server.auth_attempts == 0

    await server.stop()
    other = _key()
    server = await start(other, port=server.port)
    await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8") == (
        f"{line}[127.0.0.1]:{server.port} {_public(other)}\n"
    )


async def test_revoking_for_every_host_still_allows_a_new_one(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    known_hosts.write_text(f"@revoked * {_public(_key())}\n", encoding="utf-8")
    server = await start(_key())
    await _connect(tmp_path, "127.0.0.1", server.port)
    assert len(known_hosts.read_text(encoding="utf-8").splitlines()) == 2


async def test_hosts_that_share_a_key_are_each_recorded_and_verified(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    shared = _key()
    one, two = await start(shared), await start(shared)
    for server in (one, two):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8").splitlines() == [
        f"[127.0.0.1]:{one.port} {_public(shared)}",
        f"[127.0.0.1]:{two.port} {_public(shared)}",
    ]
    await two.stop()
    await start(_key(), port=two.port)
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "127.0.0.1", two.port)


async def test_hashed_entry_is_matched(tmp_path: Path, known_hosts: Path, start: Start) -> None:
    key = _key()
    server = await start(key)
    salt = b"0123456789abcdefghij"
    digest = hmac.new(salt, f"[127.0.0.1]:{server.port}".encode(), hashlib.sha1).digest()
    hashed = f"|1|{base64.b64encode(salt).decode()}|{base64.b64encode(digest).decode()}"
    line = f"{hashed} {_public(key)}\n"
    known_hosts.write_text(line, encoding="utf-8")
    await _connect(tmp_path, "127.0.0.1", server.port)

    await server.stop()
    await start(_key(), port=server.port)
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8") == line


@pytest.mark.parametrize("name", ["[the-alias]:{port}", "the-alias", "@cert-authority the-alias"])
async def test_damaged_entry_for_the_verified_name_refuses(
    tmp_path: Path, known_hosts: Path, start: Start, name: str
) -> None:
    server = await start(_key())
    line = f"{name.format(port=server.port)} ssh-ed25519 !!!not-base64!!!\n"
    known_hosts.write_text(line, encoding="utf-8")
    config = f"Host bo*\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias the-alias\n"
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "box", config=config)
    assert known_hosts.read_text(encoding="utf-8") == line
    assert server.auth_attempts == 0


async def test_a_file_that_cannot_be_read_refuses_the_connection(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """Only a missing file is an empty one."""
    server = await start(_key())
    known_hosts.mkdir()  # fails to open for every user, root included
    with pytest.raises(IsADirectoryError):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert server.auth_attempts == 0


@pytest.mark.parametrize("content", [b"oneword\n", b"\xff\xfe garbage\n"])
async def test_unparsable_file_refuses_the_connection(
    tmp_path: Path, known_hosts: Path, start: Start, content: bytes
) -> None:
    server = await start(_key())
    known_hosts.write_bytes(content)
    with pytest.raises(ValueError):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_bytes() == content
    assert server.auth_attempts == 0


async def test_an_old_entry_for_the_address_does_not_block_a_new_name(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """The entry's key type must not limit what the new host may present."""
    old = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    key = _key()
    server = await start(key)
    line = f"[127.0.0.1]:{server.port} {_public(old)}\n"
    known_hosts.write_text(line, encoding="utf-8")
    config = f"Host bo*\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias fresh\n"
    await _connect(tmp_path, "box", config=config)
    assert known_hosts.read_text(encoding="utf-8") == f"{line}fresh {_public(key)}\n"


async def test_a_revocation_for_the_address_still_refuses_a_new_name(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    key = _key()
    server = await start(key)
    known_hosts.write_text(f"@revoked [127.0.0.1]:{server.port} {_public(key)}\n", encoding="utf-8")
    config = f"Host bo*\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias fresh\n"
    with pytest.raises(asyncssh.HostKeyNotVerifiable, match="revoked"):
        await _connect(tmp_path, "box", config=config)


@pytest.mark.parametrize("mode", ["accept-new", "strict"])
@pytest.mark.parametrize("name", ["the-alias", "localhost", "127.0.0.1"])
async def test_a_revocation_without_a_port_counts_on_every_port(
    tmp_path: Path, known_hosts: Path, start: Start, mode: str, name: str
) -> None:
    """AsyncSSH does not read such a line once a key is listed for the port."""
    key = _key()
    server = await start(key)
    config = f"Host box\n  HostName localhost\n  Port {server.port}\n  HostKeyAlias the-alias\n"
    listed = "".join(f"[{h}]:{server.port} {_public(key)}\n" for h in ("localhost", "127.0.0.1"))
    known_hosts.write_text(listed, encoding="utf-8")
    await _connect(tmp_path, "box", config=config, mode=mode)

    before = server.auth_attempts
    known_hosts.write_text(f"{listed}@revoked {name} {_public(key)}\n", encoding="utf-8")
    with pytest.raises(asyncssh.HostKeyNotVerifiable, match="revoked"):
        await _connect(tmp_path, "box", config=config, mode=mode)
    assert server.auth_attempts == before


@pytest.mark.parametrize("alias", ['"the alias"', "a,b", "a*", "a/b", '"#a"', "@a", '"|1|a|b"'])
async def test_an_alias_that_no_line_can_hold_is_recorded_under_the_dialled_name(
    tmp_path: Path, known_hosts: Path, start: Start, alias: str
) -> None:
    """Otherwise the host stays new, or the line covers other hosts or breaks the file."""
    key = _key()
    server = await start(key)
    config = f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias {alias}\n"
    line = f"[127.0.0.1]:{server.port} {_public(key)}\n"
    for _ in range(2):
        await _connect(tmp_path, "box", config=config)
        assert known_hosts.read_text(encoding="utf-8") == line

    await server.stop()
    changed = await start(_key(), port=server.port)
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "box", config=config)
    assert known_hosts.read_text(encoding="utf-8") == line
    assert changed.auth_attempts == 0


# --- host certificates ----------------------------------------------------------


def _certificate(ca: Any, key: Any) -> Any:
    return ca.generate_host_certificate(key, "host", principals=["127.0.0.1"])


async def test_certificate_from_an_unknown_ca_records_the_plain_key(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    ca, key = _key(), _key()
    server = await start(key, cert=_certificate(ca, key))
    await _connect(tmp_path, "127.0.0.1", server.port)
    recorded = f"[127.0.0.1]:{server.port} {_public(key)}\n"
    assert known_hosts.read_text(encoding="utf-8") == recorded
    await _connect(tmp_path, "127.0.0.1", server.port)  # known: verified by the plain key

    await server.stop()
    other = _key()
    changed = await start(other, port=server.port, cert=_certificate(ca, other))
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8") == recorded
    assert changed.auth_attempts == 0


async def test_certificate_authority_entry_verifies_and_refuses_a_foreign_key(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    ca, key = _key(), _key()
    server = await start(key, cert=_certificate(ca, key))
    line = f"@cert-authority [127.0.0.1]:{server.port} {_public(ca)}\n"
    known_hosts.write_text(line, encoding="utf-8")
    await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8") == line

    await server.stop()
    plain = await start(_key(), port=server.port)
    # Only certificate algorithms are offered for a host known by its CA.
    with pytest.raises(asyncssh.KeyExchangeFailed):
        await _connect(tmp_path, "127.0.0.1", server.port)
    await plain.stop()
    foreign_key = _key()
    foreign = await start(foreign_key, port=server.port, cert=_certificate(_key(), foreign_key))
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8") == line
    assert plain.auth_attempts == foreign.auth_attempts == 0


@pytest.mark.parametrize("mode", ["accept-new", "strict"])
async def test_a_host_certificate_must_name_the_alias(
    tmp_path: Path, known_hosts: Path, start: Start, mode: str
) -> None:
    ca, key = _key(), _key()
    known_hosts.write_text(f"@cert-authority * {_public(ca)}\n", encoding="utf-8")
    for principal in ("the-alias", "127.0.0.1"):
        cert = ca.generate_host_certificate(key, "host", principals=[principal])
        server = await start(key, cert=cert)
        config = f"Host box\n  HostName 127.0.0.1\n  Port {server.port}\n  HostKeyAlias the-alias\n"
        if principal == "the-alias":
            await _connect(tmp_path, "box", config=config, mode=mode)
        else:
            with pytest.raises(asyncssh.HostKeyNotVerifiable, match="principal mismatch"):
                await _connect(tmp_path, "box", config=config, mode=mode)


async def test_both_certificate_attempts_share_one_connect_timeout(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """Each attempt alone fits the timeout; the two together do not."""
    ca, key = _key(), _key()
    server = await start(key, cert=_certificate(ca, key))
    pumps: set[asyncio.Task[None]] = set()

    async def _pipe(reader: Any, writer: Any, delay: float) -> None:
        await asyncio.sleep(delay)  # the latency under test, not a synchronisation
        try:
            with contextlib.suppress(OSError):
                while data := await reader.read(65536):
                    writer.write(data)
        finally:
            writer.close()

    async def _slow(reader: Any, writer: Any) -> None:
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", server.port)
        pumps.add(asyncio.create_task(_pipe(reader, up_writer, 0.0)))
        pumps.add(asyncio.create_task(_pipe(up_reader, writer, 0.7)))

    proxy = await asyncio.start_server(_slow, "127.0.0.1", 0)
    port = proxy.sockets[0].getsockname()[1]
    try:
        with pytest.raises(TimeoutError):
            await _connect(tmp_path, "127.0.0.1", port, timeout=1)
        assert not known_hosts.exists()
    finally:
        proxy.close()
        for task in pumps:
            task.cancel()
        await asyncio.gather(*pumps, return_exceptions=True)


async def test_the_connect_timeout_does_not_cover_commands_in_ssh_config(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    """AsyncSSH runs ``Match exec`` before its own timeout starts, for each attempt."""
    ca, key = _key(), _key()
    server = await start(key, cert=_certificate(ca, key))
    config = f'Match exec "sleep 1.1"\n  Port {server.port}\n'
    await _connect(tmp_path, "127.0.0.1", config=config, timeout=1)
    recorded = f"[127.0.0.1]:{server.port} {_public(key)}\n"
    assert known_hosts.read_text(encoding="utf-8") == recorded


def _sha1_certificate(ca: Any, key: Any) -> Any:
    """A certificate whose CA signature algorithm AsyncSSH does not allow."""
    return ca.generate_host_certificate(key, "host", principals=["127.0.0.1"], sig_alg="ssh-rsa")


async def test_certificate_with_a_refused_ca_algorithm_records_the_plain_key(
    tmp_path: Path, known_hosts: Path, start: Start
) -> None:
    ca, key = asyncssh.generate_private_key("ssh-rsa", key_size=2048), _key()
    server = await start(key, cert=_sha1_certificate(ca, key))
    await _connect(tmp_path, "127.0.0.1", server.port)
    recorded = f"[127.0.0.1]:{server.port} {_public(key)}\n"
    assert known_hosts.read_text(encoding="utf-8") == recorded

    await server.stop()
    other = _key()
    changed = await start(other, port=server.port, cert=_sha1_certificate(ca, other))
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "127.0.0.1", server.port)
    assert known_hosts.read_text(encoding="utf-8") == recorded
    assert changed.auth_attempts == 0


@pytest.mark.parametrize("name", ["localhost", "the-alias"])
@pytest.mark.parametrize("revoked", ["ca", "key"])
async def test_refused_ca_algorithm_does_not_get_past_a_revocation(
    tmp_path: Path, known_hosts: Path, start: Start, revoked: str, name: str
) -> None:
    ca, key = asyncssh.generate_private_key("ssh-rsa", key_size=2048), _key()
    server = await start(key, cert=_sha1_certificate(ca, key))
    config = f"Host box\n  HostName localhost\n  Port {server.port}\n  HostKeyAlias the-alias\n"
    line = f"@revoked [{name}]:{server.port} {_public(ca if revoked == 'ca' else key)}\n"
    known_hosts.write_text(line, encoding="utf-8")
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await _connect(tmp_path, "box", config=config)
    assert known_hosts.read_text(encoding="utf-8") == line
    assert server.auth_attempts == 0


async def test_cancelling_while_the_key_is_recorded_closes_the_connection(
    tmp_path: Path, known_hosts: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recording = asyncio.Event()
    closed = asyncio.Event()

    class _Watched(asyncssh.SSHServer):
        def begin_auth(self, username: str) -> bool:
            return False

        def connection_lost(self, exc: Exception | None) -> None:
            closed.set()

    async def _stuck(*_args: object) -> None:
        recording.set()
        await asyncio.Event().wait()

    server = await asyncssh.create_server(_Watched, "127.0.0.1", 0, server_host_keys=[_key()])
    port = server.sockets[0].getsockname()[1]
    settings = Settings(
        audit_path=str(tmp_path / "a.jsonl"),
        ssh_known_hosts="accept-new",
        ssh_keepalive=0,
        ssh_config=str(tmp_path / "none"),
    )
    pool = SshPool(settings=settings, inventory=Inventory(settings.ssh_config, "").load())
    monkeypatch.setattr(pool, "_persist_host_key", _stuck)
    try:
        task = asyncio.create_task(pool.connect("127.0.0.1", user="tester", port=port))
        await asyncio.wait_for(recording.wait(), 3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.wait_for(closed.wait(), 3)
    finally:
        await pool.close_all()
        server.close()


@pytest.mark.parametrize("source", ["inventory", "ssh_config"])
async def test_user_prefix_reaches_only_the_verified_alias(
    tmp_path: Path, known_hosts: Path, start: Start, source: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _key()
    server = await start(key)
    real = asyncssh.connect

    async def loopback(host: str, **kwargs: Any) -> Any:
        assert (host, kwargs["port"], kwargs["username"]) == ("127.0.0.1", server.port, "tester")
        return await real(host, **kwargs)

    monkeypatch.setattr(asyncssh, "connect", loopback)
    cfg = 'Host "box"\n HostName\t"127.0.0.1"\n User "other"\n'
    cfg += f'Host bo*\n Port\t"{server.port}"\n'
    cfg += 'Match originalhost box user tester\n HostKeyAlias "the-alias"\n'
    inventory, mode, name = "", "strict", "the-alias"
    if source == "inventory":
        db = tmp_path / "hosts.json"
        db.write_text(
            json.dumps(
                {"box": {"hostname": "127.0.0.1", "port": server.port, "known_hosts": "strict"}}
            )
        )
        inventory, mode, name = str(db), "ignore", f"[127.0.0.1]:{server.port}"

    async def dial() -> None:
        await _connect(tmp_path, "tester@box", config=cfg, inventory=inventory, mode=mode, user="")

    wrong = f"{name} {_public(_key())}\n"
    known_hosts.write_text(wrong)
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        await dial()
    assert server.auth_attempts == 0
    assert known_hosts.read_text() == wrong
    known_hosts.write_text(f"{name} {_public(key)}\n")
    await dial()
    assert server.auth_attempts == 1
