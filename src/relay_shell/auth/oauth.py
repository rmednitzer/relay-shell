"""File-backed OAuth 2.1 authorization-server provider.

The provider supports dynamic registration with optional single-client
lockdown and operator approval. Offline imports always need approval
(see :mod:`relay_shell.auth.admin`). The SDK checks PKCE. The provider
binds short-lived codes to the selected callback and rotates refresh
tokens within a grant family. State lives under ``auth_state_dir``.

This is optional and only constructed for the HTTP transport when
``RELAY_SHELL_AUTH_ENABLED=true``. Errors here must surface as auth failures, never
as a crashed transport, so reconstruction is defensive.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import json
import logging
import math
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl, AnyUrl

from relay_shell.config import _is_loopback
from relay_shell.util import sha256_hex

from .resource import StoreUnreadableError, normalize_resource

__all__ = [
    "FileOAuthProvider",
    "StoreUnreadableError",
    "build_auth_settings",
    "make_oauth_provider",
]

_log = logging.getLogger("relay_shell.auth")
_SCOPES = ["mcp:tools"]
_REFRESH_PREFIX = "refresh:"
# Token and code stores use SHA-256 keys. This does not cover the separate
# registration store, which can contain client secrets. Protect all backups.
_HASH_PREFIX = "sha256:"
# What `secrets.token_urlsafe` can produce. A presented secret outside this set is
# never looked up: it could otherwise be a *stored key* (`sha256:<hex>`,
# `refresh:...`) replayed as if it were the secret.
# `\Z`, not `$`: `$` also matches before a trailing newline, so `"token\n"` would pass.
_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{1,512}\Z")
# A rotation leaves a digest, never the secret. Preserve evidence until
# every descendant expires. An older client-wide ledger has no finer
# attribution, so those grants share one legacy family per client.
_SPENT_PREFIX = _HASH_PREFIX + "spent:"
_LEGACY_FAMILY = "legacy"
_REUSE_GRACE_SECONDS = 10
_MAX_FAMILY_ROTATIONS = 4096
_MAX_PENDING = 128
_PENDING_TTL = 24 * 60 * 60
_PENDING_SINCE = "_relay_pending_since"  # private store metadata, never sent to the SDK


def _family(record: dict[str, Any]) -> str | None:
    name = record.get("family_id", _LEGACY_FAMILY)
    if isinstance(name, str) and (name == _LEGACY_FAMILY or re.fullmatch("[a-f0-9]{32}", name)):
        return name
    return None


def _belongs_to_family(record: Any, client_id: str, family: str) -> bool:
    return (
        isinstance(record, dict)
        and record.get("client_id") == client_id
        and _family(record) == family
    )


def _hashed(secret: str) -> str:
    return _HASH_PREFIX + sha256_hex(secret)


def _is_hashed_key(key: str) -> bool:
    return key.startswith((_HASH_PREFIX, _REFRESH_PREFIX + _HASH_PREFIX))


def _purge_expired(records: dict[str, Any], now: int) -> dict[str, Any]:
    """Drop records whose ``expires_at`` has passed (they are otherwise only
    removed when presented, so unused ones would accumulate forever)."""

    def _live(rec: Any) -> bool:
        try:
            return isinstance(rec, dict) and int(rec.get("expires_at", 0)) >= now
        except (TypeError, ValueError):
            return False

    return {k: v for k, v in records.items() if _live(v)}


def _now() -> int:
    return int(time.time())


_DIR_MODE = 0o700
_FILE_MODE = 0o600


def _permitted_callback(uri: AnyUrl) -> bool:
    # RFC 6749 §3.1.2 and RFC 9207. Only the server can supply the issuer,
    # including on an error redirect. Check decoded names and old registrations too.
    if uri.fragment is not None or any(key == "iss" for key, _ in uri.query_params()):
        return False
    if uri.scheme != "http":
        return True
    return (
        _is_loopback(uri.host or "")
        and uri.port != 0
        and uri.username is None
        and uri.password is None
    )


def _callback(client: OAuthClientInformationFull, requested: AnyUrl | None) -> AnyUrl:
    # RFC 8252 §7.3: allow a native client to choose a local port.
    # No DNS, no host substitution (even between loopback addresses),
    # and no change to the path or query. The SDK has parsed both URLs.
    if requested is not None and requested.scheme == "http" and _permitted_callback(requested):
        for uri in client.redirect_uris or ():
            if (
                uri.scheme == "http"
                and _permitted_callback(uri)
                and uri.host != "localhost"
                and uri.host == requested.host
                and uri.path == requested.path
                and uri.query == requested.query
            ):
                return requested
    # Keep SDK matching for all other cases, including omitted URIs.
    selected = OAuthClientInformationFull.validate_redirect_uri(client, requested)
    if not _permitted_callback(selected):
        raise InvalidRedirectUriError("Invalid callback URI")
    return selected


class _RegisteredClient(OAuthClientInformationFull):
    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        # The SDK uses this for error redirects as well as successful requests.
        return _callback(self, redirect_uri)


def _pending_expired(client: Any, approval: Any, now: int) -> bool:
    if not isinstance(client, dict) or _PENDING_SINCE not in client:
        return False
    if not isinstance(approval, dict) or type(approval.get("approved")) is not bool:
        raise StoreUnreadableError("missing or invalid client approval")
    if approval["approved"]:
        return False
    since = client[_PENDING_SINCE]
    if type(since) is not int or not 0 <= since <= now:
        raise StoreUnreadableError("invalid pending registration time or clock")
    return now - since >= _PENDING_TTL


def _state_path(value: str) -> Path:
    try:
        path = Path(value).expanduser()
    except RuntimeError:
        raise StoreUnreadableError("Cannot expand OAuth state directory") from None
    # A POSIX path beginning with exactly two slashes has a distinct anchor.
    # Neither a root nor a bare home shortcut is a dedicated state directory.
    if (
        not value.strip()
        or "\0" in value
        or not path.name
        or ".." in path.parts
        or (value.startswith("~") and len(Path(value).parts) == 1)
    ):
        raise StoreUnreadableError("Expected a dedicated OAuth state directory")
    return path


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _finite(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite number")
    return number


def _timestamp(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _valid_record(file: str, key: str, record: Any) -> bool:
    if not key or not isinstance(record, dict):
        return False
    if file == "approvals.json":
        return type(record.get("approved")) is bool
    if file == "clients.json":
        return OAuthClientInformationFull.model_validate(record).client_id == key
    owner = record.get("client_id")
    if not isinstance(owner, str) or not owner or not _timestamp(record.get("expires_at")):
        return False
    if file == "tokens.json" and _family(record) is None:
        return False
    if file == "tokens.json" and key.startswith(_SPENT_PREFIX):
        return (
            _timestamp(record.get("spent_at"))
            and re.fullmatch("[a-f0-9]{64}", key.removeprefix(_SPENT_PREFIX)) is not None
        )
    raw = key.removeprefix(_REFRESH_PREFIX) if file == "tokens.json" else key
    if raw.startswith(_HASH_PREFIX):
        if not re.fullmatch("[a-f0-9]{64}", raw.removeprefix(_HASH_PREFIX)):
            return False
    elif not _SECRET_RE.fullmatch(raw):
        return False
    scopes = record.get("scopes")
    if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
        return False
    if file == "codes.json":
        return (
            isinstance(record.get("redirect_uri"), str)
            and isinstance(record.get("code_challenge", ""), str)
            and type(record.get("redirect_uri_provided_explicitly", True)) is bool
        )
    return True


class _Store:
    """One private JSON file. Missing is empty. Unreadable state is never empty."""

    _FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def __init__(self, path: Path) -> None:
        self._path = path
        self._seen = False
        with self._directory(create=True) as fd:
            info = os.fstat(fd)
            if info.st_mode & 0o077:
                with contextlib.suppress(OSError):
                    os.fchmod(fd, _DIR_MODE)
                if os.fstat(fd).st_mode & 0o077:
                    raise PermissionError("OAuth state dir is group/other-accessible")
            self._identity = info.st_dev, info.st_ino

    @contextlib.contextmanager
    def _directory(self, *, create: bool = False) -> Iterator[int]:
        # Walk from a pinned directory. Never create or chmod through a link,
        # including a link above the state directory.
        parent = self._path.parent.absolute()
        try:
            fd = os.open(parent.anchor, self._FLAGS)
        except OSError:
            raise StoreUnreadableError("OAuth state directory unavailable") from None
        try:
            for part in parent.parts[1:]:
                try:
                    child = os.open(part, self._FLAGS, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, _DIR_MODE, dir_fd=fd)
                    child = os.open(part, self._FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            if not create and (
                (info.st_dev, info.st_ino) != self._identity or info.st_mode & 0o077
            ):
                raise StoreUnreadableError("OAuth state directory changed")
            yield fd
        except OSError as exc:
            if isinstance(exc, PermissionError) and create:
                raise
            raise StoreUnreadableError("OAuth state directory unavailable or linked") from None
        finally:
            os.close(fd)

    def registration_lock(self) -> contextlib.ExitStack:
        """One short, nonblocking local lock for the server and admin CLI."""
        # Keep the directory open until release. An ExitStack also preserves
        # the frozen SDK exceptions raised on an ordinary OAuth refusal.
        with contextlib.ExitStack() as lock:
            with self._directory() as directory:
                owned = os.dup(directory)
            lock.callback(os.close, owned)
            try:
                fcntl.flock(owned, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise StoreUnreadableError("OAuth state busy or unavailable") from None
            return lock.pop_all()

    def _check_leaf(self, directory: int) -> bool:
        try:
            info = os.stat(self._path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            if self._seen:
                raise StoreUnreadableError(f"{self._path.name} disappeared") from None
            return False
        self._seen = True
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise StoreUnreadableError(f"{self._path.name} is linked or not a regular file")
        return True

    def exists(self) -> bool:
        with self._directory() as fd:
            return self._check_leaf(fd)

    def load(self) -> dict[str, Any]:
        with self._directory() as directory:
            if not self._check_leaf(directory):
                return {}
            try:
                fd = os.open(
                    self._path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
                )
                with os.fdopen(fd, "r", encoding="utf-8") as fh:
                    info = os.fstat(fh.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("unsafe entry")
                    data: Any = json.load(
                        fh,
                        object_pairs_hook=_unique_pairs,
                        parse_constant=_finite,
                        parse_float=_finite,
                    )
                if isinstance(data, dict) and all(
                    _valid_record(self._path.name, k, v) for k, v in data.items()
                ):
                    return data
            except (OSError, ValueError, RecursionError, OverflowError):
                pass
            # A decoder or SDK error can include the credential it parsed.
            raise StoreUnreadableError(f"{self._path.name} is unreadable")

    def save(self, data: dict[str, Any]) -> None:
        with self._directory() as directory:
            self._check_leaf(directory)
            name = self._path.name
            tmp = f".{name}.{secrets.token_hex(16)}.tmp"
            try:
                payload = json.dumps(data, indent=2, allow_nan=False)
                fd = os.open(
                    tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, _FILE_MODE, dir_fd=directory
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        if os.geteuid() == 0:
                            # A root CLI must retain the service account's ownership.
                            info = os.fstat(directory)
                            os.fchown(fd, info.st_uid, info.st_gid)
                        fh.write(payload)
                        fh.flush()
                        os.fsync(fd)
                    os.replace(tmp, name, src_dir_fd=directory, dst_dir_fd=directory)
                    self._seen = True
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp, dir_fd=directory)
                    raise
            except (OSError, ValueError, RecursionError):
                raise StoreUnreadableError(f"{name} could not be saved") from None


class FileOAuthProvider(OAuthAuthorizationServerProvider):  # type: ignore[type-arg]
    """OAuth 2.1 AS provider with file-backed state."""

    def __init__(
        self,
        state_dir: str,
        *,
        single_client: bool,
        access_ttl: int,
        refresh_ttl: int,
        code_ttl: int,
        resource_url: str = "https://localhost:8080",
        require_approval: bool = True,
        bind_http_sessions: bool = False,
    ) -> None:
        self._resource = normalize_resource(resource_url)
        base = _state_path(state_dir)
        self._require_approval = require_approval
        self._bind_http_sessions = bind_http_sessions
        self._approvals = _Store(base / "approvals.json")
        self._clients = _Store(base / "clients.json")
        self._codes = _Store(base / "codes.json")
        self._tokens = _Store(base / "tokens.json")
        self._single_client = single_client
        self._access_ttl = access_ttl
        self._refresh_ttl = refresh_ttl
        self._code_ttl = code_ttl
        self._limit_pending = require_approval and not single_client
        # Check all inputs before migration can replace any one of them.
        with self._clients.registration_lock():
            for store in (self._clients, self._approvals, self._codes, self._tokens):
                store.load()
            self._migrate_secret_storage()
            self._migrate_legacy_approvals()
            if self._limit_pending:
                self._date_existing_pending()
        # Serialize requests locally before acquiring the directory lock.
        # The worker holds the latter until it finishes, even on cancellation.
        self._lock = asyncio.Lock()

    def _migrate_secret_storage(self) -> None:
        """Migrate raw tokens and codes to hashed keys, leaving client records alone.

        Records written before secrets were hashed are keyed by the raw token / code
        (refresh tokens as ``refresh:<raw>``) and repeat it in a ``token`` / ``code``
        field. Re-key them by hash and drop the field; entries already hashed are left
        alone. Expired records are dropped on the way.
        """
        now = _now()
        for store, field_name in ((self._tokens, "token"), (self._codes, "code")):
            data = store.load()
            legacy = [k for k in data if not _is_hashed_key(k)]
            if not legacy:
                continue
            migrated: dict[str, Any] = {k: v for k, v in data.items() if _is_hashed_key(k)}
            for key, rec in data.items():
                if _is_hashed_key(key) or not isinstance(rec, dict):
                    continue
                rec = {k: v for k, v in rec.items() if k != field_name}
                if key.startswith(_REFRESH_PREFIX):
                    migrated[_REFRESH_PREFIX + _hashed(key[len(_REFRESH_PREFIX) :])] = rec
                else:
                    migrated[_hashed(key)] = rec
            store.save(_purge_expired(migrated, now))

    # --- operator approval ---
    def _migrate_legacy_approvals(self) -> None:
        """Clients registered before approvals existed stay approved.

        Carry over the store only if it has no approvals file, no pending
        timestamp and no imported HTTPS ID. A fresh install writes nothing
        here. New dynamic registrations follow the configured gate.
        """
        if self._approvals.exists():
            return
        legacy = self._clients.load()
        # A marked client proves this is not a pre-approval store. Restore the
        # missing approvals instead of promoting a pending client on restart.
        if any(
            cid.startswith("https://") or _PENDING_SINCE in client for cid, client in legacy.items()
        ):
            return
        if legacy:
            self._approvals.save({cid: {"approved": True, "legacy": True} for cid in legacy})

    def _is_approved(self, client_id: str) -> bool:
        # HTTPS IDs are reserved for operator imports. Neither a missing file
        # nor disabling the DCR gate can approve an imported client.
        if not self._require_approval and not client_id.startswith("https://"):
            return True
        try:
            rec = self._approvals.load().get(client_id)
        except StoreUnreadableError:
            return False  # fail closed
        return isinstance(rec, dict) and rec.get("approved") is True

    # --- clients ---
    def _registration_state(self) -> tuple[dict[str, Any], dict[str, Any], set[str]]:
        clients = self._clients.load()
        approvals = self._approvals.load()
        pending = set()
        for cid, client in clients.items():
            status = approvals.get(cid)
            if not isinstance(client, dict) or client.get("client_id") != cid:
                raise StoreUnreadableError("invalid client record")
            if not isinstance(status, dict) or type(status.get("approved")) is not bool:
                raise StoreUnreadableError("missing or invalid client approval")
            if not status["approved"]:
                pending.add(cid)
        return clients, approvals, pending

    def _date_existing_pending(self) -> None:
        """Use the SDK issue time, or one grace period if the old record lacks it."""
        try:
            clients, _, pending = self._registration_state()
        except StoreUnreadableError:
            return  # Registration stays closed until the operator repairs the stores.
        undated = [cid for cid in pending if _PENDING_SINCE not in clients[cid]]
        if undated:
            now = _now()
            for cid in undated:
                issued = clients[cid].get("client_id_issued_at")
                clients[cid][_PENDING_SINCE] = (
                    issued if type(issued) is int and 0 < issued <= now else now
                )
            self._clients.save(clients)

    def _live_grant_clients(self, now: int) -> set[str]:
        live = set()
        for store in (self._codes, self._tokens):
            for record in store.load().values():
                if (
                    not isinstance(record, dict)
                    or not isinstance(record.get("client_id"), str)
                    or type(record.get("expires_at")) is not int
                ):
                    raise StoreUnreadableError("invalid grant record")
                # The provider accepts a grant through its expiry second.
                if record["expires_at"] >= now:
                    live.add(record["client_id"])
        return live

    def _register_pending(self, cid: str, incoming: dict[str, Any]) -> None:
        """Under both locks. Expiry never modifies a code or token."""
        clients, approvals, pending = self._registration_state()
        now = _now()
        if any(_PENDING_SINCE not in clients[k] for k in pending):
            raise StoreUnreadableError("restart after repairing undated pending clients")
        expired = {k for k in pending if _pending_expired(clients[k], approvals[k], now)}
        if cid in expired:
            raise RegistrationError("invalid_client_metadata", "Registration expired.")
        if expired:
            removable = expired - self._live_grant_clients(now)
            if removable:
                # A crash can leave unused pending flags, never resurrect an expired client.
                for key in removable:
                    del clients[key]
                self._clients.save(clients)
                pending -= removable
        # Drop orphaned pending flags left by an interrupted insert or expiry.
        current = {
            k: v
            for k, v in approvals.items()
            if k in clients or not isinstance(v, dict) or v.get("approved") is not False
        }
        if cid not in clients:
            if len(pending) >= _MAX_PENDING:
                raise RegistrationError(
                    "invalid_client_metadata", "Too many pending registrations."
                )
            current[cid] = {"approved": False}
            incoming[_PENDING_SINCE] = now
        elif _PENDING_SINCE in clients[cid]:
            # Ordinary metadata updates keep their original deadline.
            incoming[_PENDING_SINCE] = clients[cid][_PENDING_SINCE]
        if current != approvals:
            self._approvals.save(current)
        if clients.get(cid) != incoming:
            clients[cid] = incoming
            self._clients.save(clients)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        async with self._lock:
            try:
                return await asyncio.to_thread(self._get_client, client_id)
            except StoreUnreadableError:
                return None

    def _get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._clients.registration_lock():
            data = self._clients.load().get(client_id)
            if not isinstance(data, dict) or not data:
                return None
            try:
                if _PENDING_SINCE in data:
                    if self._limit_pending:
                        now = _now()
                        approval = self._approvals.load().get(client_id)
                        expired = _pending_expired(data, approval, now)
                        if expired and client_id not in self._live_grant_clients(now):
                            return None
                    data.pop(_PENDING_SINCE)
                return _RegisteredClient.model_validate(data)
            except Exception:  # noqa: BLE001
                return None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        cid = client_info.client_id or ""
        if not cid:
            raise ValueError("client_id is required")
        if cid.startswith("https://"):
            raise RegistrationError("invalid_client_metadata", "Reserved client identifier.")
        if any(not _permitted_callback(uri) for uri in client_info.redirect_uris or ()):
            raise RegistrationError(
                "invalid_redirect_uri",
                "Callbacks must omit fragments and iss and use loopback for HTTP",
            )
        async with self._lock:
            try:
                await asyncio.to_thread(
                    self._register, cid, json.loads(client_info.model_dump_json())
                )
            except (StoreUnreadableError, OSError):
                raise RegistrationError(
                    "invalid_client_metadata",
                    "OAuth state is busy, unreadable or unwritable. Check it before retrying.",
                ) from None

    def _register(self, cid: str, incoming: dict[str, Any]) -> None:
        with self._clients.registration_lock():
            incoming.pop(_PENDING_SINCE, None)
            if self._limit_pending:
                self._register_pending(cid, incoming)
                return
            clients = self._clients.load()
            approvals = self._approvals.load()
            if isinstance(clients.get(cid), dict) and _PENDING_SINCE in clients[cid]:
                incoming[_PENDING_SINCE] = clients[cid][_PENDING_SINCE]
            # Single-client lockdown freezes registration once the first client
            # exists. Refusing only a *new* client_id would let an attacker who
            # learned the existing one re-register it and overwrite its
            # `redirect_uri`, steering the next authorization code to an attacker
            # URL (AUTH-2). So anything that would create or *modify* a client is
            # refused; a byte-identical re-registration stays a no-op (the SDK
            # handler always mints a new client_id, so over HTTP a repeat
            # registration is a new client and is refused).
            if self._single_client and clients and clients.get(cid) != incoming:
                raise RegistrationError(
                    "invalid_client_metadata",
                    "Dynamic client registration is closed (single-client lockdown).",
                )
            is_new = cid not in clients
            if is_new:
                # A new client is usable only after the operator approves it (when
                # the gate is on); an identical re-registration keeps its status.
                # Record the approval state BEFORE the client: a crash between the
                # two writes must leave an unused approval, never a client with no
                # approvals.json (which the legacy migration would auto-approve).
                approvals[cid] = {"approved": not self._require_approval}
                self._approvals.save(approvals)
            clients[cid] = incoming
            self._clients.save(clients)

    # --- authorization codes ---
    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        try:
            resource = self._checked_resource(
                self._resource if params.resource is None else params.resource
            )
        except (ValueError, TokenError) as exc:
            raise AuthorizeError(
                error="invalid_target", error_description="Resource is not this server"
            ) from exc
        async with self._lock:
            try:
                return await asyncio.to_thread(self._authorize, client, params, resource)
            except StoreUnreadableError:
                raise AuthorizeError(
                    error="temporarily_unavailable", error_description="OAuth state unavailable"
                ) from None

    def _authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams, resource: str
    ) -> str:
        with self._clients.registration_lock():
            # A rejection or update may have completed since the SDK read the client.
            stored = self._clients.load().get(client.client_id or "")
            if stored is None or (
                OAuthClientInformationFull.model_validate(
                    {k: v for k, v in stored.items() if k != _PENDING_SINCE}
                ).model_dump()
                != client.model_dump()
            ):
                raise AuthorizeError(error="access_denied", error_description="Client changed")
            if not self._is_approved(client.client_id or ""):
                _log.warning(
                    "authorization refused: client %s is awaiting operator approval "
                    "(run: relay-shell --auth-approve %s)",
                    client.client_id,
                    client.client_id,
                )
                raise AuthorizeError(
                    error="access_denied",
                    error_description="Client is awaiting operator approval",
                )
            try:
                explicit = params.redirect_uri_provided_explicitly
                selected = _callback(client, params.redirect_uri if explicit else None)
            except InvalidRedirectUriError:
                raise AuthorizeError(
                    error="invalid_request", error_description="Invalid callback"
                ) from None
            if selected != params.redirect_uri:
                raise AuthorizeError(error="invalid_request", error_description="Invalid callback")
            code = secrets.token_urlsafe(48)
            codes = _purge_expired(self._codes.load(), _now())
            codes[_hashed(code)] = {
                "client_id": client.client_id or "",
                "scopes": list(getattr(params, "scopes", None) or _SCOPES),
                "expires_at": _now() + self._code_ttl,
                "code_challenge": getattr(params, "code_challenge", ""),
                "redirect_uri": str(params.redirect_uri),
                "redirect_uri_provided_explicitly": bool(
                    getattr(params, "redirect_uri_provided_explicitly", True)
                ),
                "resource": resource,
            }
            self._codes.save(codes)
        return construct_redirect_uri(
            str(params.redirect_uri), code=code, state=getattr(params, "state", None)
        )

    def _build_auth_code(self, code: str, rec: dict[str, Any]) -> AuthorizationCode | None:
        try:
            return AuthorizationCode(
                code=code,
                scopes=rec["scopes"],
                expires_at=float(rec["expires_at"]),
                client_id=rec["client_id"],
                code_challenge=rec.get("code_challenge", ""),
                redirect_uri=rec["redirect_uri"],
                redirect_uri_provided_explicitly=rec.get("redirect_uri_provided_explicitly", True),
                # Stored audience is authoritative; legacy unbound records fail closed.
                resource=self._checked_resource(rec.get("resource")),
            )
        except Exception:  # noqa: BLE001
            return None

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        if not _SECRET_RE.match(authorization_code):
            return None
        async with self._lock:
            return await asyncio.to_thread(self._load_code, client, authorization_code)

    def _load_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self._clients.registration_lock():
            codes = self._codes.load()
            key = _hashed(authorization_code)
            if key not in codes:
                key = authorization_code  # record written before secrets were hashed
            rec = codes.get(key)
            if not rec or rec.get("client_id") != (client.client_id or ""):
                return None
            if int(rec.get("expires_at", 0)) < _now():
                codes.pop(key, None)
                self._codes.save(codes)
                return None
            return self._build_auth_code(authorization_code, rec)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        async with self._lock:
            return await asyncio.to_thread(self._exchange_code, client, authorization_code)

    def _exchange_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self._clients.registration_lock():
            codes = self._codes.load()
            raw = authorization_code.code
            record = codes.pop(_hashed(raw), None)
            if record is None and _SECRET_RE.match(raw):
                record = codes.pop(raw, None)  # written before secrets were hashed
            if record is None:
                # Race: two concurrent requests loaded the same code; the first
                # removed it. One-shot per RFC 6749 §4.1.2; TokenError renders as
                # ``invalid_grant`` (HTTP 400), not 500.
                raise TokenError(
                    error="invalid_grant",
                    error_description="authorization code already used or expired",
                )
            if record.get("client_id") != (client.client_id or ""):
                # Defense in depth: ``load_authorization_code`` already checks
                # the client; re-check in case a caller skips it.
                raise TokenError(
                    error="invalid_grant",
                    error_description="authorization code does not belong to this client",
                )
            if int(record.get("expires_at", 0)) < _now():
                # Defense in depth: enforce expiry at exchange, not only at
                # ``load``; a code can lapse in the load->exchange window. The
                # code was already popped, so this also removes the stale record.
                self._codes.save(codes)
                raise TokenError(
                    error="invalid_grant",
                    error_description="authorization code already used or expired",
                )
            # Port flexibility ends at authorization. Bind the exact URI and
            # whether the authorization request explicitly supplied it.
            if (
                not _permitted_callback(authorization_code.redirect_uri)
                or str(authorization_code.redirect_uri) != record.get("redirect_uri")
                or authorization_code.redirect_uri_provided_explicitly
                is not record.get("redirect_uri_provided_explicitly", True)
            ):
                raise TokenError(error="invalid_grant", error_description="Callback mismatch")
            scopes = list(record["scopes"])
            resource = self._checked_resource(record.get("resource"))
            # Validate both stores before committing the one-shot code.
            tokens = self._tokens.load()
            self._codes.save(codes)
            return self._issue(client.client_id or "", scopes, resource=resource, tokens=tokens)

    # --- tokens ---
    def _checked_resource(self, resource: object) -> str:
        try:
            if not isinstance(resource, str) or normalize_resource(resource) != self._resource:
                raise ValueError("resource mismatch")
        except ValueError as exc:
            raise TokenError(
                error="invalid_grant", error_description="Grant is not bound to this server"
            ) from exc
        return self._resource

    def _issue(
        self,
        client_id: str,
        scopes: list[str],
        *,
        resource: str | None = None,
        tokens: dict[str, Any] | None = None,
        family: str | None = None,
        now: int | None = None,
    ) -> OAuthToken:
        resource = self._checked_resource(self._resource if resource is None else resource)
        if now is None:
            now = _now()
        pair = {
            "client_id": client_id,
            "family_id": family if family is not None else secrets.token_hex(16),
            "scopes": scopes,
            "resource": resource,
        }
        access = secrets.token_urlsafe(48)
        refresh = secrets.token_urlsafe(48)
        tokens = _purge_expired(self._tokens.load() if tokens is None else tokens, now)
        tokens[_hashed(access)] = {**pair, "expires_at": now + self._access_ttl}
        tokens[_REFRESH_PREFIX + _hashed(refresh)] = {**pair, "expires_at": now + self._refresh_ttl}
        self._tokens.save(tokens)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self._access_ttl,
            refresh_token=refresh,
            scope=" ".join(scopes),
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        # Refresh tokens live under the `refresh:` key prefix. Rejecting that
        # prefix stops a refresh token presented as an access token
        # (`Authorization: Bearer refresh:<tok>`) from authenticating, which
        # would grant it full access-token scope for the (long) refresh TTL.
        if token.startswith(_REFRESH_PREFIX) or not _SECRET_RE.match(token):
            return None
        async with self._lock:
            # Runs on every authenticated request: the whole-file read (and, on
            # expiry, write) goes off the event loop; the lock still serializes it.
            return await asyncio.to_thread(self._load_access_token_sync, token)

    def _load_access_token_sync(self, token: str) -> AccessToken | None:
        with self._clients.registration_lock():
            tokens = self._tokens.load()
            key = _hashed(token)
            if key not in tokens:
                key = token  # record written before secrets were hashed
            rec = tokens.get(key)
            if not rec:
                return None
            if int(rec.get("expires_at", 0)) < _now():
                tokens.pop(key, None)
                self._tokens.save(tokens)
                return None
            try:
                # The SDK compares (client_id, issuer, subject) on every
                # session request. Distinguish grants of the same public
                # client without exposing a token or a stored family ID.
                # Legacy records cannot prove continuity across rotation.
                subject = None
                if self._bind_http_sessions:
                    family = _family(rec)
                    subject = (
                        sha256_hex("http-session-grant:" + family)
                        if family and family != _LEGACY_FAMILY
                        else sha256_hex("http-session-token:" + token)
                    )
                return AccessToken(
                    token=token,
                    subject=subject,
                    client_id=rec["client_id"],
                    scopes=rec["scopes"],
                    expires_at=int(rec["expires_at"]),
                    resource=self._checked_resource(rec.get("resource")),
                )
            except Exception:  # noqa: BLE001
                return None

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        # Hold the lock for the read like every other store access (SEC-6);
        # without it a concurrent revoke/rotation could surface a spurious
        # invalid_grant. asyncio.Lock is not reentrant, but no lock-holding path
        # calls this method, so there is no deadlock.
        if not _SECRET_RE.match(refresh_token):
            return None
        async with self._lock:
            return await asyncio.to_thread(self._load_refresh, client, refresh_token)

    def _load_refresh(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        with self._clients.registration_lock():
            records = self._tokens.load()
            rec = records.get(_REFRESH_PREFIX + _hashed(refresh_token))
            if rec is None:
                rec = records.get(_REFRESH_PREFIX + refresh_token)  # pre-hashing record
            if rec is None:
                self._detect_refresh_reuse(records, refresh_token, client.client_id or "")
                return None
            if not rec or rec.get("client_id") != (client.client_id or ""):
                return None
            if int(rec.get("expires_at", 0)) < _now():
                return None
            try:
                return RefreshToken(
                    token=refresh_token,
                    client_id=rec["client_id"],
                    scopes=rec["scopes"],
                    expires_at=int(rec["expires_at"]),
                    resource=self._checked_resource(rec.get("resource")),
                )
            except Exception:  # noqa: BLE001
                return None

    def _detect_refresh_reuse(self, records: dict[str, Any], raw: str, client_id: str) -> None:
        """A late retry and a theft signal are indistinguishable. Revoke one grant."""
        spent = records.get(_SPENT_PREFIX + sha256_hex(raw))
        if not isinstance(spent, dict) or spent.get("client_id") != client_id:
            return
        now = _now()
        if int(spent.get("expires_at", 0)) < now:
            return
        if now - int(spent.get("spent_at", 0)) <= _REUSE_GRACE_SECONDS:
            return
        family = _family(spent)
        if family is None:
            return
        self._revoke_family(records, client_id, family)
        _log.warning("Refresh reuse detected. Revoked one grant family for client %s", client_id)

    def _revoke_family(self, records: dict[str, Any], client_id: str, family: str) -> None:
        # The caller holds the writer lock. Retire access, refresh and spent
        # records together, including earlier access tokens from this grant.
        kept = {k: v for k, v in records.items() if not _belongs_to_family(v, client_id, family)}
        self._tokens.save(kept)

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        async with self._lock:
            return await asyncio.to_thread(self._exchange_refresh, client, refresh_token, scopes)

    def _exchange_refresh(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        with self._clients.registration_lock():
            tokens = self._tokens.load()
            raw = refresh_token.token
            record = tokens.pop(_REFRESH_PREFIX + _hashed(raw), None)
            if record is None and _SECRET_RE.match(raw):
                record = tokens.pop(_REFRESH_PREFIX + raw, None)  # pre-hashing record
            if record is None:
                # The SDK may have completed its lookup before another request rotated.
                if _SECRET_RE.match(raw):
                    self._detect_refresh_reuse(tokens, raw, client.client_id or "")
                # Race: two concurrent refreshes loaded the same token; the first
                # rotated it. TokenError (``invalid_grant``, HTTP 400) keeps
                # rotation single-use.
                raise TokenError(
                    error="invalid_grant",
                    error_description="refresh token already used or expired",
                )
            if record.get("client_id") != (client.client_id or ""):
                raise TokenError(
                    error="invalid_grant",
                    error_description="refresh token does not belong to this client",
                )
            now = _now()
            if int(record.get("expires_at", 0)) < now:
                # Enforce expiry at exchange too: an expired refresh token must not
                # mint a new pair if exchange is reached without load or it lapsed
                # in the load->exchange window. Already popped, so this also
                # removes the stale record.
                self._tokens.save(tokens)
                raise TokenError(
                    error="invalid_grant",
                    error_description="refresh token already used or expired",
                )
            resource = self._checked_resource(record.get("resource"))
            granted = list(record["scopes"])
            effective = list(scopes or granted)
            if not set(effective).issubset(granted):
                raise TokenError(error="invalid_scope", error_description="Scope exceeds grant")

            client_id = client.client_id or ""
            family = _family(record)
            if family is None:
                raise TokenError(error="invalid_grant", error_description="Invalid grant family")
            # A shortened TTL must not orphan a still valid access token.
            expiry = now + max(self._refresh_ttl, self._access_ttl)
            markers = []
            for key, item in tokens.items():
                if _belongs_to_family(item, client_id, family):
                    expiry = max(expiry, int(item["expires_at"]))
                    if key.startswith(_SPENT_PREFIX):
                        markers.append(item)
            if len(markers) >= _MAX_FAMILY_ROTATIONS:
                # Require a fresh authorization instead of discarding replay evidence.
                raise TokenError(
                    error="invalid_grant", error_description="Authorize again to renew this grant"
                )
            for marker in markers:
                marker["expires_at"] = expiry
            tokens[_SPENT_PREFIX + sha256_hex(raw)] = {
                "client_id": client_id,
                "family_id": family,
                "spent_at": now,
                "expires_at": expiry,
            }
            # One replacement consumes the grant and publishes both successors.
            return self._issue(
                client_id, effective, resource=resource, tokens=tokens, family=family, now=now
            )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        async with self._lock:
            await asyncio.to_thread(self._revoke, token)

    def _revoke(self, token: AccessToken | RefreshToken) -> None:
        raw = token.token
        if not _SECRET_RE.fullmatch(raw):
            return
        refresh = isinstance(token, RefreshToken)
        prefix = _REFRESH_PREFIX if refresh else ""
        with self._clients.registration_lock():
            records = self._tokens.load()
            key = prefix + _hashed(raw)
            if key not in records:
                key = prefix + raw  # stored before hashing
            record = records.get(key)
            if record is None and refresh:
                # The SDK already loaded an active token. A concurrent
                # rotation can have replaced it with a spent marker.
                record = records.get(_SPENT_PREFIX + sha256_hex(raw))
            if record is None or record["client_id"] != token.client_id:
                return
            family = _family(record)
            if family is not None and family != _LEGACY_FAMILY:
                self._revoke_family(records, token.client_id, family)
            elif key in records:
                # Legacy grants cannot be distinguished from one another.
                # Preserve the old single-token contract and replay evidence.
                del records[key]
                self._tokens.save(records)


def build_auth_settings(issuer: str, resource_url: str | None = None) -> AuthSettings:
    url = AnyHttpUrl(issuer)
    # This URL will be published in metadata and sent to every OAuth client,
    # even when the protected resource has a different URL.
    if any(part is not None for part in (url.username, url.password, url.query, url.fragment)):
        raise ValueError("Issuer must not contain credentials, a query or a fragment")
    return AuthSettings(
        issuer_url=url,
        resource_server_url=AnyHttpUrl(normalize_resource(resource_url or issuer)),
        validate_token_resource=True,
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=_SCOPES, default_scopes=_SCOPES
        ),
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=_SCOPES,
        scopes_supported=_SCOPES,
    )


def make_oauth_provider(settings: Any) -> FileOAuthProvider:
    return FileOAuthProvider(
        settings.auth_state_dir,
        single_client=settings.auth_single_client,
        access_ttl=settings.auth_access_ttl,
        refresh_ttl=settings.auth_refresh_ttl,
        code_ttl=settings.auth_code_ttl,
        resource_url=getattr(settings, "auth_resource_url", "") or settings.auth_issuer,
        # Fail closed: a settings object without the field still gates new clients.
        require_approval=bool(getattr(settings, "auth_require_approval", True)),
        bind_http_sessions=bool(getattr(settings, "http_legacy_sessions", False)),
    )
