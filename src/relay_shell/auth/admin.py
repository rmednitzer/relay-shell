"""Operator-side management of OAuth clients: list, import, approve, reject.

The authorization endpoint has no login step. With default settings,
a new dynamic registration stays pending until an operator approves it.
An offline import always needs that approval. Inspect the ID and callbacks
on the state host with ``relay-shell --auth-list`` before using ``--auth-approve``
or ``--auth-reject``.
These helpers operate on the same files the running server uses, so an approval
takes effect on the client's next ``/authorize`` without a restart.

The CLI and server serialize changes with a nonblocking lock on the state
directory. Each file is replaced separately. Keep the registration until all
grants are removed so the operator can retry an interrupted rejection.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyHttpUrl

from relay_shell.config import Settings

from . import oauth
from .oauth import _state_path, _Store

__all__ = ["ClientRow", "approve_client", "import_client", "list_clients", "reject_client"]


@dataclass(frozen=True)
class ClientRow:
    client_id: str
    status: str  # "approved" | "pending" | "expired"
    redirect_uris: tuple[str, ...]
    legacy: bool  # carried over as approved when approvals were introduced


def _stores(state_dir: str) -> tuple[_Store, _Store, _Store, _Store]:
    base = _state_path(state_dir)
    if not base.is_dir():
        raise FileNotFoundError(f"OAuth state directory not found: {base}")
    return (
        _Store(base / "clients.json"),
        _Store(base / "approvals.json"),
        _Store(base / "codes.json"),
        _Store(base / "tokens.json"),
    )


_DOCUMENT_LIMIT = 16_384


def _document(path: Path) -> dict[str, Any]:
    """Read one bounded snapshot. Never follow a link or block on a pipe."""
    path = path.absolute()
    if not path.name or path.anchor != "/" or ".." in path.parts:
        raise ValueError("invalid document path")
    directory = os.open(path.anchor, _Store._FLAGS)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, _Store._FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _DOCUMENT_LIMIT:
            raise ValueError("expected one bounded regular file")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
        fd = os.open(path.name, flags, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            if not os.path.samestat(info, os.fstat(fd)):
                raise ValueError("document replaced")
            raw = stream.read(_DOCUMENT_LIMIT + 1)
            if len(raw) != info.st_size or os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
                raise ValueError("document changed")
    finally:
        os.close(directory)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=oauth._unique_pairs)
    if not isinstance(data, dict):
        raise ValueError("expected a metadata object")
    return data


def _web_url(value: object) -> bool:
    # A public URL identifier is predictable. Do not combine it with a
    # requester-controlled loopback callback on a server with no login step.
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        return False
    url = AnyHttpUrl(value)
    host = url.host or ""
    return (
        value == str(url)
        and url.scheme == "https"
        and url.port != 0
        and all(x is None for x in (url.username, url.password, url.query, url.fragment))
        and len(host) <= 253
        and not host.endswith(".localhost")
        and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host)
        is not None
        and re.fullmatch(r"/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/?", url.path or "") is not None
        and oauth._permitted_callback(url)
    )


def _reviewed_client(client_id: str, path: Path) -> OAuthClientInformationFull:
    data = _document(path)
    name = data.get("client_name")
    uris = data.get("redirect_uris")
    # Match the provider's actual grant pair. Never accept a secret, a key,
    # an indirect reference, or a request for capabilities we cannot honor.
    grants = ["authorization_code", "refresh_token"]
    if (
        data.keys()
        - {
            "client_id",
            "client_name",
            "redirect_uris",
            "token_endpoint_auth_method",
            "application_type",
            "scope",
            "grant_types",
            "response_types",
        }
        or data.get("client_id") != client_id
        or not _web_url(client_id)
        or not isinstance(name, str)
        or not name.strip()
        or len(name) > 128
        or not name.isprintable()
        or data.get("token_endpoint_auth_method") != "none"
        or data.get("application_type", "web") != "web"
        or data.get("scope", "mcp:tools") != "mcp:tools"
        or data.get("grant_types", grants) not in (grants, grants[::-1])
        or data.get("response_types", ["code"]) != ["code"]
        or not isinstance(uris, list)
        or not 1 <= len(uris) <= 8
        or not all(_web_url(uri) for uri in uris)
        or len(set(uris)) != len(uris)
    ):
        raise ValueError("unsupported client metadata")
    return OAuthClientInformationFull.model_validate(
        {**data, "application_type": "web", "scope": "mcp:tools", "grant_types": grants}
    )


def import_client(settings: Settings, client_id: str, path: Path) -> None:
    """Insert a reviewed public client, always pending. No fetch, update or migration."""
    if not (
        settings.transport == "http" and settings.auth_enabled and settings.auth_require_approval
    ):
        raise ValueError("import requires HTTP with OAuth and operator approval")
    client = _reviewed_client(client_id, path)
    clients, approvals, codes, tokens = _stores(settings.auth_state_dir)
    with clients.registration_lock():
        registered = clients.load()
        flags = approvals.load()
        if (
            client_id in registered
            or (settings.auth_single_client and registered)
            or registered.keys() - flags.keys()
            or flags.get(client_id, {}).get("approved")
            or any(r["client_id"] == client_id for s in (codes, tokens) for r in s.load().values())
        ):
            raise ValueError("client or state conflict")
        now = oauth._now()
        record = client.model_dump(mode="json", exclude_none=True)
        record["client_id_issued_at"] = now
        if not settings.auth_single_client:
            # Leave cleanup of expired registrations to DCR or explicit rejection.
            if sum(not flags[k]["approved"] for k in registered) >= oauth._MAX_PENDING:
                raise ValueError("pending registration limit")
            record[oauth._PENDING_SINCE] = now
        # A partial insert can leave only an unused pending flag. A retry
        # still checks all four stores under the same lock.
        flags[client_id] = {"approved": False}
        approvals.save(flags)
        registered[client_id] = record
        clients.save(registered)


def list_clients(state_dir: str) -> list[ClientRow]:
    """List registration and approval status without reading codes or tokens."""
    clients, approvals, _codes, _tokens = _stores(state_dir)
    with clients.registration_lock():
        approved = approvals.load()
        registered = clients.load()
        now = oauth._now()
    rows: list[ClientRow] = []
    for cid, rec in sorted(registered.items()):
        approval = approved.get(cid)
        is_approved = isinstance(approval, dict) and approval.get("approved") is True
        status = "approved" if is_approved else "pending"
        if oauth._pending_expired(rec, approval, now):
            status = "expired"
        uris = rec.get("redirect_uris") if isinstance(rec, dict) else None
        rows.append(
            ClientRow(
                client_id=cid,
                status=status,
                redirect_uris=tuple(str(u) for u in uris) if isinstance(uris, list) else (),
                legacy=bool(isinstance(approval, dict) and approval.get("legacy")),
            )
        )
    return rows


def approve_client(state_dir: str, client_id: str) -> bool:
    """Approve a registered client unless it is missing or expired."""
    clients, approvals, _codes, _tokens = _stores(state_dir)
    with clients.registration_lock():
        registered = clients.load()
        if client_id not in registered:
            return False
        data = approvals.load()
        if oauth._pending_expired(registered[client_id], data.get(client_id), oauth._now()):
            return False
        data[client_id] = {"approved": True}
        approvals.save(data)
        return True


def reject_client(state_dir: str, client_id: str) -> bool:
    """Remove a client together with its approval, codes and tokens.

    ``False`` if no such client is registered. With single-client lockdown on,
    removing the last registration allows another client to register.
    """
    clients, approvals, codes, tokens = _stores(state_dir)
    with clients.registration_lock():
        registered = clients.load()
        if client_id not in registered:
            return False
        # A failed preflight must not leave the operator with half a rejection.
        approved = approvals.load()
        grants = [(store, store.load()) for store in (tokens, codes)]
        for store, data in grants:
            kept = {k: v for k, v in data.items() if v["client_id"] != client_id}
            if len(kept) != len(data):
                store.save(kept)
        approved.pop(client_id, None)
        approvals.save(approved)
        del registered[client_id]
        clients.save(registered)
        return True
