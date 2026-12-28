"""Operator approval of Tier-3 confirmations with SSH signatures (ADR 0015).

With ``RELAY_SHELL_CONFIRM_APPROVAL=signature`` a Tier-3 confirmation token can
be armed only with an SSHSIG signature, made outside the relay with a key the
service account does not hold, over a one-line challenge that names the
operation. The model can relay the challenge and the signature, but it cannot
produce the signature, and a signature over one operation does not arm another.

The relay's own account (and anything it can ``sudo``) is not a trustworthy
approver: ``shell_exec`` runs as that account, so any approval the host can
grant to itself (a CLI verb, a marker file) is one the model can grant too.
A signature made off-host by the operator is the smallest change that puts a
human-held credential in the loop. Verification uses ``asyncssh``'s SSHSIG
implementation; nothing here implements cryptography.

What this does not cover: a model that can change the allowed-signers file and
restart the service (the service account has root on a privileged deployment)
can substitute its own key. The file is read once at startup, its key
fingerprints are listed in ``server_info``, and a change needs a restart, so
the substitution is visible, but it is not prevented (ADR 0002 posture).
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import stat
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import asyncssh
from asyncssh.sshsig import SSHAllowedSignersEntry, import_allowed_signers

from .util import sha256_hex

__all__ = [
    "CHALLENGE_ARGS_CHARS",
    "CHALLENGE_DATA_CHARS",
    "CHALLENGE_EFFECT_FIELDS",
    "CHALLENGE_PREFIX",
    "MAX_SIGNATURE_CHARS",
    "NAMESPACE",
    "ChallengeTooLarge",
    "SignatureVerifier",
    "Signer",
    "build_challenge",
    "default_server_name",
    "render_challenge_args",
    "signature_namespace",
    "token_fingerprint",
]

# The SSHSIG namespace an approval must be made in (`ssh-keygen -Y sign -n ...`).
# A signature made for another purpose (git commits use "git", files "file") is
# refused even when the key is an allowed signer.
NAMESPACE = "relay-shell-confirm"
CHALLENGE_PREFIX = "relay-shell-confirm v1 "

# An armored ed25519/ecdsa/rsa-4096 SSHSIG is under 2 KiB; the cap bounds the
# work done on caller-supplied input before any verification.
MAX_SIGNATURE_CHARS = 16_384
# Bounds the rendered argument summary inside the one-line challenge. The full
# operation is still bound through `op` (the broker's operation hash).
CHALLENGE_ARGS_CHARS = 4096
_MAX_ARGS_CHARS = CHALLENGE_ARGS_CHARS
# The arguments that say what runs, where and on what: the command line, script,
# interpreter, stdin, text typed into a session and the line it continues, the target
# host(s), the working directory and the paths or forward spec a transfer acts on. They
# are rendered first, in this order, and in full: when they alone do not fit in
# CHALLENGE_ARGS_CHARS the challenge is refused (ChallengeTooLarge), never signed cut
# (ADR 0015, CS-8).
CHALLENGE_EFFECT_FIELDS: tuple[str, ...] = (
    "host",
    "hosts",
    "command",
    "script",
    "interpreter",
    "stdin",
    "data",
    "line",
    "cwd",
    "local",
    "remote",
    "spec",
)
# Every other argument (env_json, timeout, user, flags) only shapes the call. The server
# redacts each to this many characters (the audit record's cap) for the challenge, and
# they follow the effect fields in key order, so they are what the bound cuts, with a
# marker, and padding in one of them cannot push what runs out of the signed line.
CHALLENGE_DATA_CHARS = 500


class ChallengeTooLarge(ValueError):
    """The effect-bearing arguments alone do not fit in the challenge line."""

    def __init__(self, rendered: int | None = None) -> None:
        size = "more characters" if rendered is None else f"{rendered} characters, more"
        super().__init__(
            f"the command, script or target of this call renders to {size} "
            f"than the {_MAX_ARGS_CHARS} a signed challenge shows"
        )
        self.rendered = rendered


def render_challenge_args(args: Mapping[str, Any]) -> str:
    """The ``args`` text of a challenge line: effect fields first and whole, then the rest.

    The keys in :data:`CHALLENGE_EFFECT_FIELDS` come first, in that order, then every
    other key sorted; one compact JSON object. Raises :class:`ChallengeTooLarge` when the
    effect fields alone render to more than :data:`CHALLENGE_ARGS_CHARS`. Otherwise a
    line over the bound is cut there and marked, which can only cut the data fields:
    the rendered effect fields are a prefix of the whole.
    """
    effect = {k: args[k] for k in CHALLENGE_EFFECT_FIELDS if k in args}
    head = json.dumps(effect, separators=(",", ":"), default=str)
    if len(head) > _MAX_ARGS_CHARS:
        raise ChallengeTooLarge(len(head))
    ordered = dict(effect)
    ordered.update((k, args[k]) for k in sorted(args) if k not in effect)
    rendered = json.dumps(ordered, separators=(",", ":"), default=str)
    if len(rendered) > _MAX_ARGS_CHARS:
        rendered = rendered[:_MAX_ARGS_CHARS] + "...[truncated; bound by op]"
    return rendered


_MAX_PRINCIPALS = 32
_SSHSIG_MAGIC = b"SSHSIG"
_WILDCARD_CHARS = frozenset("*?!")


def build_challenge(
    *,
    token: str,
    tool: str,
    args: Mapping[str, Any],
    op_hash: str,
    expires: str,
    server: str,
    files: Mapping[str, Any] | None = None,
    redacted: int = 0,
    broad_mask: bool = False,
) -> str:
    """The single line the operator signs to approve one planned Tier-3 call.

    ``args`` must already be redacted. Treat the signed file as sensitive
    because redaction is heuristic. ``op_hash`` is the broker's
    binding over the un-redacted command and every argument, so a truncated or
    redacted summary still identifies exactly one operation. ASCII-only JSON
    on one line keeps the signed bytes stable across copy and paste.
    ``files`` is the call's content binding (ADR 0020): the local files it runs
    or reads, with their hash, and the references that could not be bound. It
    is added only when non-empty, so a call with no file references signs the
    same line as before. ``redacted`` is the number of spans redaction replaced in
    ``args``; when it is not zero the line carries it, so the operator knows the
    arguments they sign are not the full text (the operation hash still binds it).
    ``args`` is rendered by :func:`render_challenge_args` (what runs first and whole;
    :class:`ChallengeTooLarge` when that alone is over the bound).
    """
    rendered = render_challenge_args(args)
    body: dict[str, Any] = {
        "args": rendered,
        "exp": expires,
        "id": token_fingerprint(token),
        "op": op_hash,
        "server": server,
        "tool": tool,
    }
    if files:
        rendered_files = json.dumps(files, sort_keys=True, separators=(",", ":"))
        if len(rendered_files) > _MAX_ARGS_CHARS:
            rendered_files = rendered_files[:_MAX_ARGS_CHARS] + "...[truncated; bound by op]"
        body["files"] = rendered_files
    if redacted > 0:
        body["redacted"] = int(redacted)
        if broad_mask:
            body["mask_warning"] = (
                "A redaction covers whitespace or shell syntax. "
                "Check the hidden text independently before signing."
            )
    return CHALLENGE_PREFIX + json.dumps(body, sort_keys=True, separators=(",", ":"))


def token_fingerprint(token: str) -> str:
    """The 12-hex token fingerprint the audit record uses for ``operation_confirm``."""
    return sha256_hex(token)[:12]


def _sshsig_header(signature: str) -> tuple[bytes, bytes, str] | None:
    """``(raw blob, public key blob, namespace)`` of an armored SSHSIG, else ``None``.

    Parsing only: no key is decoded and nothing is verified.
    """
    lines = [ln.strip() for ln in signature.strip().splitlines()]
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN SSH SIGNATURE-----"
        or lines[-1] != "-----END SSH SIGNATURE-----"
    ):
        return None
    try:
        blob = base64.b64decode("".join(lines[1:-1]), validate=True)
    except (binascii.Error, ValueError):
        return None
    if blob[:6] != _SSHSIG_MAGIC or len(blob) < 10:
        return None
    pos = 10  # magic (6) + version (uint32)
    fields: list[bytes] = []
    for _ in range(2):  # public key, then namespace
        if pos + 4 > len(blob):
            return None
        (length,) = struct.unpack(">I", blob[pos : pos + 4])
        pos += 4
        if pos + length > len(blob):
            return None
        fields.append(blob[pos : pos + length])
        pos += length
    try:
        namespace = fields[1].decode("utf-8")
    except UnicodeDecodeError:
        return None
    return blob, fields[0], namespace


def signature_namespace(signature: str) -> str | None:
    """The namespace inside an armored SSHSIG, or ``None`` if it is malformed.

    Checked before any cryptography runs. ``asyncssh.validate_sshsig`` is then told
    to require the same namespace.
    """
    header = _sshsig_header(signature)
    return header[2] if header is not None else None


@dataclass(frozen=True)
class Signer:
    principal: str
    fingerprint: str


class SignatureVerifier:
    """Allowed signers for confirmation approvals, loaded once at startup.

    Fails fast on anything ambiguous rather than skipping it: an unparsable
    line, a wildcard or negated principal, a ``cert-authority`` entry, a file
    that group or other can write, or an empty file. (``asyncssh`` on its own
    silently skips lines it cannot parse.)
    """

    def __init__(self, path: str) -> None:
        if not path:
            raise ValueError(
                "RELAY_SHELL_CONFIRM_APPROVAL=signature needs RELAY_SHELL_CONFIRM_ALLOWED_SIGNERS"
            )
        file = Path(path).expanduser()
        try:
            st = file.stat()
        except OSError as exc:
            raise ValueError(f"confirm allowed signers {file}: {exc.strerror}") from None
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"confirm allowed signers {file}: not a regular file")
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(
                f"confirm allowed signers {file}: writable by group or other; "
                "make it root-owned and 0644 or stricter"
            )
        text = file.read_text(encoding="utf-8")
        principals: list[str] = []
        signers: list[Signer] = []
        # Public key blob -> (key, principals listed with it), for the pre-crypto check.
        by_key: dict[bytes, tuple[asyncssh.SSHKey, list[str]]] = {}
        for number, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                entry = SSHAllowedSignersEntry(line)
            except (ValueError, asyncssh.KeyImportError) as exc:
                raise ValueError(f"confirm allowed signers {file}:{number}: {exc}") from None
            if "cert-authority" in entry.options:
                raise ValueError(
                    f"confirm allowed signers {file}:{number}: cert-authority entries "
                    "are not supported; list the operator keys directly"
                )
            names = line.split(None, 1)[0].split(",")
            if any(not n or _WILDCARD_CHARS & set(n) for n in names):
                raise ValueError(
                    f"confirm allowed signers {file}:{number}: principals must be plain "
                    "names (no wildcards or negation)"
                )
            fingerprint = entry.key.get_fingerprint("sha256")
            listed = by_key.setdefault(entry.key.public_data, (entry.key, []))[1]
            for name in names:
                if name not in principals:
                    principals.append(name)
                if name not in listed:
                    listed.append(name)
                signers.append(Signer(principal=name, fingerprint=fingerprint))
        if not principals:
            raise ValueError(f"confirm allowed signers {file}: no entries")
        if len(principals) > _MAX_PRINCIPALS:
            raise ValueError(
                f"confirm allowed signers {file}: more than {_MAX_PRINCIPALS} principals"
            )
        self.path = str(file)
        self._allowed = import_allowed_signers(text)
        self._principals = tuple(principals)
        # Each allowed key with its principals, in the order `verify` used to try them.
        self._by_key = {
            blob: (key, tuple(p for p in self._principals if p in names))
            for blob, (key, names) in by_key.items()
        }
        self.signers = tuple(signers)

    def describe(self) -> list[dict[str, str]]:
        """Principals and key fingerprints, for ``server_info``."""
        return [{"principal": s.principal, "fingerprint": s.fingerprint} for s in self.signers]

    def verify(self, challenge: str, signature: str) -> str | None:
        """The principal whose key signed ``challenge`` in :data:`NAMESPACE`, else ``None``.

        The signed file may or may not end in a newline (LF or CRLF) depending
        on how it was saved; all three encodings of the same server-issued line
        are accepted, nothing else.

        The public key carried in the signature must be an allowed key before
        any cryptography runs: a signature made with any other key (one chosen
        to be slow to verify, or a certificate, whose decoding verifies its CA
        signature) is refused after parsing alone. The signature is then
        verified at most once per accepted encoding, for the first principal
        listed with that key whose entry admits the namespace and the current
        time (the principal the earlier try-every-principal loop returned).
        """
        if not signature or len(signature) > MAX_SIGNATURE_CHARS:
            return None
        header = _sshsig_header(signature)
        if header is None:
            return None
        blob, key_blob, namespace = header
        if namespace != NAMESPACE:
            return None
        known = self._by_key.get(key_blob)
        if known is None:
            return None
        key, names = known
        # Option checks only (namespaces=, valid-after/before): no cryptography.
        principal = next((p for p in names if self._allowed.validate(key, p, NAMESPACE)), None)
        if principal is None:
            return None
        # The raw blob, so asyncssh verifies exactly the bytes checked above.
        for data in (challenge, challenge + "\n", challenge + "\r\n"):
            try:
                # asyncssh accepts only namespace "file" unless told otherwise.
                if asyncssh.validate_sshsig(
                    data.encode("utf-8"), blob, principal, self._allowed, namespace=NAMESPACE
                ):
                    return principal
            except Exception:  # noqa: BLE001 - caller-supplied bytes must never raise
                return None
        return None


def default_server_name() -> str:
    """The ``server`` field of a challenge: this host's name."""
    return os.uname().nodename
