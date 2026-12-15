"""Bounds on the Tier-3 confirmation broker (ADR 0009, 0015, 0017).

Three guards, all under the opt-in broker:

* Signature approval does no cryptography for a key that is not an allowed signer,
  verifies at most once per accepted encoding, verifies once per
  ``operation_confirm`` and never on the event loop (ADR 0015).
* One client cannot fill the pending-token store, and a token that cannot be kept
  is refused instead of handed out dead (ADR 0009).
* A confirmed call refused or cancelled by the execution lane says that its token
  was used and must be confirmed again (ADR 0017); broker-off records are unchanged.

Keys are generated per test (synthetic; nothing leaves tmp_path).
"""

from __future__ import annotations

import asyncio
import base64
import re
import secrets
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

import asyncssh
import pytest
from asyncssh.packet import MPInt, String, UInt32

from helpers import audit_lines, text
from relay_shell import approval as approval_mod
from relay_shell.approval import NAMESPACE, SignatureVerifier, build_challenge
from relay_shell.broker import ConfirmationBroker, TooManyPending
from relay_shell.config import Settings
from relay_shell.server import build_server

# --- fixtures ------------------------------------------------------------------


def _key(alg: str = "ssh-ed25519") -> asyncssh.SSHKey:
    return asyncssh.generate_private_key(alg)


def _signers(tmp_path: Path, *entries: tuple[str, asyncssh.SSHKey]) -> str:
    path = tmp_path / "allowed_signers"
    path.write_text(
        "".join(
            f"{name} {key.export_public_key('openssh').decode().strip()}\n" for name, key in entries
        )
    )
    path.chmod(0o644)
    return str(path)


def _sign(key: asyncssh.SSHKey, data: str) -> str:
    return asyncssh.create_sshsig(key, data.encode(), namespace=NAMESPACE).decode()


def _challenge(token: str = "tok") -> str:
    return build_challenge(
        token=token,
        tool="shell_exec",
        args={"command": "rm -rf /srv/old"},
        op_hash="ab" * 32,
        expires="2026-12-15T12:00:00Z",
        server="relay",
    )


def _armored(raw: bytes) -> str:
    return (
        "-----BEGIN SSH SIGNATURE-----\n"
        + base64.encodebytes(raw).decode()
        + "-----END SSH SIGNATURE-----\n"
    )


def _hostile_rsa_signature(bits: int = 2048) -> str:
    """An SSHSIG carrying an RSA public key with a huge exponent: slow to verify."""
    n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
    e = secrets.randbits(bits - 2) | (1 << (bits - 3)) | 1
    pub = String(b"ssh-rsa") + MPInt(e) + MPInt(n)
    sig = String(b"rsa-sha2-512") + String(secrets.token_bytes(bits // 8))
    raw = (
        b"SSHSIG"
        + UInt32(1)
        + String(pub)
        + String(NAMESPACE)
        + String(b"")
        + String(b"sha512")
        + String(sig)
    )
    return _armored(raw)


@pytest.fixture
def crypto_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Counts the SSHSIG verifications the verifier asks asyncssh for."""
    calls: list[str] = []
    real = asyncssh.validate_sshsig

    def counting(*args: Any, **kwargs: Any) -> bool:
        calls.append(args[2])
        return real(*args, **kwargs)

    monkeypatch.setattr(approval_mod.asyncssh, "validate_sshsig", counting)
    return calls


# --- CF-6: verification cost -----------------------------------------------------


def test_unlisted_key_is_refused_before_any_cryptography(
    tmp_path: Path, crypto_calls: list[str]
) -> None:
    operators = [(f"op{i}@example", _key()) for i in range(32)]
    v = SignatureVerifier(_signers(tmp_path, *operators))
    stranger = _key()
    assert v.verify(_challenge(), _sign(stranger, _challenge())) is None
    assert v.verify(_challenge(), _hostile_rsa_signature()) is None
    assert crypto_calls == []


def test_certificate_signature_is_refused_before_any_cryptography(
    tmp_path: Path, crypto_calls: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A certificate blob is never decoded: decoding one verifies its CA signature
    # with a key the caller chose.
    ca, user = _key(), _key()
    cert = ca.generate_user_certificate(user, "op", principals=["operator@example"])
    v = SignatureVerifier(_signers(tmp_path, ("operator@example", user)))
    sig = asyncssh.create_sshsig(
        asyncssh.load_keypairs([(user, cert)])[0], _challenge().encode(), namespace=NAMESPACE
    ).decode()
    decoded: list[bytes] = []
    real_decode = asyncssh.public_key.decode_ssh_certificate

    def watch(data: bytes, *args: Any, **kwargs: Any) -> Any:
        decoded.append(data)
        return real_decode(data, *args, **kwargs)

    monkeypatch.setattr(asyncssh.sshsig, "decode_ssh_certificate", watch)
    assert v.verify(_challenge(), sig) is None
    assert crypto_calls == [] and decoded == []


def test_signature_is_verified_at_most_once_per_encoding(
    tmp_path: Path, crypto_calls: list[str]
) -> None:
    operators = [(f"op{i}@example", _key()) for i in range(32)]
    v = SignatureVerifier(_signers(tmp_path, *operators))
    name, key = operators[-1]
    # A listed key over the wrong data: three encodings, one principal each.
    assert v.verify(_challenge(), _sign(key, "something else")) is None
    assert crypto_calls == [name] * 3
    crypto_calls.clear()
    # The last accepted encoding (CRLF) still verifies, for the listed principal.
    assert v.verify(_challenge(), _sign(key, _challenge() + "\r\n")) == name
    assert crypto_calls == [name] * 3


def test_shared_key_returns_the_first_listed_principal(
    tmp_path: Path, crypto_calls: list[str]
) -> None:
    shared, other = _key(), _key()
    path = tmp_path / "allowed_signers"
    pub = shared.export_public_key("openssh").decode().strip()
    path.write_text(
        f"alice@example {other.export_public_key('openssh').decode().strip()}\n"
        f"bob@example,alice@example {pub}\n"
        f'carol@example namespaces="git" {pub}\n'
    )
    path.chmod(0o644)
    v = SignatureVerifier(str(path))
    # alice is listed first overall and holds the key, so she is the approver, as before.
    assert v.verify(_challenge(), _sign(shared, _challenge())) == "alice@example"
    assert crypto_calls == ["alice@example"]


def test_namespace_restricted_entry_is_still_refused(tmp_path: Path) -> None:
    key = _key()
    path = tmp_path / "allowed_signers"
    path.write_text(
        f'op@example namespaces="git" {key.export_public_key("openssh").decode().strip()}\n'
    )
    path.chmod(0o644)
    assert SignatureVerifier(str(path)).verify(_challenge(), _sign(key, _challenge())) is None


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs OpenSSH ssh-keygen")
@pytest.mark.parametrize(("ktype", "bits"), [("ed25519", ""), ("ecdsa", "256"), ("rsa", "2048")])
def test_openssh_signatures_match_the_listed_key(tmp_path: Path, ktype: str, bits: str) -> None:
    # The pre-crypto check compares the key blob inside the signature with the listed
    # key; OpenSSH's own encoding must match it for every key type.
    keyfile = tmp_path / "id"
    args = ["ssh-keygen", "-q", "-t", ktype, "-N", "", "-C", "", "-f", str(keyfile)]
    subprocess.run([*args, *(["-b", bits] if bits else [])], check=True, timeout=60)
    path = tmp_path / "allowed_signers"
    path.write_text(f"op@example {(tmp_path / 'id.pub').read_text().strip()}\n")
    path.chmod(0o644)
    line = tmp_path / "challenge"
    line.write_text(_challenge() + "\n")
    subprocess.run(
        ["ssh-keygen", "-q", "-Y", "sign", "-n", NAMESPACE, "-f", str(keyfile), str(line)],
        check=True,
        timeout=60,
        capture_output=True,
    )
    sig = (tmp_path / "challenge.sig").read_text()
    assert SignatureVerifier(str(path)).verify(_challenge(), sig) == "op@example"


def test_arm_after_check_does_not_verify_again(tmp_path: Path) -> None:
    key = _key()
    v = SignatureVerifier(_signers(tmp_path, ("op@example", key)))
    calls: list[str] = []

    def verifier(challenge: str, signature: str) -> str | None:
        calls.append(signature)
        return v.verify(challenge, signature)

    broker = ConfirmationBroker(60, verifier=verifier)
    ch = broker.plan("shell_exec", "rm -rf /x", "c", describe=lambda t, _h: _challenge(t))
    sig = _sign(key, ch.text)
    assert broker.check_signature(ch.token, "c", sig) == "op@example"
    assert broker.arm_signed(ch.token, "c", sig) == "op@example"
    assert len(calls) == 1
    assert broker.consume("shell_exec", "rm -rf /x", "c") is True
    # Another signature is not taken on the strength of the first one.
    ch2 = broker.plan("shell_exec", "rm -rf /y", "c", describe=lambda t, _h: _challenge(t))
    assert broker.check_signature(ch2.token, "c", _sign(key, ch2.text)) == "op@example"
    assert broker.arm_signed(ch2.token, "c", _sign(_key(), ch2.text)) is None
    assert broker.consume("shell_exec", "rm -rf /y", "c") is False


def test_arm_after_check_keeps_client_binding_and_expiry(tmp_path: Path) -> None:
    key = _key()
    v = SignatureVerifier(_signers(tmp_path, ("op@example", key)))
    now = [1000.0]
    broker = ConfirmationBroker(60, clock=lambda: now[0], verifier=v.verify)
    ch = broker.plan("shell_exec", "rm -rf /x", "a", describe=lambda t, _h: _challenge(t))
    sig = _sign(key, ch.text)
    assert broker.check_signature(ch.token, "a", sig) == "op@example"
    assert broker.arm_signed(ch.token, "b", sig) is None  # foreign client
    now[0] += 61
    assert broker.arm_signed(ch.token, "a", sig) is None  # expired after the check


def _signed_settings(tmp_path: Path, signers: str) -> Settings:
    return Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
        confirm_tier3=True,
        confirm_ttl=300,
        confirm_approval="signature",
        confirm_allowed_signers=signers,
    )


async def test_operation_confirm_verifies_once_off_the_event_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _key()
    threads: list[threading.Thread] = []
    real = SignatureVerifier.verify

    def watched(self: SignatureVerifier, challenge: str, signature: str) -> str | None:
        threads.append(threading.current_thread())
        return real(self, challenge, signature)

    monkeypatch.setattr(SignatureVerifier, "verify", watched)
    mcp = build_server(_signed_settings(tmp_path, _signers(tmp_path, ("op@example", key))))
    victim = tmp_path / "victim"
    victim.mkdir()
    cmd = f"rm -rf {victim}"
    plan = text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    token = re.search(r'token="([A-Za-z0-9_-]+)"', plan).group(1)  # type: ignore[union-attr]
    line = next(ln for ln in plan.splitlines() if ln.startswith("relay-shell-confirm v1 "))
    loop_thread = threading.current_thread()

    bad = await mcp.call_tool(
        "operation_confirm", {"token": token, "signature": _sign(_key(), line)}
    )
    assert "does not verify" in text(bad.content)
    assert len(threads) == 1 and threads[0] is not loop_thread

    threads.clear()
    good = await mcp.call_tool("operation_confirm", {"token": token, "signature": _sign(key, line)})
    assert text(good.content).startswith("[armed by op@example")
    assert len(threads) == 1 and threads[0] is not loop_thread

    ran = await mcp.call_tool("shell_exec", {"command": cmd})
    assert text(ran.content).startswith("[exit 0]") and not victim.exists()


async def test_hostile_signature_does_not_stall_the_event_loop(tmp_path: Path) -> None:
    operators = [(f"op{i}@example", _key()) for i in range(32)]
    mcp = build_server(_signed_settings(tmp_path, _signers(tmp_path, *operators)))
    (tmp_path / "cache").mkdir()
    plan = text(
        (await mcp.call_tool("shell_exec", {"command": f"rm -rf {tmp_path}/cache"})).content
    )
    token = re.search(r'token="([A-Za-z0-9_-]+)"', plan).group(1)  # type: ignore[union-attr]
    result = await asyncio.wait_for(
        mcp.call_tool(
            "operation_confirm", {"token": token, "signature": _hostile_rsa_signature(3072)}
        ),
        timeout=5,
    )
    assert "does not verify" in text(result.content)
    approver = [
        r for r in audit_lines(tmp_path / "audit.jsonl") if r["tool"] == "operation_confirm"
    ]
    assert approver[-1]["args"]["approver"] == ""


# --- CF-7: per-client share of the store -------------------------------------------


def test_one_client_cannot_fill_the_store() -> None:
    b = ConfirmationBroker(120)
    armed = 0
    with pytest.raises(TooManyPending):
        for i in range(300):
            t = b.plan("shell_exec", f"noop {i}", client_id="client-B").token
            assert b.arm(t, "client-B")
            armed += 1
    assert armed == 64 and b.pending() == 64
    # Another client still gets a live token, arms it and runs.
    c = b.plan("shell_exec", "rm -rf /srv/old", client_id="client-A")
    assert b.arm(c.token, "client-A")
    assert b.consume("shell_exec", "rm -rf /srv/old", "client-A") is True


def test_a_client_flood_evicts_its_own_oldest_unarmed_first() -> None:
    now = [0.0]
    b = ConfirmationBroker(300, clock=lambda: now[0], max_pending=16, max_per_client=4)
    other = b.plan("shell_exec", "other", client_id="B").token
    mine = b.plan("shell_exec", "rm -rf /x", client_id="A").token
    assert b.arm(mine, "A")
    last = ""
    for i in range(50):
        now[0] += 0.01
        last = b.plan("shell_exec", f"flood {i}", client_id="A").token
    assert b.pending() == 5  # A's share (4) plus B's token
    assert b.arm(other, "B"), "another client's un-armed token must survive the flood"
    assert b.arm(last, "A")
    assert b.consume("shell_exec", "rm -rf /x", "A") is True  # A's armed token survived


def test_plan_refused_when_the_clients_share_is_all_armed() -> None:
    b = ConfirmationBroker(300, max_pending=16, max_per_client=2)
    for op in ("a", "b"):
        assert b.arm(b.plan("shell_exec", op, client_id="A").token, "A")
    with pytest.raises(TooManyPending):
        b.plan("shell_exec", "c", client_id="A")
    assert b.pending() == 2  # nothing was changed
    assert b.consume("shell_exec", "a", "A") and b.consume("shell_exec", "b", "A")


def test_plan_refused_when_the_store_is_all_armed() -> None:
    b = ConfirmationBroker(300, max_pending=4, max_per_client=4)
    for i in range(4):
        assert b.arm(b.plan("shell_exec", "op", client_id=f"c{i}").token, f"c{i}")
    with pytest.raises(TooManyPending):
        b.plan("shell_exec", "op", client_id="late")
    assert b.pending() == 4
    for i in range(4):
        assert b.consume("shell_exec", "op", f"c{i}") is True


def test_unarmed_tokens_are_still_evicted_across_clients_before_armed_ones() -> None:
    now = [0.0]
    b = ConfirmationBroker(300, clock=lambda: now[0], max_pending=4, max_per_client=4)
    armed = b.plan("shell_exec", "keep", client_id="A").token
    assert b.arm(armed, "A")
    for i in range(10):
        now[0] += 0.01
        b.plan("shell_exec", f"plan {i}", client_id=f"c{i}")
    assert b.pending() == 4
    assert b.consume("shell_exec", "keep", "A") is True


def _on_settings(tmp_path: Path, **update: Any) -> Settings:
    return Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
        confirm_tier3=True,
        confirm_ttl=120,
        **update,
    )


async def test_server_refuses_a_plan_it_cannot_keep(tmp_path: Path) -> None:
    cfg = _on_settings(tmp_path)
    mcp = build_server(cfg)
    mcp.relay.broker = ConfirmationBroker(120, max_pending=4, max_per_client=2)  # type: ignore[attr-defined]
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        plan = text(
            (await mcp.call_tool("shell_exec", {"command": f"rm -rf {tmp_path}/{name}"})).content
        )
        token = re.search(r'token="([A-Za-z0-9_-]+)"', plan).group(1)  # type: ignore[union-attr]
        assert "[armed" in text(
            (await mcp.call_tool("operation_confirm", {"token": token})).content
        )
    (tmp_path / "three").mkdir()
    refused = await mcp.call_tool("shell_exec", {"command": f"rm -rf {tmp_path}/three"})
    body = text(refused.content)
    assert body.startswith("[REFUSED tier 3 (IRREVERSIBLE): too many pending confirmations")
    assert "token=" not in body and refused.is_error is True
    assert (tmp_path / "three").exists()
    rec = [r for r in audit_lines(Path(cfg.audit_path)) if "three" in r["args"].get("command", "")]
    assert [(r.get("action"), r["denied"]) for r in rec] == [("confirm_full", True)]
    # The confirmed calls still run.
    ran = await mcp.call_tool("shell_exec", {"command": f"rm -rf {tmp_path}/one"})
    assert text(ran.content).startswith("[exit 0]") and not (tmp_path / "one").exists()


# --- CF-8: a confirmed call the lane did not start ---------------------------------


async def _wait_for(predicate: Any, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.01)


async def _plan_and_arm(mcp: Any, command: str) -> None:
    plan = text((await mcp.call_tool("shell_exec", {"command": command})).content)
    token = re.search(r'token="([A-Za-z0-9_-]+)"', plan).group(1)  # type: ignore[union-attr]
    assert "[armed" in text((await mcp.call_tool("operation_confirm", {"token": token})).content)


async def test_confirmed_call_refused_by_a_full_queue_asks_for_a_new_confirmation(
    tmp_path: Path,
) -> None:
    cfg = _on_settings(tmp_path, max_concurrent_calls=1, max_queued_calls=0)
    mcp = build_server(cfg)
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    (tmp_path / "cache").mkdir()
    script = tmp_path / "wipe.sh"
    script.write_text(f"rm -rf {tmp_path}/cache\n")
    command = f"sh {script}"
    await _plan_and_arm(mcp, command)

    busy = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1"}))
    await _wait_for(lambda: lane.in_flight == 1)
    refused = await mcp.call_tool("shell_exec", {"command": command})
    body = text(refused.content)
    assert body == (
        "[REFUSED - not started: every execution slot is busy and 0 calls already wait "
        "(RELAY_SHELL_MAX_QUEUED_CALLS); its Tier-3 confirmation was used; re-issue it "
        "later and confirm again]"
    )
    assert refused.is_error is True
    await busy
    assert (tmp_path / "cache").exists()

    records = [r for r in audit_lines(Path(cfg.audit_path)) if r["tool"] == "shell_exec"]
    full = [r for r in records if r.get("action") == "queue_full"]
    assert len(full) == 1 and full[0]["confirm_consumed"] is True
    assert list(full[0]["content"]["bound"]) == [str(script)]
    # The retry is challenged again: the token was used.
    retry = text((await mcp.call_tool("shell_exec", {"command": command})).content)
    assert "CONFIRM REQUIRED" in retry


async def test_confirmed_call_cancelled_while_queued_is_marked(tmp_path: Path) -> None:
    cfg = _on_settings(tmp_path, max_concurrent_calls=1)
    mcp = build_server(cfg)
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    (tmp_path / "cache").mkdir()
    command = f"rm -rf {tmp_path}/cache"
    await _plan_and_arm(mcp, command)
    busy = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1"}))
    await _wait_for(lambda: lane.in_flight == 1)
    queued = asyncio.create_task(mcp.call_tool("shell_exec", {"command": command}))
    await _wait_for(lambda: lane.queued == 1)
    queued.cancel()
    with pytest.raises(asyncio.CancelledError):
        await queued
    await busy
    assert (tmp_path / "cache").exists()
    records = [
        r for r in audit_lines(Path(cfg.audit_path)) if r.get("action") == "cancelled_queued"
    ]
    assert len(records) == 1 and records[0]["confirm_consumed"] is True


_LANE_RECORD_KEYS = {
    "ts",
    "tool",
    "tier",
    "denied",
    "args",
    "output_sha256",
    "output_len",
    "exit_code",
    "action",
}


@pytest.mark.parametrize("confirm", [False, True])
async def test_unconfirmed_lane_refusal_records_are_unchanged(
    tmp_path: Path, confirm: bool
) -> None:
    # Broker off, or on for a call that used no token: the same record shape and
    # text as before (no confirm_consumed, no content).
    cfg = _on_settings(tmp_path, max_concurrent_calls=1, max_queued_calls=0).model_copy(
        update={"confirm_tier3": confirm}
    )
    mcp = build_server(cfg)
    lane = mcp.relay.lane  # type: ignore[attr-defined]
    busy = asyncio.create_task(mcp.call_tool("shell_exec", {"command": "sleep 1"}))
    await _wait_for(lambda: lane.in_flight == 1)
    refused = await mcp.call_tool("shell_exec", {"command": "echo hi"})
    assert text(refused.content) == (
        "[REFUSED - not started: every execution slot is busy and 0 calls already wait "
        "(RELAY_SHELL_MAX_QUEUED_CALLS); retry later]"
    )
    await busy
    full = [r for r in audit_lines(Path(cfg.audit_path)) if r.get("action") == "queue_full"]
    assert len(full) == 1 and set(full[0]) == _LANE_RECORD_KEYS
