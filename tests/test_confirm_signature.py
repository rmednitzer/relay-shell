"""ADR 0015: operator approval of Tier-3 confirmations with SSH signatures.

Keys are generated per test with asyncssh (synthetic; nothing leaves tmp_path).
The guards cover the verifier (namespace, exact challenge, allowed keys, strict
file loading), the broker (only a signed approval arms, client binding and
expiry kept) and the server wiring (plan shows the challenge, the arm record
names the approver, a forged or reused signature does not execute anything).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import asyncssh
import pytest

from helpers import text as _text
from relay_shell.approval import (
    CHALLENGE_ARGS_CHARS,
    CHALLENGE_PREFIX,
    MAX_SIGNATURE_CHARS,
    NAMESPACE,
    ChallengeTooLarge,
    SignatureVerifier,
    build_challenge,
    signature_namespace,
)
from relay_shell.broker import ConfirmationBroker
from relay_shell.config import Settings
from relay_shell.redaction import _REDACT_SCAN_MARGIN
from relay_shell.server import build_server

# --- fixtures ------------------------------------------------------------


def _key() -> asyncssh.SSHKey:
    return asyncssh.generate_private_key("ssh-ed25519")


def _signers_file(tmp_path: Path, *entries: tuple[str, asyncssh.SSHKey], mode: int = 0o644) -> str:
    path = tmp_path / "allowed_signers"
    lines = [
        f"{principal} {key.export_public_key('openssh').decode().strip()}"
        for principal, key in entries
    ]
    path.write_text("\n".join(lines) + "\n")
    path.chmod(mode)
    return str(path)


def _sign(key: asyncssh.SSHKey, data: str, namespace: str = NAMESPACE) -> str:
    return asyncssh.create_sshsig(key, data.encode(), namespace=namespace).decode()


class _Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _challenge(token: str = "tok", op: str = "ab" * 32) -> str:
    return build_challenge(
        token=token,
        tool="shell_exec",
        args={"command": "rm -rf /srv/old", "cwd": "/"},
        op_hash=op,
        expires="2026-11-23T20:41:00Z",
        server="relay",
    )


# --- challenge line ------------------------------------------------------


def test_challenge_is_one_ascii_line_naming_the_operation() -> None:
    line = _challenge()
    assert line.startswith(CHALLENGE_PREFIX)
    assert "\n" not in line and "\r" not in line
    line.encode("ascii")  # signed bytes survive copy/paste unchanged
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert body["tool"] == "shell_exec"
    assert "rm -rf /srv/old" in body["args"]
    assert body["op"] == "ab" * 32
    assert body["exp"] == "2026-11-23T20:41:00Z"
    assert body["server"] == "relay"
    assert len(body["id"]) == 12


def test_challenge_truncates_long_args_but_keeps_the_binding() -> None:
    """Long data arguments are cut at the bound with a marker; what runs is not (R4)."""
    line = build_challenge(
        token="t",
        tool="shell_exec",
        args={"command": "rm -rf /srv/old", "env_json": "x" * 50_000},
        op_hash="cd" * 32,
        expires="e",
        server="s",
    )
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert body["args"].startswith('{"command":"rm -rf /srv/old",')
    assert body["args"].endswith("[truncated; bound by op]")
    assert body["op"] == "cd" * 32
    assert len(line) < 6000
    with pytest.raises(ChallengeTooLarge):
        build_challenge(
            token="t",
            tool="shell_exec",
            args={"command": "x" * 50_000},
            op_hash="cd" * 32,
            expires="e",
            server="s",
        )


def test_challenge_states_how_many_spans_were_redacted() -> None:
    """CF-1: when redaction altered the arguments the operator signs, the line says so.

    Without a count the line is byte-identical to before (no ``redacted`` key)."""
    assert "redacted" not in json.loads(_challenge()[len(CHALLENGE_PREFIX) :])
    common = {
        "token": "tok",
        "tool": "shell_exec",
        "args": {"command": "curl -H Authorization:[REDACTED] http://h/;rm -rf /srv/old"},
        "op_hash": "ab" * 32,
        "expires": "2026-11-23T20:41:00Z",
        "server": "relay",
    }
    line = build_challenge(**common, redacted=2)
    line.encode("ascii")
    assert "\n" not in line
    assert json.loads(line[len(CHALLENGE_PREFIX) :])["redacted"] == 2
    assert line == build_challenge(**common, redacted=2)  # deterministic
    assert build_challenge(**common, redacted=0) == build_challenge(**common)


# --- signature parsing ---------------------------------------------------


def test_signature_namespace_reads_the_header() -> None:
    key = _key()
    assert signature_namespace(_sign(key, "x")) == NAMESPACE
    assert signature_namespace(_sign(key, "x", namespace="git")) == "git"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not a signature",
        "-----BEGIN SSH SIGNATURE-----\n!!!\n-----END SSH SIGNATURE-----",
        "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----",  # magic only
        "-----BEGIN SSH SIGNATURE-----\nQUFBQUFBQUFBQUFB\n-----END SSH SIGNATURE-----",
        "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAf////8=\n-----END SSH SIGNATURE-----",
    ],
)
def test_signature_namespace_rejects_malformed(bad: str) -> None:
    assert signature_namespace(bad) is None


# --- verifier ------------------------------------------------------------


def test_verifier_accepts_the_operator_signature(tmp_path: Path) -> None:
    key = _key()
    v = SignatureVerifier(_signers_file(tmp_path, ("operator@example", key)))
    line = _challenge()
    assert v.verify(line, _sign(key, line)) == "operator@example"
    # The same line saved with a trailing LF or CRLF is the same approval.
    assert v.verify(line, _sign(key, line + "\n")) == "operator@example"
    assert v.verify(line, _sign(key, line + "\r\n")) == "operator@example"
    assert v.describe()[0]["principal"] == "operator@example"
    assert v.describe()[0]["fingerprint"].startswith("SHA256:")


def test_verifier_refuses_everything_else(tmp_path: Path) -> None:
    key, stranger = _key(), _key()
    v = SignatureVerifier(_signers_file(tmp_path, ("operator@example", key)))
    line = _challenge()
    other = _challenge(token="other-token")
    good = _sign(key, line)
    assert v.verify(line, _sign(key, line, namespace="git")) is None  # wrong purpose
    assert v.verify(line, _sign(key, "file", namespace=NAMESPACE)) is None  # other data
    assert v.verify(other, good) is None  # a signature for one challenge only
    assert v.verify(line, _sign(stranger, line)) is None  # key not allowed
    assert v.verify(line, "") is None
    assert v.verify(line, good.replace("A", "B", 1)) is None  # tampered
    assert v.verify(line, good + " " * MAX_SIGNATURE_CHARS) is None  # oversize
    assert v.verify(line + " ", good) is None  # not the issued line


def test_verifier_with_namespace_restricted_entry(tmp_path: Path) -> None:
    key = _key()
    path = tmp_path / "allowed_signers"
    pub = key.export_public_key("openssh").decode().strip()
    path.write_text(f'operator@example namespaces="{NAMESPACE}" {pub}\n')
    path.chmod(0o644)
    v = SignatureVerifier(str(path))
    line = _challenge()
    assert v.verify(line, _sign(key, line)) == "operator@example"


@pytest.mark.parametrize(
    ("content", "mode", "message"),
    [
        (None, 0o644, "No such file"),
        ("", 0o644, "no entries"),
        ("# only a comment\n", 0o644, "no entries"),
        ("operator@example ssh-ed25519 not-base64\n", 0o644, ":1:"),
        ("*@example {pub}\n", 0o644, "plain names"),
        ("!evil,ok {pub}\n", 0o644, "plain names"),
        ("ca@example cert-authority {pub}\n", 0o644, "cert-authority"),
        ("operator@example {pub}\n", 0o664, "writable by group or other"),
        ("operator@example {pub}\n", 0o646, "writable by group or other"),
    ],
)
def test_verifier_fails_fast_on_ambiguous_files(
    tmp_path: Path, content: str | None, mode: int, message: str
) -> None:
    path = tmp_path / "allowed_signers"
    if content is not None:
        pub = _key().export_public_key("openssh").decode().strip()
        path.write_text(content.replace("{pub}", pub))
        path.chmod(mode)
    with pytest.raises(ValueError, match=re.escape(message)):
        SignatureVerifier(str(path))


def test_verifier_requires_a_path() -> None:
    with pytest.raises(ValueError, match="CONFIRM_ALLOWED_SIGNERS"):
        SignatureVerifier("")


# --- broker --------------------------------------------------------------


def _signed_broker(tmp_path: Path, key: asyncssh.SSHKey) -> tuple[ConfirmationBroker, _Clock]:
    clock = _Clock()
    v = SignatureVerifier(_signers_file(tmp_path, ("operator@example", key)))
    return ConfirmationBroker(60, clock=clock, verifier=v.verify), clock


def _describe(token: str, op_hash: str) -> str:
    return _challenge(token=token, op=op_hash)


def test_broker_arms_only_with_a_signature(tmp_path: Path) -> None:
    key = _key()
    broker, _ = _signed_broker(tmp_path, key)
    assert broker.requires_signature
    ch = broker.plan("shell_exec", "rm -rf /x", "client-a", describe=_describe)
    assert ch.text.startswith(CHALLENGE_PREFIX)
    assert broker.arm(ch.token, "client-a") is False  # the client alone cannot arm
    assert broker.consume("shell_exec", "rm -rf /x", "client-a") is False
    assert broker.arm_signed(ch.token, "client-a", _sign(key, ch.text)) == "operator@example"
    assert broker.consume("shell_exec", "rm -rf /x", "client-a") is True
    assert broker.consume("shell_exec", "rm -rf /x", "client-a") is False  # single use


def test_broker_signature_for_one_plan_does_not_arm_another(tmp_path: Path) -> None:
    key = _key()
    broker, _ = _signed_broker(tmp_path, key)
    benign = broker.plan("shell_exec", "rm -rf /tmp/x", "c", describe=_describe)
    harmful = broker.plan("shell_exec", "rm -rf /srv", "c", describe=_describe)
    assert broker.arm_signed(harmful.token, "c", _sign(key, benign.text)) is None
    assert broker.consume("shell_exec", "rm -rf /srv", "c") is False


def test_broker_signed_arm_keeps_client_binding_and_expiry(tmp_path: Path) -> None:
    key = _key()
    broker, clock = _signed_broker(tmp_path, key)
    ch = broker.plan("shell_exec", "rm -rf /x", "client-a", describe=_describe)
    sig = _sign(key, ch.text)
    assert broker.arm_signed(ch.token, "client-b", sig) is None  # foreign client
    assert broker.check_signature(ch.token, "client-a", sig) == "operator@example"
    clock.t += 61
    assert broker.arm_signed(ch.token, "client-a", sig) is None  # expired
    assert broker.check_signature(ch.token, "client-a", sig) is None


def test_check_signature_does_not_arm(tmp_path: Path) -> None:
    key = _key()
    broker, _ = _signed_broker(tmp_path, key)
    ch = broker.plan("shell_exec", "rm -rf /x", "", describe=_describe)
    assert broker.check_signature(ch.token, "", _sign(key, ch.text)) == "operator@example"
    assert broker.consume("shell_exec", "rm -rf /x", "") is False


def test_client_mode_broker_is_unchanged() -> None:
    broker = ConfirmationBroker(60)
    assert not broker.requires_signature
    ch = broker.plan("shell_exec", "rm -rf /x", describe=_describe)
    assert ch.text == ""  # no challenge line without a verifier
    assert broker.arm_signed(ch.token, "", "sig") is None
    assert broker.arm(ch.token) is True


# --- settings ------------------------------------------------------------


def test_settings_validate_signature_approval(tmp_path: Path) -> None:
    base = {"audit_path": str(tmp_path / "a.jsonl"), "transport": "stdio"}
    with pytest.raises(ValueError, match="requires confirm_tier3=true"):
        Settings(**base, confirm_approval="signature", confirm_allowed_signers="/x")
    with pytest.raises(ValueError, match="requires confirm_allowed_signers"):
        Settings(**base, confirm_tier3=True, confirm_approval="signature")
    with pytest.raises(ValueError, match="confirm_approval must be one of"):
        Settings(**base, confirm_approval="operator")
    assert Settings(**base).confirm_approval == "client"


# --- server wiring -------------------------------------------------------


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


def _records(path: str) -> list[dict]:
    return [json.loads(ln) for ln in Path(path).read_text().splitlines() if ln.strip()]


def _plan(text: str) -> tuple[str, str]:
    token_m = re.search(r'token="([A-Za-z0-9_-]+)"', text)
    line = next((ln for ln in text.splitlines() if ln.startswith(CHALLENGE_PREFIX)), None)
    assert token_m and line, text
    return token_m.group(1), line


async def test_server_signed_approval_end_to_end(tmp_path: Path) -> None:
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)
    victim = tmp_path / "victim.txt"
    victim.write_text("data")
    secret = "hunter2-" + "s3cr3t" * 3
    cmd = f"DB_PASSWORD={secret} rm -rf {victim}"

    r1 = _text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert "operator's signed approval" in r1 and "ssh-keygen -Y sign" in r1
    token, line = _plan(r1)
    assert secret not in line, "the challenge shows redacted arguments only"
    assert victim.exists()

    # The client alone cannot arm it, with or without a made-up signature.
    missing = await mcp.call_tool("operation_confirm", {"token": token})
    assert "operator approval required" in _text(missing.content)
    assert missing.is_error
    forged = _sign(_key(), line)
    invalid = await mcp.call_tool("operation_confirm", {"token": token, "signature": forged})
    assert "does not verify" in _text(invalid.content)
    assert invalid.is_error
    r4 = _text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert "CONFIRM REQUIRED" in r4 and victim.exists()

    # The operator signs the newest challenge; that arms exactly this call.
    token, line = _plan(r4)
    good = _sign(key, line + "\n")
    armed = await mcp.call_tool("operation_confirm", {"token": token, "signature": good})
    assert "armed by operator@example" in _text(armed.content)
    assert not armed.is_error
    r6 = _text((await mcp.call_tool("shell_exec", {"command": cmd})).content)
    assert "CONFIRM REQUIRED" not in r6
    assert not victim.exists()

    recs = _records(cfg.audit_path)
    arms = [r for r in recs if r["tool"] == "operation_confirm"]
    assert [r["args"]["approver"] for r in arms] == ["", "", "operator@example"]
    assert all(len(r["args"]["token_sha256"]) == 12 for r in arms)
    raw = Path(cfg.audit_path).read_text()
    assert token not in raw and good.splitlines()[1] not in raw
    assert ("shell_exec", "confirm_execute") in [(r["tool"], r.get("action")) for r in recs]

    # A replayed signature does not arm the next plan of the same command.
    r7 = _text((await mcp.call_tool("shell_exec", {"command": f"rm -rf {victim}"})).content)
    token2, _ = _plan(r7)
    replay = await mcp.call_tool("operation_confirm", {"token": token2, "signature": good})
    assert "does not verify" in _text(replay.content)
    assert replay.is_error


async def test_server_challenge_shows_what_runs(tmp_path: Path) -> None:
    """CF-1: the signed line is not capped at the audit record's 500 characters, a
    secret-shaped span cannot hide a glued command, and the line counts redactions."""
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)
    victim = tmp_path / "victim"
    victim.mkdir()

    long_cmd = "echo " + "x" * 600 + f"; rm -rf {victim}"
    _, line = _plan(_text((await mcp.call_tool("shell_exec", {"command": long_cmd})).content))
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert f"; rm -rf {victim}" in body["args"]
    assert "redacted" not in body

    secret = "Zq7xK9pLm2Vb" * 2
    glued = f"curl -sH Authorization:{secret} http://127.0.0.1:9/;rm -rf {victim}"
    _, line = _plan(_text((await mcp.call_tool("shell_exec", {"command": glued})).content))
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert secret not in line
    assert f"http://127.0.0.1:9/;rm -rf {victim}" in body["args"]
    assert body["redacted"] == 1

    wrapped = f'echo --password "$(rm -rf {victim})"'
    _, line = _plan(_text((await mcp.call_tool("shell_exec", {"command": wrapped})).content))
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert f"$(rm -rf {victim})" in body["args"]
    assert victim.exists()


@pytest.mark.parametrize("with_cookie", [False, True])
async def test_signed_curl_shows_the_target_and_masks_only_the_cookie(
    tmp_path: Path, with_cookie: bool
) -> None:
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", _key())))
    mcp = build_server(cfg)
    display, operations = set(), set()
    for name in ("first", "second"):
        target = f"https://{name}.example.invalid/path?q=one"
        cookie = " -b sid=SAMPLE" if with_cookie else ""
        command = f"true || curl --data-urlencode -b{cookie} '{target}'; printf 'rm -rf'"
        result = await mcp.call_tool("shell_exec", {"command": command})
        _, line = _plan(_text(result.content))
        body = json.loads(line[len(CHALLENGE_PREFIX) :])
        record = _records(cfg.audit_path)[-1]
        assert record["action"] == "confirm_plan"
        expected = command.replace("sid=SAMPLE", "[REDACTED]")
        assert json.loads(body["args"])["command"] == record["args"]["command"] == expected
        assert body.get("redacted", 0) == int(with_cookie)
        assert "SAMPLE" not in line and "SAMPLE" not in json.dumps(record)
        display.add(body["args"])
        operations.add(body["op"])
    assert len(display) == len(operations) == 2


async def test_positional_credentials_are_hidden_but_still_bound(tmp_path: Path) -> None:
    """AU-6r: the same masked command can represent two different operations."""
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", _key())))
    mcp = build_server(cfg)
    operations = set()
    for sample in ("first-sample", "other-sample"):
        # The command is only planned. The conditional also skips the program
        # if a regression ever bypasses the intended confirmation step.
        command = f"true || htpasswd -nb alice '{sample}'; printf 'rm -rf'"
        result = await mcp.call_tool("shell_exec", {"command": command})
        _, line = _plan(_text(result.content))
        body = json.loads(line[len(CHALLENGE_PREFIX) :])
        record = _records(cfg.audit_path)[-1]
        assert record["action"] == "confirm_plan"
        assert sample not in line and sample not in json.dumps(record)
        expected = "true || htpasswd -nb alice [REDACTED]; printf 'rm -rf'"
        assert json.loads(body["args"])["command"] == record["args"]["command"] == expected
        assert body["redacted"] == 1
        operations.add(body["op"])
    assert len(operations) == 2


@pytest.mark.parametrize("field", ["command", "script", "stdin"])
async def test_signed_plan_requires_a_complete_scan(tmp_path: Path, field: str) -> None:
    """A small redacted rendering does not prove that the entire input was scanned."""
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", _key())))
    mcp = build_server(cfg)
    broker = mcp.relay.broker  # type: ignore[attr-defined]
    tool = "shell_script" if field == "script" else "shell_exec"
    # The literal text in printf is Tier 3. No command in this fixture mutates state.
    prefix = "true || htpasswd -nb alice " if field == "command" else "token="
    suffix = "; printf 'rm -rf'"
    limit = CHALLENGE_ARGS_CHARS + _REDACT_SCAN_MARGIN
    fits = "x" * (limit - len(prefix) - len(suffix))
    args = {"command": "true"} if field == "stdin" else {}
    for extra in (1, len(suffix) + 1):
        args[field] = prefix + fits + "x" * extra + suffix
        result = await mcp.call_tool(tool, args)
        body = _text(result.content)
        assert result.is_error and body.startswith("[REFUSED tier 3")
        assert CHALLENGE_PREFIX not in body and 'token="' not in body
        assert broker.pending() == 0
        record = _records(cfg.audit_path)[-1]
        assert record["denied"] and record["action"] == "confirm_too_large"
        assert "x" * 50 not in body + json.dumps(record)

    args[field] = prefix + fits + suffix
    _, line = _plan(_text((await mcp.call_tool(tool, args)).content))
    plan = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert json.loads(plan["args"])[field] == prefix + "[REDACTED]" + suffix
    assert plan["redacted"] == 1 and broker.pending() == 1


async def test_server_info_reports_signers(tmp_path: Path) -> None:
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)
    info = json.loads(_text((await mcp.call_tool("server_info", {})).content))
    confirm = info["config"]["confirm"] if "config" in info else info["confirm"]
    assert confirm["approval"] == "signature"
    assert confirm["signers"][0]["principal"] == "operator@example"
    assert confirm["signers"][0]["fingerprint"] == key.get_fingerprint("sha256")


def test_server_refuses_to_start_with_a_bad_signers_file(tmp_path: Path) -> None:
    path = tmp_path / "allowed_signers"
    path.write_text("operator@example ssh-ed25519 broken\n")
    os.chmod(path, 0o644)
    with pytest.raises(ValueError, match="allowed signers"):
        build_server(_signed_settings(tmp_path, str(path)))


# --- Review R4: what runs is always in the signed line ----------------------------------


async def test_padding_in_env_json_cannot_push_the_script_out_of_the_challenge(
    tmp_path: Path,
) -> None:
    """R4: arguments render alphabetically no more; `script` comes first and whole, and
    padding in `env_json` is cut, with a marker, at the data cap."""
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)
    victim = tmp_path / "victim"
    victim.mkdir()
    script = f"rm -rf {victim}"
    # Ancillary data can legitimately exceed the scan window.
    env = json.dumps({"PAD": "A" * 25_000, "API_TOKEN": "SyntheticToken123"})
    res = await mcp.call_tool("shell_script", {"script": script, "env_json": env})
    _, line = _plan(_text(res.content))
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert body["args"].startswith(json.dumps({"script": script}, separators=(",", ":"))[:-1])
    args = body["args"]
    assert '"env_json":"{\\"PAD\\": \\"AAAA' in args and "...(+" in args
    assert len(line) < 4096 + 1024
    assert victim.exists()

    # The same padding in a key that sorts before `script` cannot hide it either.
    res = await mcp.call_tool("shell_script", {"script": script, "cwd": "", "env_json": env})
    assert script in json.loads(_plan(_text(res.content))[1][len(CHALLENGE_PREFIX) :])["args"]


async def test_a_script_too_long_for_the_challenge_is_refused(tmp_path: Path) -> None:
    """R4: what runs is never signed cut. Over the bound, the plan is refused (fail closed):
    no token, nothing runs, `isError`, audited `confirm_too_large`."""
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)
    victim = tmp_path / "victim"
    victim.mkdir()
    script = "\n".join([": padding line"] * 400 + [f"rm -rf {victim}"])
    res = await mcp.call_tool("shell_script", {"script": script})
    body = _text(res.content)
    assert body.startswith("[REFUSED tier 3 (IRREVERSIBLE): the command, script or target")
    assert "more than the 4096 a signed challenge shows" in body
    assert "token=" not in body and CHALLENGE_PREFIX not in body
    assert res.is_error is True
    assert victim.exists()
    rec = _records(cfg.audit_path)[-1]
    assert (rec["action"], rec["denied"], rec["tier"]) == ("confirm_too_large", True, 3)

    # A long command is refused the same way; one that fits is planned as before.
    long_cmd = "echo " + "x" * 4200 + f"; rm -rf {victim}"
    res = await mcp.call_tool("shell_exec", {"command": long_cmd})
    assert _text(res.content).startswith("[REFUSED tier 3") and res.is_error is True
    fits = "echo " + "x" * 3800 + f"; rm -rf {victim}"
    _, line = _plan(_text((await mcp.call_tool("shell_exec", {"command": fits})).content))
    assert fits in json.loads(line[len(CHALLENGE_PREFIX) :])["args"]
    assert victim.exists()


@pytest.mark.parametrize("lines", [400, 2000])
async def test_a_long_script_without_signature_approval_is_unchanged(
    tmp_path: Path, lines: int
) -> None:
    """R4 is signature mode only: the token-only broker plans a long script as before."""
    cfg = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
        confirm_tier3=True,
        confirm_ttl=300,
    )
    mcp = build_server(cfg)
    victim = tmp_path / "victim"
    victim.mkdir()
    script = "\n".join([": padding line"] * lines + [f"rm -rf {victim}"])
    body = _text((await mcp.call_tool("shell_script", {"script": script})).content)
    assert body.startswith("[CONFIRM REQUIRED tier 3") and 'token="' in body
    assert victim.exists()


async def test_sudo_stdin_is_hidden_in_audit_and_signed_view(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)

    async def no_exec(*args: object, **kwargs: object) -> None:
        pytest.fail("a plan must not launch a command")

    monkeypatch.setattr("relay_shell.server.run_command", no_exec)
    args = {"command": "sudo -S reboot", "stdin": "SAMPLE VALUE\necho visible\n"}
    _, line = _plan(_text((await mcp.call_tool("shell_exec", args)).content))
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert body["redacted"] == 1 and "SAMPLE" not in line
    assert "whitespace" in body["mask_warning"]
    assert json.loads(body["args"])["stdin"] == "[REDACTED]\necho visible\n"
    assert "SAMPLE" not in Path(cfg.audit_path).read_text()
    assert _records(cfg.audit_path)[-1]["action"] == "confirm_plan"


@pytest.mark.parametrize(
    ("value", "warn"),
    [
        ("SAMPLE", False),
        ("SAMPLE VALUE", True),
        ("SAMPLE;echo", True),
        ("SAMPLE\tVALUE", True),
        ("SAMPLE | next", True),
    ],
)
async def test_signature_warns_about_a_mask_over_whitespace_or_syntax(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str, warn: bool
) -> None:
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)

    async def no_exec(*args: object, **kwargs: object) -> None:
        pytest.fail("the command in a plan must not run")

    monkeypatch.setattr("relay_shell.server.run_command", no_exec)
    args = {"command": "sh", "stdin": f'x=token: reboot\necho --token "{value}"\n'}
    token, line = _plan(_text((await mcp.call_tool("shell_exec", args)).content))
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert "reboot" in body["args"] and "SAMPLE" not in line
    assert "SAMPLE" not in Path(cfg.audit_path).read_text()
    assert body["redacted"] == 1 and ("mask_warning" in body) is warn
    if warn:
        assert "whitespace" in body["mask_warning"]
        changed = line.replace("whitespace", "spaces")
        bad = _sign(key, changed)
        result = await mcp.call_tool("operation_confirm", {"token": token, "signature": bad})
        assert "does not verify" in _text(result.content)


async def test_signed_mask_warning_distinguishes_a_literal_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def no_exec(*args: object, **kwargs: object) -> None:
        pytest.fail("the command in a plan must not run")

    monkeypatch.setattr("relay_shell.server.run_command", no_exec)
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)
    args = {"command": """sh -c 'echo --token "SAMPLE VALUE"; reboot'"""}
    _, nested = _plan(_text((await mcp.call_tool("shell_exec", args)).content))
    assert "mask_warning" in json.loads(nested[len(CHALLENGE_PREFIX) :])
    assert "SAMPLE" not in nested and "reboot" in nested

    for value, expected in (("SAMPLE VALUE", True), ("[REDACTED]", False)):
        args = {"command": f'echo --token "{value}"; reboot'}
        _, line = _plan(_text((await mcp.call_tool("shell_exec", args)).content))
        body = json.loads(line[len(CHALLENGE_PREFIX) :])
        assert ("mask_warning" in body) is expected
        assert "SAMPLE" not in line


async def test_warning_only_for_actual_replacements_in_effect_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def no_exec(*args: object, **kwargs: object) -> None:
        pytest.fail("the command in a plan must not run")

    monkeypatch.setattr("relay_shell.server.run_command", no_exec)
    key = _key()
    cfg = _signed_settings(tmp_path, _signers_file(tmp_path, ("operator@example", key)))
    mcp = build_server(cfg)
    # Environment data is bound but is outside the displayed effect group.
    args = {"command": "echo '[REDACTED]'; reboot", "env_json": '{"TOKEN":"SAMPLE VALUE"}'}
    _, line = _plan(_text((await mcp.call_tool("shell_exec", args)).content))
    body = json.loads(line[len(CHALLENGE_PREFIX) :])
    assert "SAMPLE" not in line and body["redacted"] == 1
    assert "mask_warning" not in body
