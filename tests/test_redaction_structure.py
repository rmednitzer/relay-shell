"""PATTERNS_VERSION 19: redaction never hides shell structure, and covers more shapes.

AU-1: the bare ``Authorization:`` value ran to the end of the line, and the other bare
values ran through ``>``, ``$(``, backticks and ``)``, so a command glued to a secret
vanished from the audit record and from the signed confirmation challenge.
CF-1: a quoted value or a fake key block could wrap a sub-command in a secret-shaped
span. AU-6: secret shapes that reached the record verbatim. Review R1-R3: a backslash in
a bare password, a quoted header value over 4096 characters, and literal data fields
(`env_json`) lexed as shell. Synthetic secrets only.
"""

from __future__ import annotations

import time
from collections import Counter
from pathlib import Path

import pytest

from helpers import audit_lines
from relay_shell import patterns
from relay_shell.config import Settings
from relay_shell.redaction import (
    SHELL_FIELDS,
    _scrub_str,
    redact,
    redact_args,
    redact_args_counted,
    redact_counted,
)
from relay_shell.server import _shell_fields, build_server

SECRET = "Zq7xK9pLm2Vb"
# Shell syntax a redacted span must never swallow (`$(` counts as `$` and `(`).
_SYNTAX = ";&|<>()`$\n\t"


def _syntax(text: str) -> Counter[str]:
    return Counter(c for c in text if c in _SYNTAX)


# --- AU-1: a command glued to a secret stays visible ---------------------------------


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        (
            "curl -sH Authorization:x http://127.0.0.1:9/;rm -rf /tmp/victim",
            "curl -sH Authorization:[REDACTED] http://127.0.0.1:9/;rm -rf /tmp/victim",
        ),
        (
            "curl -H Authorization:x http://h&&rm -rf /srv",
            "curl -H Authorization:[REDACTED] http://h&&rm -rf /srv",
        ),
        ("curl -H Authorization:x http://h|sh", "curl -H Authorization:[REDACTED] http://h|sh"),
        ("curl -H Authorization:x http://h&", "curl -H Authorization:[REDACTED] http://h&"),
        (
            "curl -H Authorization:x http://h>/etc/passwd",
            "curl -H Authorization:[REDACTED] http://h>/etc/passwd",
        ),
        (
            "curl -H Authorization:x$(rm -rf /srv)",
            "curl -H Authorization:[REDACTED]$(rm -rf /srv)",
        ),
        ("curl -H Authorization:x`rm -rf /srv`", "curl -H Authorization:[REDACTED]`rm -rf /srv`"),
        ("Authorization: x\trm -rf /srv", "Authorization: [REDACTED]\trm -rf /srv"),
        (
            "(curl -H Proxy-Authorization:x http://h)",
            "(curl -H Proxy-Authorization:[REDACTED] http://h)",
        ),
        (
            "curl -H Authorization:x -X DELETE https://api.example.com/db",
            "curl -H Authorization:[REDACTED] -X DELETE https://api.example.com/db",
        ),
        ("echo token=x>/etc/passwd", "echo token=[REDACTED]>/etc/passwd"),
        ("echo token=x$(rm -rf /srv)", "echo token=[REDACTED]$(rm -rf /srv)"),
        ("echo token=x`rm -rf /srv`", "echo token=[REDACTED]`rm -rf /srv`"),
        ("echo token=x)", "echo token=[REDACTED])"),
        ("echo token=x<in", "echo token=[REDACTED]<in"),
        ("cmd --password x>/etc/shadow", "cmd --password [REDACTED]>/etc/shadow"),
        ("mysql -pab$(id) db", "mysql -p[REDACTED]$(id) db"),
        ("curl http://u:p@h;ssh${IFS}root@box", "curl http://[REDACTED];ssh${IFS}root@box"),
        # The quote-closed value alternative is checked against the real quoting: the `;`
        # here is live (the quotes after it are an empty string), so the value ends there.
        ("echo DB_PASSWORD=ab;reboot;echo''", "echo DB_PASSWORD=[REDACTED];reboot;echo''"),
        # An apostrophe in a here-document body or a comment does not open a quote.
        (
            "cat <<EOF\nit's\nEOF\ntoken=x;reboot;echo'x'",
            "cat <<EOF\nit's\nEOF\ntoken=[REDACTED];reboot;echo'x'",
        ),
        (
            "# it's a comment\ntoken=x;reboot;echo'x'",
            "# it's a comment\ntoken=[REDACTED];reboot;echo'x'",
        ),
    ],
)
def test_a_glued_command_stays_visible(command: str, expected: str) -> None:
    assert redact(command) == expected


# --- CF-1: a secret-shaped span cannot wrap a sub-command ----------------------------


def test_a_fake_key_block_does_not_hide_the_commands_inside_it() -> None:
    command = (
        "echo -----BEGIN PRIVATE KEY----- ; touch T/PWNED ; rm -rf T/cache ; "
        "echo -----END PRIVATE KEY-----"
    )
    out = redact(command)
    assert "touch T/PWNED ; rm -rf T/cache ; echo -----END PRIVATE KEY-----" in out


def test_a_substitution_in_a_quoted_secret_is_shown() -> None:
    command = 'echo --password "$(touch T/PWNED; rm -rf T/cache)"'
    assert redact(command) == command
    # A literal before the substitution is still a secret; the substitution stays.
    assert (
        redact('echo --password "ab$(touch T/PWNED)"')
        == 'echo --password "[REDACTED]$(touch T/PWNED)"'
    )
    assert redact('curl -H "Authorization: Bearer $(cat t)" h') == (
        'curl -H "Authorization: [REDACTED]$(cat t)" h'
    )
    assert redact('mysql -p"$(cat pw)" db') == 'mysql -p"$(cat pw)" db'


def test_quoted_operators_are_still_data() -> None:
    # Inside quotes the operator is part of the secret, so the whole value goes.
    assert redact("echo 'DB_PASSWORD=ab;cd'") == "echo 'DB_PASSWORD=[REDACTED]'"
    assert redact('export SECRET="a b; rm -rf /x"') == 'export SECRET="[REDACTED]"'
    assert redact("token=Sec\\;ret next") == "token=[REDACTED] next"


def test_a_key_block_across_live_lines_keeps_its_lines() -> None:
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
    # Unquoted (stdin, a here-document): each line is replaced, the breaks stay, and a
    # line that is not key material (words with spaces) stays visible.
    fake = f"-----BEGIN PRIVATE KEY-----\n{body}\nreboot now\n{body}\n-----END PRIVATE KEY-----"
    assert redact(fake) == "[REDACTED]\n[REDACTED]\nreboot now\n[REDACTED]\n[REDACTED]"
    heredoc = f"cat > k <<'EOF'\n-----BEGIN PRIVATE KEY-----\n{body}\nEOF\nchmod 600 k"
    assert redact(heredoc) == "cat > k <<'EOF'\n[REDACTED]\n[REDACTED]\nEOF\nchmod 600 k"
    # Quoted, the block is one string and collapses to one placeholder.
    quoted = f"printf '%s' '-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----'"
    assert redact(quoted) == "printf '%s' '[REDACTED]'"


# --- The invariant: redaction keeps every piece of shell syntax ----------------------

_CORPUS = [
    f"curl -sH Authorization:{SECRET} http://127.0.0.1:9/;rm -rf /tmp/victim",
    f"curl -H 'Authorization: Bearer {SECRET}' https://h/ | jq . > out.json",
    f'curl -H "Cookie: session={SECRET}" https://h/ && echo ok',
    f"Authorization: Basic {SECRET}\trm -rf /srv",
    f"echo token={SECRET}>/etc/passwd; cat /etc/passwd",
    f"echo token={SECRET}$(rm -rf /srv) `id`",
    f"export API_TOKEN={SECRET}$(rm${{IFS}}-rf${{IFS}}/srv/data)",
    f"DB_PASS={SECRET} ./run.sh 2>&1 | tee log",
    f"ansible-playbook p.yml -e ansible_become_pass={SECRET} || exit 1",
    f"kubectl create secret generic s --from-literal=DB_PASS={SECRET} && kubectl get s",
    f"mysql -uroot -p{SECRET} db < dump.sql",
    f"mysqldump -p{SECRET}$(id) db > out.sql",
    f"sshpass -p {SECRET} ssh h 'uptime'; reboot",
    f"redis-cli -u redis://:{SECRET}@h:6379 FLUSHALL &",
    f"git clone https://u:{SECRET}@example.com/r.git && (cd r; make)",
    f"smbclient //h/share -U admin%{SECRET} -c 'ls' > list",
    f"openssl enc -aes256 -k {SECRET} -in f -out g; shred f",
    f"ssh-keygen -t ed25519 -N {SECRET} -f k && cat k.pub",
    f"keytool -importkeystore -storepass {SECRET} -keypass {SECRET} | tail",
    f"az login -u u -p {SECRET}; az group delete -n rg",
    f"nmcli dev wifi connect ssid password {SECRET} && ping -c1 h",
    f"echo 'machine h login u password {SECRET}' >> ~/.netrc",
    f"vault login hvs.{SECRET}{SECRET} && vault kv get x",
    f"curl 'https://h/?key={SECRET}&x=1' -o f; rm f",
    f"cmd --password {SECRET}`id` --host h",
    f"ConvertTo-SecureString {SECRET} -AsPlainText; Remove-Item -Recurse C:\\data",
    "echo -----BEGIN PRIVATE KEY----- ; rm -rf T/cache ; echo -----END PRIVATE KEY-----",
    'echo --password "$(touch T/PWNED; rm -rf T/cache)"',
    "-----BEGIN PRIVATE KEY-----\n" + "A" * 64 + "\nreboot now\n" + "B" * 20 + "==\n"
    "-----END PRIVATE KEY-----\nchmod 600 k",
]


@pytest.mark.parametrize("command", _CORPUS)
def test_redaction_keeps_every_piece_of_shell_syntax(command: str) -> None:
    out = redact(command)
    assert _syntax(out) == _syntax(command), (command, out)
    assert SECRET not in out


# --- AU-6: more secret shapes ----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"DB_PASS={SECRET} ./run", "DB_PASS=[REDACTED] ./run"),
        (f"export MYSQL_ROOT_PASS={SECRET}", "export MYSQL_ROOT_PASS=[REDACTED]"),
        (f"pass={SECRET}&user=u", "pass=[REDACTED]&user=u"),
        (f'{{"user":"u","pass":"{SECRET}"}}', '{"user":"u","pass":"[REDACTED]"}'),
        (
            f"kubectl create secret generic s --from-literal=DB_PASS={SECRET}",
            "kubectl create secret generic s --from-literal=DB_PASS=[REDACTED]",
        ),
        (
            f"ansible-playbook p.yml -e ansible_become_pass={SECRET}",
            "ansible-playbook p.yml -e ansible_become_pass=[REDACTED]",
        ),
        (f"redis-cli -u redis://:{SECRET}@h:6379", "redis-cli -u redis://[REDACTED]@h:6379"),
        (
            f"curl -H 'Cookie: session={SECRET}' https://h/",
            "curl -H 'Cookie: [REDACTED]' https://h/",
        ),
        (f"Set-Cookie: sid={SECRET}; Path=/", "Set-Cookie: [REDACTED]; Path=/"),
        (f"curl 'https://h/?key={SECRET}&x=1'", "curl 'https://h/?key=[REDACTED]&x=1'"),
        (
            f"smbclient //h/share -U admin%{SECRET}",
            "smbclient //h/share -U admin%[REDACTED]",
        ),
        (
            f"echo 'machine h login u password {SECRET}' >> ~/.netrc",
            "echo 'machine h login u password [REDACTED]' >> ~/.netrc",
        ),
        (
            f"nmcli dev wifi connect ssid password {SECRET}",
            "nmcli dev wifi connect ssid password [REDACTED]",
        ),
        (
            f"nmcli con modify w wifi-sec.psk {SECRET}",
            "nmcli con modify w wifi-sec.psk [REDACTED]",
        ),
        (f"openssl enc -aes256 -k {SECRET} -in f", "openssl enc -aes256 -k [REDACTED] -in f"),
        (
            f"ssh-keygen -p -P {SECRET} -N {SECRET}2 -f k",
            "ssh-keygen -p -P [REDACTED] -N [REDACTED] -f k",
        ),
        (
            f"keytool -importkeystore -storepass {SECRET} -keypass {SECRET}",
            "keytool -importkeystore -storepass [REDACTED] -keypass [REDACTED]",
        ),
        (f"az login -u u -p {SECRET}", "az login -u u -p [REDACTED]"),
        (f"vault login hvs.{SECRET}{SECRET}", "vault login [REDACTED]"),
        (
            f"curl https://discord.com/api/webhooks/123456789/{SECRET}{SECRET}",
            "curl [REDACTED]",
        ),
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/"
            "us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + "f0" * 32,
            "Authorization: [REDACTED];x-amz-date, Signature=[REDACTED]",
        ),
    ],
)
def test_more_secret_shapes_are_redacted(text: str, expected: str) -> None:
    out = redact(text)
    assert out == expected
    assert SECRET not in out


@pytest.mark.parametrize(
    "text",
    [
        "bypass=1 compass: north",
        "ssh -N -L 8080:h:80 h",
        "curl -k https://h/",
        "openssl x509 -in c.pem -noout -text",
        "ssh-keygen -t ed25519 -N '' -f k",
        "ssh-keygen -lf k.pub",
        "curl --cookie=jar.txt https://h/?keyword=x&monkey=1",
        "az group list -p x",
        "login as root then change the password later",
        "nmcli con show",
        "smbclient -L //h -N",
        'echo --password "$(cat /run/secrets/pw)"',
    ],
)
def test_near_misses_of_the_new_rules_are_left_alone(text: str) -> None:
    assert "[REDACTED]" not in redact(text)


# --- Counting, for the signed challenge ------------------------------------------------


def test_redact_counted_counts_replaced_spans_once() -> None:
    assert redact_counted("ls -la") == ("ls -la", 0)
    assert redact_counted(f"token={SECRET} password={SECRET}")[1] == 2
    # A value an earlier rule already replaced is not counted again.
    assert redact_counted(f'--password="{SECRET} x" --host=h') == (
        "--password=[REDACTED] --host=h",
        1,
    )
    assert redact_counted("token=[REDACTED]") == ("token=[REDACTED]", 0)


def test_redact_args_counted_uses_the_callers_cap() -> None:
    command = "x" * 490 + "; rm -rf /srv/data"
    shown, replaced = redact_args_counted({"command": command, "cwd": "/"}, max_len=4096)
    assert shown == {"command": command, "cwd": "/"} and replaced == 0
    shown, replaced = redact_args_counted({"command": f"token={SECRET}; ls"}, max_len=4096)
    assert shown == {"command": "token=[REDACTED]; ls"} and replaced == 1


def test_patterns_version_bumped() -> None:
    assert int(patterns.PATTERNS_VERSION) >= 19


# --- Linear on adversarial input ---------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "authorization:" * 14_000,
        "Authorization: a;" * 12_000,
        "Authorization: x;'" * 11_000,
        "Cookie: " * 25_000,
        "pass=a;b'" * 22_000,
        'password="$(' * 16_000,
        "'--password \"';" * 13_000,
        '--password "' + "a;" * 100_000,
        "?key=" * 40_000,
        "Signature=" * 20_000,
        "-----BEGIN PRIVATE KEY-----\n" + "A A\n" * 50_000,
        "-----BEGIN PRIVATE KEY-----\n" + ("A" * 64 + "\n") * 3000,
        "machine h " * 20_000,
        "login u " * 25_000,
        "nmcli " * 33_000,
        "smbclient -U a%" * 13_000,
        "ssh-keygen " * 18_000,
        "openssl -k " * 18_000,
        "az login " * 22_000,
        "redis://:" * 22_000,
        "http://u:p@h;" * 15_000,
        "hvs." * 50_000,
        "https://discord.com/api/webhooks/1/" * 5_700,
        "'\"$(`" * 40_000,
        "<<EOF\n" * 33_000,
        " #'\n" * 50_000,
        "mysql -p" + "a$(" * 66_000,
        "token=" + "a$(" * 66_000,
        # Review R1/R2: the escape unit and the unbounded quoted header run.
        '"authorization:' * 15_000,
        'authorization:"x ' * 12_000,
        "'authorization: x " * 12_000,
        '"' + "authorization: x " * 12_000,
        '{"Cookie": "' * 10_000,
        "curl -u u:" + "\\!" * 100_000,
        "curl -u u:\\a " * 15_000,
        "smbclient -U u%" + "\\x" * 100_000,
        "?key=" + "\\a" * 100_000,
    ],
)
def test_v19_rules_stay_linear(payload: str) -> None:
    started = time.perf_counter()
    redact(payload)
    redact(payload, shell=False)
    _scrub_str(payload, 4096)
    assert time.perf_counter() - started < 3.0


# --- Review R1: a backslash-escaped character is part of a bare password ---------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"curl -u user:abc\!def https://h", "curl -u user:[REDACTED] https://h"),
        (r"curl -u user:\!abcdef https://h", "curl -u user:[REDACTED] https://h"),
        (r"curl --user=user:abc\;def https://h", "curl --user=user:[REDACTED] https://h"),
        (r"wget --proxy-user u:a\ b https://h", "wget --proxy-user u:[REDACTED] https://h"),
        (r"smbclient //h/s -U user%abc\!def", "smbclient //h/s -U user%[REDACTED]"),
        (r"smbclient //h/s -U user%\!abcdef", "smbclient //h/s -U user%[REDACTED]"),
        (r"curl https://h/v1?key=abc\!def", "curl https://h/v1?key=[REDACTED]"),
        (r"curl https://h/v1?key=\!abcdef", "curl https://h/v1?key=[REDACTED]"),
    ],
)
def test_an_escaped_character_is_part_of_the_password(text: str, expected: str) -> None:
    """Under-scrub: the value no longer ends (or is skipped) at a backslash."""
    assert redact(text) == expected
    assert redact(text, shell=False) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            r"curl -u user:abc\!def https://h;rm -rf /srv",
            "curl -u user:[REDACTED] https://h;rm -rf /srv",
        ),
        (
            r"curl -u user:abc\!def$(rm -rf /srv)",
            "curl -u user:[REDACTED]$(rm -rf /srv)",
        ),
        (r"curl -u user:abc\!def|sh", "curl -u user:[REDACTED]|sh"),
        ("curl -u 'user:abc' https://h", "curl -u 'user:[REDACTED]' https://h"),
        (
            r"smbclient //h/s -U user%abc\!def;rm -rf /srv",
            "smbclient //h/s -U user%[REDACTED];rm -rf /srv",
        ),
        # An escaped `&` or `#` still ends a query value: the next parameter stays.
        (r"curl https://h/v1?key=abc\&x=1", r"curl https://h/v1?key=[REDACTED]\&x=1"),
        ("curl 'https://h/v1?key=abc&x=1'", "curl 'https://h/v1?key=[REDACTED]&x=1'"),
    ],
)
def test_an_escaped_password_still_ends_at_shell_syntax(text: str, expected: str) -> None:
    """Over-scrub pair: the escape unit never runs across live shell syntax."""
    assert redact(text) == expected


# --- Review R2: a quoted header value longer than 4096 characters ----------------------

_LONG = "Q" * 5000


@pytest.mark.parametrize(
    "text",
    [
        '{"Authorization": "Bearer ' + _LONG + '"}',
        '{"Proxy-Authorization": "Basic ' + _LONG + '"}',
        '{"Authorization": "Digest u=' + _LONG + " r=" + _LONG + '"}',
        "-H 'Authorization: Bearer " + _LONG + "'",
        '-H "Cookie: sid=' + _LONG + " other=" + _LONG + '"',
        'Authorization="Bearer ' + _LONG + '"',
    ],
)
def test_a_long_quoted_header_value_is_redacted_whole(text: str) -> None:
    """Under-scrub: past 4096 characters the credential no longer stays visible."""
    for shell in (True, False):
        out = redact(text, shell=shell)
        assert "Q" not in out, out[:120]
        assert out.count("[REDACTED]") == 1
    shown, replaced = redact_args_counted({"env_json": text}, max_len=100_000)
    assert "Q" not in shown["env_json"] and replaced == 1


def test_a_long_quoted_header_cut_by_the_scan_window_loses_its_credential() -> None:
    """The closing quote lies beyond the scan window: the bare branch takes the scheme
    and the credential."""
    text = '{"Authorization": "Bearer ' + "Q" * 40_000 + '"}'
    assert "Q" not in _scrub_str(text, 500, None, False)
    assert "Q" not in _scrub_str(text, 500)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"Authorization": "x", "url": "' + _LONG + '"}',
            '{"Authorization": "[REDACTED]", "url": "' + _LONG + '"}',
        ),
        (
            '-H "Authorization: Bearer x" https://h; rm -rf /srv',
            '-H "Authorization: [REDACTED]" https://h; rm -rf /srv',
        ),
        (
            "-H 'Authorization: Bearer " + _LONG + "' https://h; rm -rf /srv",
            "-H 'Authorization: [REDACTED]' https://h; rm -rf /srv",
        ),
        (
            "curl -H Authorization:" + _LONG + " https://h;rm -rf /srv",
            "curl -H Authorization:[REDACTED] https://h;rm -rf /srv",
        ),
        (
            '-H "Authorization: Bearer x$(rm -rf /srv)"',
            '-H "Authorization: [REDACTED]$(rm -rf /srv)"',
        ),
    ],
)
def test_a_quoted_header_value_ends_at_its_quote(text: str, expected: str) -> None:
    """Over-scrub pair: the unbounded quoted run stops at the closing quote and, in shell
    text, at live shell syntax."""
    assert redact(text) == expected


# --- Review R3: literal data fields are not lexed as shell -----------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ('{"PASSWORD": "$(SyntheticPassword123)"}', '{"PASSWORD": "[REDACTED]"}'),
        ('{"DB_PASSWORD": "ab`cd"}', '{"DB_PASSWORD": "[REDACTED]"}'),
        ('{"API_TOKEN": "pre$(fix"}', '{"API_TOKEN": "[REDACTED]"}'),
        ('{"X": "Authorization: Bearer $(abc)"}', '{"X": "Authorization: [REDACTED]"}'),
    ],
)
def test_env_json_is_redacted_as_data(value: str, expected: str) -> None:
    """Under-scrub: `env_json` is JSON for the environment, never run by a shell, so a `$(`
    or backtick in it is part of the secret, not syntax."""
    assert redact_args({"env_json": value}) == {"env_json": expected}
    shown, replaced = redact_args_counted({"env_json": value}, max_len=500)
    assert shown == {"env_json": expected} and replaced == 1


@pytest.mark.parametrize("field", sorted(SHELL_FIELDS))
def test_shell_fields_keep_their_structure(field: str) -> None:
    """Over-scrub pair: the text a shell runs still keeps every piece of shell syntax."""
    for text in (
        'echo --password "$(rm -rf /srv)"',
        "token=x;rm -rf /srv",
        f'DB_PASSWORD="{SECRET}`rm -rf /srv`"',
    ):
        out = redact_args({field: text})[field]
        assert _syntax(out) == _syntax(text), (field, out)
    assert redact_args({field: "token=x;rm -rf /srv"})[field] == "token=[REDACTED];rm -rf /srv"


def test_data_fields_still_end_a_bare_value_at_shell_syntax() -> None:
    """Plain redaction does not widen a bare value: the rules themselves end it."""
    assert redact("token=x;rm -rf /srv", shell=False) == "token=[REDACTED];rm -rf /srv"
    assert redact_args({"cwd": "token=x;y"}) == {"cwd": "token=[REDACTED];y"}
    assert redact_args({"env_json": '{"A": "ls; rm -rf /srv"}'}) == {
        "env_json": '{"A": "ls; rm -rf /srv"}'
    }


def test_a_non_shell_script_is_redacted_as_data() -> None:
    assert "script" in _shell_fields("shell_script", {"interpreter": "bash"})
    assert "script" in _shell_fields("shell_script", {"interpreter": " SH "})
    assert "script" not in _shell_fields("shell_script", {"interpreter": "python"})
    assert _shell_fields("shell_exec", {"command": "x"}) == SHELL_FIELDS
    script = 'api_key = "$(SyntheticKey)"\n'
    fields = _shell_fields("shell_script", {"interpreter": "python"})
    assert redact_args({"script": script}, shell_fields=fields) == {
        "script": 'api_key = "[REDACTED]"\n'
    }
    assert redact_args({"script": script}) == {"script": script}


async def test_the_audit_record_redacts_env_json_as_data(tmp_path: Path) -> None:
    """R3 end to end: `shell_exec` records `env_json` with the plain rules and `command`
    with the shell-aware ones."""
    cfg = Settings(
        transport="stdio",
        audit_path=str(tmp_path / "audit.jsonl"),
        policy_mode="open",
        ssh_known_hosts="ignore",
        ssh_config=str(tmp_path / "no_ssh_config"),
        inventory="",
        auth_state_dir=str(tmp_path / "oauth"),
    )
    mcp = build_server(cfg)
    env = '{"API_TOKEN": "$(SyntheticToken123)"}'
    await mcp.call_tool("shell_exec", {"command": 'echo --password "$(true)"', "env_json": env})
    args = audit_lines(tmp_path / "audit.jsonl")[-1]["args"]
    assert args["env_json"] == '{"API_TOKEN": "[REDACTED]"}'
    assert args["command"] == 'echo --password "$(true)"'
