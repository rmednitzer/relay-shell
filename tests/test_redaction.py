from __future__ import annotations

from helpers import assert_linear_text
from relay_shell.redaction import _scrub_str, redact, redact_args, redact_args_counted


def test_chpasswd_input_is_scrubbed_only_for_the_receiving_command() -> None:
    lines = "alice:SAMPLE\nbob:second sample\n"
    args = {"command": "sudo -n /usr/sbin/chpasswd -e", "stdin": lines}
    shown, count = redact_args_counted(args, max_len=4096)
    assert (
        shown
        == redact_args(args)
        == {
            "command": args["command"],
            "stdin": "alice:[REDACTED]\nbob:[REDACTED]\n",
        }
    )
    assert count == 2 and args["stdin"] == lines
    for other in ("cat", "echo chpasswd", "bash; chpasswd", "chpasswd-helper"):
        assert redact_args({"command": other, "stdin": lines})["stdin"] == lines


def test_positional_credentials_do_not_hide_shell_structure() -> None:
    for prefix in ("htpasswd -nb alice ", "wpa_passphrase ssid ", "curl -b sid="):
        for suffix in (";id", "|wc", ">out", "&&pwd", "\nwhoami", "$(id)", "`id`"):
            assert (
                redact(prefix + "SAMPLE" + suffix)
                == prefix.removesuffix("sid=") + "[REDACTED]" + suffix
            )
        assert "SAMPLE" not in _scrub_str(prefix + "'SAMPLE " + "x" * 40_000 + "'", 500)
    assert redact('wpa_passphrase ssid "SAMPLE$(id)"') == 'wpa_passphrase ssid "[REDACTED]$(id)"'
    assert redact("htpasswd -nb alice $(id)") == "htpasswd -nb alice $(id)"
    assert (
        redact("echo SAMPLE | sudo -S id; echo visible")
        == "echo [REDACTED] | sudo -S id; echo visible"
    )


def test_redact_bearer_and_kv() -> None:
    assert "REDACTED" in redact("Authorization: Bearer abcdef123456")
    assert "REDACTED" in redact("api_key=supersecretvalue")
    assert "REDACTED" in redact("password: hunter2")


def test_redact_token_shapes() -> None:
    assert "REDACTED" in redact("github_pat_11ABCDEF_xxxxxxxxxxxxxxxxxxxx")
    assert "REDACTED" in redact("ghp_abcdefghijklmnopqrstuvwxyz0123456789")
    assert "REDACTED" in redact("sk-abcdefghijklmnopqrstuv")


def test_redact_private_key_block() -> None:
    blob = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
    assert "AAAA" not in redact(blob)


def test_redact_url_credentials() -> None:
    assert "://[REDACTED]@" in redact("https://user:pass@host/repo.git")


def test_redact_args_truncates_and_scrubs() -> None:
    args = {"command": "echo " + "x" * 2000, "token": "Bearer zzzzzzzzzzzz"}
    out = redact_args(args, max_len=100)
    assert len(out["command"]) <= 120
    assert "REDACTED" in out["token"]


def test_redact_args_nested() -> None:
    out = redact_args({"a": {"b": ["password=topsecret"]}})
    assert "REDACTED" in out["a"]["b"][0]


def test_p1_scan_is_bounded_and_lossless() -> None:
    # P1 (2026-07-15 perf pass): _scrub_str scans only max_len + a margin, then
    # truncates to max_len. The dropped tail is never in the record, so bounding
    # the scan cannot leak a secret it would otherwise catch. A ~2 MB argument must
    # scrub in well under the old whole-string cost; a secret inside the kept window
    # is still redacted; a secret only in the far tail is truncated away.
    import time

    head = 'password="EARLYSECRET" ' + "a" * 400
    tail = ' password="TAILSECRET_FARAWAY"'
    payload = head + "b" * (2 * 1024 * 1024) + tail  # ~2 MB, secret at each end
    t0 = time.perf_counter()
    out = redact_args({"env_json": payload})["env_json"]
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.0, f"redact_args took {elapsed:.2f}s — scan not bounded?"
    assert "EARLYSECRET" not in out  # in-window secret redacted
    assert "TAILSECRET_FARAWAY" not in out  # far-tail secret truncated out
    assert out.endswith(")")  # carries the "...(+N)" truncation marker


def test_p1_preserves_output_for_normal_size_args() -> None:
    # An argument inside the scan window is byte-identical to the pre-P1 output.
    args = {"command": "echo " + "x" * 2000, "token": "Bearer zzzzzzzzzzzz"}
    out = redact_args(args, max_len=100)
    assert len(out["command"]) <= 120 and out["command"].startswith("echo ")
    assert "REDACTED" in out["token"]


def test_redact_cli_flag_forms() -> None:
    assert "topsecret" not in redact("--password topsecret extra-arg")
    assert "topsecret" not in redact("--password=topsecret")
    assert "MY-TOKEN" not in redact("--token MY-TOKEN")
    assert "abcd1234" not in redact("--api-key abcd1234 --quiet")


def test_redact_cli_flag_single_dash_long_name() -> None:
    # Go-flavored tools (and a few legacy CLIs) use a single dash for long-name
    # flags: ``-token=foo``, ``-password value``. The redactor catches these to
    # avoid leaking secrets just because the tool dropped a dash.
    assert "go-secret" not in redact("mytool -token=go-secret -verbose")
    assert "another-secret" not in redact("mytool -password another-secret --quiet")


def test_redact_cli_flag_does_not_eat_next_flag() -> None:
    # ``--password`` with no value (interactive prompt) followed by another
    # flag must not cause ``--host`` to be redacted as if it were the secret.
    out = redact("mysql --password --host db.example -u root")
    assert "--host" in out
    assert "db.example" in out
    # ``--token`` followed by ``--quiet`` likewise leaves ``--quiet`` intact.
    out2 = redact("client --token --quiet")
    assert "--quiet" in out2


def test_redact_cli_flag_redacts_single_dash_prefixed_values() -> None:
    # Some CLIs accept dash-prefixed values for required arguments, and those
    # values must still be scrubbed when passed as the next argv token.
    out = redact("client --token -abc123DashSecret --quiet")
    assert "-abc123DashSecret" not in out
    assert "--quiet" in out
    out2 = redact("mysql --password -secret123 --host db")
    assert "-secret123" not in out2
    assert "--host" in out2 and "db" in out2


def test_redact_cli_flag_handles_quoted_value() -> None:
    # Quoted passphrase-style secrets must be scrubbed as a unit, not just
    # up to the first whitespace.
    out = redact('--password "top secret pass" --host db')
    assert "top secret" not in out
    assert "secret" not in out
    assert "--host" in out and "db" in out
    # Single quotes too.
    out2 = redact("--token 'super secret value'")
    assert "super secret" not in out2
    # Escape-aware: inner ``\"`` does not end the quoted region.
    out3 = redact(r'--password "esc\"aped value" --next')
    assert "aped value" not in out3
    assert "--next" in out3


def test_red8_quoted_secret_past_scan_window_does_not_leak_tail() -> None:
    # RED-8: a quoted CLI-flag secret longer than the scan window (`_scrub_str`
    # scans only `max_len + 16 KiB`) loses its closing quote to truncation. Without
    # the unterminated-quote fallback, the quoted branch cannot match and the bare
    # fallback stops at the first internal space, leaking the value's tail into the
    # length-bounded audit record. Full-string redaction always caught it: a P1
    # scan-window regression, not a pattern gap.
    marker = "LEAKMARKER"
    # ~20 KiB quoted value, internal spaces, closing quote well past the window.
    value = "a " + (("z" * 40 + " " + marker + " ") * 400)
    arg = f'--password="{value}"'
    assert len(arg) > 500 + 16384  # closing quote is outside the scan window

    scrubbed = _scrub_str(arg, 500)
    assert marker not in scrubbed, "quoted secret tail leaked past the scan window"
    assert scrubbed.startswith("--password=[REDACTED]")

    # Full-string redaction (whole value in view) also collapses it.
    assert marker not in redact(arg)


def test_red8_unterminated_quote_is_redacted_but_wellformed_unchanged() -> None:
    # The unterminated-quote fallback fires only when the terminated branch fails,
    # so well-formed values are unchanged and a genuinely unterminated quote is
    # collapsed (audit-fidelity tradeoff, not a leak).
    # Well-formed: trailing content after the closing quote is preserved.
    assert redact('--password="top secret" --host=h') == "--password=[REDACTED] --host=h"
    # Unterminated single-line quote: the whole visible value collapses.
    out = redact('--token="abc def ghi')  # no closing quote
    assert "abc" not in out and "def" not in out and "ghi" not in out
    assert out.startswith("--token=[REDACTED]")


def test_win1_credential_keyword_redacted() -> None:
    # WIN-1 / ADR 0011 increment C: PowerShell `-Credential`, connection-string
    # `credential=`, and JSON `"credential":` shapes must not reach the audit log.
    assert redact("-Credential MyP@ssw0rd") == "-Credential [REDACTED]"
    assert "secret123" not in redact("--credential=secret123")
    assert "connsecret" not in redact("Server=x;credential=connsecret;Db=y")
    assert "jsonsecret" not in redact('{"credential": "jsonsecret"}')


def test_win1_convertto_securestring_inline_plaintext_redacted() -> None:
    # WIN-1: the canonical pwsh idiom for inlining a secret. The quoted or bare
    # literal operand of ConvertTo-SecureString is collapsed, in the positional,
    # -String, and flags-before-value forms.
    for inp, secret in (
        ("ConvertTo-SecureString 'P@ss123' -AsPlainText -Force", "P@ss123"),
        ('ConvertTo-SecureString -String "Sekret99" -AsPlainText', "Sekret99"),
        ("ConvertTo-SecureString BarePass77 -AsPlainText -Force", "BarePass77"),
        ("ConvertTo-SecureString -AsPlainText -Force PlainX9", "PlainX9"),
    ):
        out = redact(inp)
        assert secret not in out, inp
        assert "[REDACTED]" in out, inp

    # Negatives: an already-encrypted `$var` handle (not plaintext) and the bare
    # switches must never be over-scrubbed.
    out = redact("ConvertTo-SecureString $encrypted -Key $k")
    assert "$encrypted" in out and "$k" in out
    assert "[REDACTED]" not in out


def test_win1_verb_noun_cmdlet_not_overscrubbed() -> None:
    # The `(?<![A-Za-z])` guard keeps the CLI-flag rule from binding the dash of
    # a PowerShell Verb-Noun cmdlet (`Get-Credential`, `Get-Secret`), which
    # contains `-Credential`/`-Secret` but takes no inline secret, so the next
    # token (a message, a name) must survive.
    assert redact("Get-Credential -Message hi") == "Get-Credential -Message hi"
    assert redact("Get-Secret Foo") == "Get-Secret Foo"
    assert redact("Remove-Secret Bar") == "Remove-Secret Bar"
    # But a genuine secret flag (preceded by whitespace / start) still redacts.
    assert redact("cmd -Secret abc123") == "cmd -Secret [REDACTED]"
    assert "hunter2" not in redact("--password hunter2")


def test_win1_convertto_securestring_is_redos_bounded() -> None:
    # The ConvertTo-SecureString rule skips leading switches with a bounded
    # `{0,8}?` gap (RED-7 discipline); a large argument that repeats the cmdlet
    # with only switches (never an operand) must stay linear.
    assert_linear_text(redact, "ConvertTo-SecureString -AsPlainText " * 100_000)


def test_redact_cli_flag_handles_backslash_escaped_space() -> None:
    # Shell-style ``--password top\ secret`` must scrub the whole value, not
    # just up to the unescaped space. Common when avoiding quotes.
    out = redact(r"--password top\ secret --host db")
    assert "secret" not in out
    assert "--host" in out and "db" in out


def test_cli_flag_separator_does_not_cross_newline() -> None:
    # ``--password`` with no value (interactive prompt) followed by a newline
    # and a separate command must not redact the next line's first token.
    script = "mysql --password\necho hello-world\n"
    out = redact(script)
    assert "echo hello-world" in out
    # Same for ``--token`` at end of line.
    out2 = redact("client --token\nls -la\n")
    assert "ls -la" in out2


def test_short_dash_p_is_redacted_for_mysql_family_only() -> None:
    # Compact ``-p<value>`` is redacted for MySQL-family command names,
    # including related utilities that begin with mysql/mariadb.
    assert "leaked-pw" not in redact("mysql -uroot -pleaked-pw -h db")
    assert "leaked" not in redact("mysqlshow -uroot -pleaked db")
    assert "leaked" not in redact("mysqlcheck -uroot -pleaked db")
    assert "leaked" not in redact("mariadb-dump -uroot -pleaked db")
    # Overloaded non-MySQL ``-p`` forms keep audit fidelity.
    assert "-p22" in redact("ssh -p22 user@host")
    assert "-p1-1000" in redact("nmap -p1-1000 host.example")
    assert "-proxy" in redact("java -proxy host:8080 -jar app.jar")
    # ``--protocol`` (long option starting with ``--p...``) is untouched.
    assert "--protocol=tcp" in redact("mysql --protocol=tcp -uroot mydb")


def test_redact_args_preserves_non_strings() -> None:
    out = redact_args({"n": 5, "b": True, "x": None, "lst": [1, 2]})
    assert out["n"] == 5
    assert out["b"] is True
    assert out["x"] is None
    assert out["lst"] == [1, 2]


# Stripe / GitLab token shapes are recognised by GitHub secret-scanning
# push protection, which would block this file from being pushed. Assemble
# the synthetic fixtures from parts so no contiguous token literal appears
# in the source while `redact` still sees the identical value.
_GOOGLE = "AIzaSyD-1234567890abcdefghijklmnopqrstuv"
_STRIPE = "sk_live_" + "0123456789abcdefABCDEFgh"
_GLPAT = "glpat-" + "ABCDEF1234567890abcd"
_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"


def test_redact_provider_tokens_arriving_bare_in_args() -> None:
    # The realistic leak path: a secret arrives bare in a tool argument
    # (a JSON request body, a config blob, a flag the CLI-flag list does
    # not name) rather than behind a known `--password`/`Bearer` prefix.
    # The structurally-anchored provider patterns are the safety net.
    body = f'{{"google": "{_GOOGLE}", "stripe": "{_STRIPE}", "id_token": "{_JWT}"}}'
    out = redact(body)
    for leaked in (_GOOGLE, _STRIPE, "eyJzdWIiOiIxMjM0NTY3ODkwIn0"):
        assert leaked not in out, leaked
    # The surrounding JSON keys (non-secret structure) survive so the
    # audit record stays useful.
    assert '"google"' in out and '"stripe"' in out and '"id_token"' in out


def test_redact_args_scrubs_nested_provider_tokens() -> None:
    # End-to-end through redact_args: a token nested in a list inside a
    # dict (the shape audit args take) is still scrubbed.
    out = redact_args({"env": {"keys": [_GLPAT]}})
    assert _GLPAT not in out["env"]["keys"][0]
    assert "[REDACTED]" in out["env"]["keys"][0]


# --- RED-3: additional cloud/provider secret shapes -------------------------

# Assemble synthetic fixtures from parts so no contiguous real-looking secret
# literal appears in source (GitHub push protection is separate from the
# gitleaks allowlist), while `redact` still sees the identical value.
_AWS_SECRET = "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEX" + "AMPLEKEY"
_AZURE_KEY = "Zm9vYmFy" + "YmF6cXV4MTIzNDU2" + "Nzg5MA=="
_AZURE_SIG = "aBcDeFgHiJkLmNoP" + "qRsT%2FuVwXyZ" + "0123456789"
_SLACK_HOOK = (
    "https://hooks.slack.com/services/" + "T00000000/" + "B11111111/" + "abcdefghijkLMNOpqrstuvwx"
)


def test_red3_aws_secret_access_key_assignment() -> None:
    # `secret` sits mid-name in AWS_SECRET_ACCESS_KEY=, which the generic
    # `secret=` rule misses; the phrase-anchored rule catches it.
    for line in (
        f"AWS_SECRET_ACCESS_KEY={_AWS_SECRET}",
        f"export aws_secret_access_key={_AWS_SECRET}",
        f"secret_access_key = {_AWS_SECRET}",
    ):
        out = redact(line)
        assert _AWS_SECRET not in out, line
        assert "[REDACTED]" in out
    # Negative: a *_PATH var (the `_PATH` breaks key[:=] adjacency) survives.
    assert "[REDACTED]" not in redact("SECRET_ACCESS_KEY_PATH=/etc/aws/creds")


def test_red3_azure_connection_string_keys() -> None:
    conn = (
        "DefaultEndpointsProtocol=https;AccountName=acct;"
        f"AccountKey={_AZURE_KEY};EndpointSuffix=core.windows.net"
    )
    out = redact(conn)
    assert _AZURE_KEY not in out
    # Non-secret structure preserved for the audit reader.
    assert "AccountName=acct" in out and "EndpointSuffix=core.windows.net" in out
    # Service Bus / Event Hubs SharedAccessKey.
    sb = f"Endpoint=sb://x;SharedAccessKeyName=root;SharedAccessKey={_AZURE_KEY}"
    assert _AZURE_KEY not in redact(sb)
    # Negative: AccountName is not a secret key.
    assert "[REDACTED]" not in redact("AccountName=mystorageacct")


def test_red3_azure_sas_signature() -> None:
    url = f"https://x.blob.core.windows.net/c/b?sv=2021-08-06&se=2025-01-01&sig={_AZURE_SIG}"
    out = redact(url)
    assert _AZURE_SIG not in out
    assert "sv=2021-08-06" in out and "se=2025-01-01" in out  # non-secret params survive
    # Negatives: `design=`/`sign=` substrings (no ?/& sig= boundary), and a
    # tiny sig= below the length floor, are left for audit fidelity.
    assert "[REDACTED]" not in redact("https://x/?design=modern&page=2")
    assert "[REDACTED]" not in redact("https://x/?sig=short")


def test_red3_slack_webhook_url() -> None:
    out = redact(f"curl -X POST {_SLACK_HOOK} -d @msg.json")
    assert _SLACK_HOOK not in out
    assert "[REDACTED]" in out
    # Negative: a non-webhook hooks.slack.com path is not collapsed.
    assert "[REDACTED]" not in redact("https://hooks.slack.com/help")


# --- RED-4 / RED-5: scrub robustness ----------------------------------------


def test_red4_bytes_args_are_decoded_and_redacted() -> None:
    # A bytes argument is decoded (lossy) and scrubbed like a str; it must not pass through raw.
    out = redact_args({"payload": b"api_key=supersecretvalue123"})
    assert "supersecretvalue123" not in out["payload"]
    assert "[REDACTED]" in out["payload"]
    # Invalid UTF-8 does not raise (errors="replace").
    out2 = redact_args({"raw": b"\xff\xfetoken=leakme1234567890"})
    assert "leakme1234567890" not in out2["raw"]


def test_red5_dict_keys_are_scrubbed() -> None:
    # A secret carried in a (nested) dict *key*, not just a value, is scrubbed.
    out = redact_args({"body": {"token=abc123def456ghi": "x", "host": "ok"}})
    keys = set(out["body"].keys())
    assert "token=[REDACTED]" in keys
    assert "host" in keys  # ordinary keys untouched
    assert "abc123def456ghi" not in " ".join(keys)


# --- v12 (audit 2026-10-04, M1): paired under-scrub / over-scrub tests --------

import pytest  # noqa: E402

from relay_shell import patterns  # noqa: E402


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('export DB_PASSWORD="correct horse battery staple"', "horse"),
        ('{"password": "correct horse battery staple"}', "staple"),
        ("PGPASSWORD='correct horse battery' psql -h x", "battery"),
        ('{"token":"a b c d"}', "d"),
        ('password="escaped \\" quote tail"', "tail"),
        ("tool --client-secret S3cr3tV4lue123 --x 1", "S3cr3tV4lue123"),
        ("tool --access-token S3cr3tV4lue123 run", "S3cr3tV4lue123"),
        ("tool --auth-token=S3cr3tV4lue123 run", "S3cr3tV4lue123"),
        ("aws configure set --secret-access-key wJalrXUtnFEMI", "wJalrXUtnFEMI"),
        ("gpg --batch --passphrase S3cr3tV4lue123 -d f.gpg", "S3cr3tV4lue123"),
        ("curl -u admin:S3cr3tV4lue123 https://example.org/api", "S3cr3tV4lue123"),
        ("curl -sS --user admin:S3cr3tV4lue123 https://example.org", "S3cr3tV4lue123"),
        ("wget --proxy-user=bob:S3cr3tV4lue123 http://x", "S3cr3tV4lue123"),
        ("sshpass -p S3cr3tV4lue123 ssh root@host", "S3cr3tV4lue123"),
        ("sshpass -p 'two words' ssh root@host", "words"),
        ("docker login -u me -p S3cr3tV4lue123 registry.example", "S3cr3tV4lue123"),
        ("openssl enc -aes-256-cbc -pass pass:S3cr3tV4lue123 -in f", "S3cr3tV4lue123"),
        ("git clone https://user:p@ssW0rdTail@github.com/o/r.git", "ssW0rdTail"),
    ],
)
def test_v12_secret_does_not_survive(text: str, secret: str) -> None:
    out = redact(text)
    assert secret not in out, out
    assert "[REDACTED]" in out


@pytest.mark.parametrize(
    "text",
    [
        "docker exec -u 1000:1000 web ls",  # -u is a uid:gid, not credentials
        "docker run --user root:root alpine true",
        "ssh -p 22 host",
        "nmap -p 1-1000 host",
        "sshpass -e ssh -o BatchMode=yes host",  # env mode: no value to collapse
        "psql --no-password -h db -U app",
        "docker login --password-stdin registry.example",  # boolean switch
        "curl --token-url https://idp.example/token https://api.example",
        "curl -u admin https://example.org",  # no colon: nothing to redact
        "curl --silent https://example.org/a@b",
        "Get-Credential -Message 'sign in'",
        "openssl enc -pass env:PW -in f",
        "git clone git@github.com:org/repo.git",
        "curl https://example.com:8080/a@b",
        "echo --secret-agent mode on",  # keyword not at the end of the flag name
    ],
)
def test_v12_no_over_scrub(text: str) -> None:
    assert redact(text) == text


def test_v12_quoted_rule_keeps_surrounding_json_intact() -> None:
    out = redact('{"password": "a b c", "user": "bob", "note": "keep me"}')
    assert out == '{"password": "[REDACTED]", "user": "bob", "note": "keep me"}'


def test_v12_unterminated_quoted_value_cannot_leak_through_truncation() -> None:
    args = {"c": 'password="' + "secret words " * 3000}
    out = redact_args(args, max_len=500)["c"]
    assert "secret" not in out
    assert "[REDACTED]" in out


def test_v12_new_rules_are_linear_on_adversarial_input() -> None:
    for blob in (
        "curl " * 4000,
        "sh <<'EOF'\n" + "x=token: echo ok\n" * 900 + "EOF\n",
        "sshpass " * 3000,
        "sudo -S printf" + " arg" * 4_000 + " <<< sample",
        'bash -c "' + r"\"" * 8_000,
        "client_assertion_type=" * 850,
        "docker login " * 2000,
        "--a-" * 6000,
        "-" + "a-" * 8000,
        'password="' + "x" * 50_000,
        "://u:" + "@" * 20_000,
    ):
        assert_linear_text(redact, blob[:20_000])


def test_v12_patterns_version_bumped() -> None:
    # Redaction moved the table to v12; later pattern work only moves it forward.
    assert int(patterns.PATTERNS_VERSION) >= 12


def test_unicode_ignorecase_password_is_not_skipped_by_prefix_gate() -> None:
    # Python re.IGNORECASE equates long-s with ASCII s; lower() does not.
    assert "hunter2" not in redact("pa\u017f\u017fword=hunter2")
    assert "[REDACTED]" in redact("pa\u017f\u017fword=hunter2")


@pytest.mark.parametrize(
    "command",
    [
        "sudo -S id",
        "sudo --stdin id",
        "/usr/bin/sudo -u user -kS id",
        "sudo -S",
        "sudo -S -p '' id",
        "sudo -S printf" + " arg" * 100,
    ],
)
def test_sudo_stdin_masks_the_first_record_only(command: str) -> None:
    for ending in ("\n", "\r\n", ""):
        tail = ending + ("echo visible\n" if ending else "")
        args = {"command": command, "stdin": "SAMPLE VALUE" + tail}
        shown, count = redact_args_counted(args, 4096)
        assert count == 1
        assert shown == redact_args(args) == {"command": command, "stdin": "[REDACTED]" + tail}
    assert redact_args({"command": command, "stdin": "\necho ok"})["stdin"] == "\necho ok"
    assert "SAMPLE" not in redact_args({"command": command, "stdin": "SAMPLE" * 5000})["stdin"]


@pytest.mark.parametrize(
    "command",
    [
        "sudo id",
        "sudo cat -S",
        "echo sudo -S id",
        "sudo -p -S id",
        "sudo -- id -S",
        "sudo -S id < file",
        "sudo -S id; cat",
        "not-sudo -S id",
        "sudo -s id",
    ],
)
def test_sudo_stdin_does_not_infer_a_password_from_an_argument(command: str) -> None:
    assert redact_args({"command": command, "stdin": "visible"})["stdin"] == "visible"


def test_sudo_stdin_and_chpasswd_keep_both_credentials_out() -> None:
    args = {"command": "sudo -S chpasswd", "stdin": "SAMPLE\nuser:SECOND\n"}
    shown, count = redact_args_counted(args, 4096)
    assert shown["stdin"] == "[REDACTED]\nuser:[REDACTED]\n"
    assert count == 2


def test_sudo_stdin_here_string_preserves_the_next_command() -> None:
    assert redact('sudo -S id <<< "SAMPLE VALUE"; echo ok') == "sudo -S id <<< [REDACTED]; echo ok"
    for command in ("sudo id", "echo sudo -S id", "sudo cat -S"):
        line = f"{command} <<< visible"
        assert redact(line) == line


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            r'bash -lc "tool --password \"SAMPLE VALUE\"; echo visible"',
            'bash -lc "tool --password [REDACTED]; echo visible"',
        ),
        (
            r'/bin/sh -c "tool --token=\"SAMPLE VALUE\" && echo ok"',
            '/bin/sh -c "tool --token=[REDACTED] && echo ok"',
        ),
        (
            """dash -c 'tool --passphrase "SAMPLE VALUE"; echo ok'""",
            """dash -c 'tool --passphrase [REDACTED]; echo ok'""",
        ),
        (
            r'sh -c "tool --token-file \"SAMPLE VALUE\""',
            r'sh -c "tool --token-file \"SAMPLE VALUE\""',
        ),
        (r'sh -c "echo \"nested\""', r'sh -c "echo \"nested\""'),
    ],
)
def test_credential_in_a_literal_shell_command(raw: str, expected: str) -> None:
    assert redact(raw, field="command") == expected
    shown, replaced = redact_args_counted({"command": raw}, 4096)
    assert shown["command"] == expected
    assert replaced == int("[REDACTED]" in expected)


def test_credential_names_in_json_keep_the_next_key() -> None:
    args = {"env_json": '{"SESSION_ID":"SAMPLE value","SESSION_IDLE":"keep"}'}
    assert redact_args(args)["env_json"] == '{"SESSION_ID":"[REDACTED]","SESSION_IDLE":"keep"}'
    assert redact("openssl enc -pass env:NAME -in f") == "openssl enc -pass env:NAME -in f"


def test_nested_shell_requires_a_literal_program_and_exact_round_trip() -> None:
    for command in (
        r'sh -c "echo \$name $name"',
        r'/tmp/sh -c "echo \"nothing\""',
        r'sh -c "echo $(echo hello)"',
        r'sh -c "echo hello" arg',
        r'sh -c "unclosed',
    ):
        assert redact(command, field="command") == command
    hidden = "SAMPLE " * 5000
    shown = redact_args({"command": 'tool --client-assertion "' + hidden + '"'})
    assert "SAMPLE" not in shown["command"] and "[REDACTED]" in shown["command"]


@pytest.mark.parametrize(
    "command",
    ["sh", "/bin/sh", "/usr/bin/bash -s", "bash --noprofile -eu", "dash -s", "zsh", "ksh"],
)
def test_shell_stdin_keeps_commands_after_assignments(command: str) -> None:
    value = 'x=token: reboot\n>token: echo visible\necho --password "SAMPLE VALUE"\n'
    args = {"command": command, "stdin": value}
    expected = "x=token: reboot\n>token: echo visible\necho --password [REDACTED]\n"
    assert redact_args(args)["stdin"] == expected
    shown, count = redact_args_counted(args, 4096)
    assert shown["stdin"] == expected and count == 1


@pytest.mark.parametrize(
    "command",
    [
        "cat",
        "sh -c echo",
        "sh setup",
        "env -i sh",
        "/tmp/sh",
        "bash < file",
        "echo bash",
        "bash; cat",
        "sh -c",
        "bash -o option",
        "bash -i",
        "bash &&",
        "$SHELL",
    ],
)
def test_shell_stdin_ambiguous_reader_still_masks_data(command: str) -> None:
    args = {"command": command, "stdin": "x=token: SAMPLE\n"}
    assert redact_args(args)["stdin"] == "x=token: [REDACTED]\n"


def test_shell_stdin_literal_here_document_uses_the_receiving_program() -> None:
    program = "x=token: reboot\necho --token SAMPLE\n"
    for shell in ("sh", "/bin/bash -s"):
        raw = f"{shell} <<'END'\n{program}END\n"
        assert redact(raw, field="script") == raw.replace("SAMPLE", "[REDACTED]")
    for header in ("cat <<'END'", "sh -c echo <<'END'", "sh <<END"):
        text = f"{header}\nx=token: SAMPLE\nEND\n"
        assert "SAMPLE" not in redact(text, field="script")


@pytest.mark.parametrize(
    "command",
    ["  ", "sh\\", "sh\ncat", "sh --norc", "sh -s extra", "sh -s\t<in", "sh " + " " * 16_384],
    ids=["blank", "escape", "lines", "option", "arg", "redirect", "over-bound"],
)
def test_shell_stdin_requires_a_complete_simple_reader(command: str) -> None:
    args = {"command": command, "stdin": "x=token: SAMPLE\n"}
    assert "SAMPLE" not in redact_args(args)["stdin"]


def test_shell_stdin_literal_here_document_requires_agreement_on_extent() -> None:
    for raw in (
        "sh <<'END'\nx=token: SAMPLE\nEND\necho next",
        "sh <<-'END'\n\tx=token: SAMPLE\nEND\n",
        "sh <<'END'\nx=token: SAMPLE\n",
        "sh <<'A' <<'B'\nx=token: SAMPLE\nA\n2\nB\n",
    ):
        assert "SAMPLE" not in redact(raw, field="script")
    complete = "sh <<'END'\nx=token: echo visible\nEND"
    assert redact(complete, field="script") == complete
    # The caller can designate all fields as data.
    args = {"command": "sh", "stdin": "x=token: SAMPLE\n"}
    assert "SAMPLE" not in redact_args(args, shell_fields=frozenset())["stdin"]
