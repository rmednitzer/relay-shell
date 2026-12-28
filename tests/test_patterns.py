"""Anchor tests for the compiled regex tables.

These sit alongside ``tests/test_redaction.py`` and ``tests/test_policy.py``
so that pattern changes are auditable as a one-file diff:

* the tables compile and re-export under the expected names,
* the redactor and the classifier consume the same compiled objects
  (no silent shadowing or accidental re-compilation in the executor), and
* every pattern has at least one positive case and one near-miss negative
  case (over-scrub / under-scrub for redaction, classify / near-miss for
  policy heuristics).

A new pattern in ``patterns.py`` needs such a pair here.
"""

from __future__ import annotations

import gc
import re

import pytest

from helpers import assert_linear, assert_linear_text
from relay_shell import patterns, policy, redaction
from relay_shell.policy import Tier


@pytest.mark.parametrize("control", [b"\x1b[>4;2m", b"\x1b[=5u", b"\x1b[<u", b"\x1b[38:2::1:2:3m"])
def test_secret_prompt_with_csi_parameters(control: bytes) -> None:
    from relay_shell.sessions import _looks_like_secret_prompt

    prompt = b"Password: " + control
    assert _looks_like_secret_prompt(prompt)
    assert _looks_like_secret_prompt(prompt + b"***" + control, answering=True)
    assert not _looks_like_secret_prompt(prompt + b"changed")
    assert not _looks_like_secret_prompt(prompt + b"\r\n" + control)
    assert not _looks_like_secret_prompt(b"user> " + control)
    assert not _looks_like_secret_prompt(b"Password: " + control[2:])
    assert not _looks_like_secret_prompt(b"Password: " + control[:-1])


def test_masked_echo_with_unfinished_csi_is_bounded() -> None:
    from relay_shell.sessions import _MASKED_ECHO_RE

    data = b"\x1b[>" + b":;=" * 6000
    small = data[: len(data) // 4]
    assert assert_linear(lambda raw: _MASKED_ECHO_RE.sub(b"", raw), small, data) == data


def _synth(prefix: str, body: str) -> str:
    """Assemble a secret-*shaped* fixture from parts.

    Some provider token shapes (Stripe ``sk_live_``/``rk_live_``, GitLab
    ``glpat-``) trigger GitHub secret-scanning *push protection* even when
    synthetic. Joining prefix and body at runtime keeps any contiguous token
    literal out of the source bytes the scanner sees, while ``redact``
    receives the identical assembled value.
    """
    return prefix + body


# --- Shape: tables compile and the executors consume them ---


def test_tables_compile_and_expose_required_names() -> None:
    assert isinstance(patterns.PATTERNS_VERSION, str) and patterns.PATTERNS_VERSION
    assert patterns.REDACTION_PLACEHOLDER == "[REDACTED]"
    assert isinstance(patterns.REDACTION_PREFIX_PATTERNS, tuple)
    assert isinstance(patterns.REDACTION_PATTERNS, tuple)
    assert all(
        isinstance(p, re.Pattern) and isinstance(r, str)
        for p, r in patterns.REDACTION_PREFIX_PATTERNS
    )
    assert all(isinstance(p, re.Pattern) for p in patterns.REDACTION_PATTERNS)
    for name in (
        "URL_CREDS_PATTERN",
        "MYSQL_FAMILY_CLI_PATTERN",
        "MYSQL_COMPACT_PASSWORD_PATTERN",
        "POSITIONAL_COMMAND",
        "HTPASSWD_OPTION",
        "CURL_COOKIE_OPTION",
        "CURL_VALUE_OPTION",
        "PASSWORD_PIPE",
        "CHPASSWD_COMMAND",
        "CHPASSWD_REDIRECT",
        "CHPASSWD_RECORD",
        "TIER2_PATTERN",
        "TIER3_PATTERN",
        "PRIV_ESC_PATTERN",
    ):
        assert isinstance(getattr(patterns, name), re.Pattern), name


def test_redaction_consumes_the_published_tables() -> None:
    # The executor must reach the same compiled objects, not a shadow copy.
    # `redact` reads through the module on each call, so patching the public
    # name on `patterns` flows through.
    saw_called = False
    original = patterns.REDACTION_PREFIX_PATTERNS

    class _MarkerPattern:
        def sub(self, _repl: str, text: str) -> str:
            nonlocal saw_called
            saw_called = True
            return text

    try:
        patterns.REDACTION_PREFIX_PATTERNS = ((_MarkerPattern(), "x"),)  # type: ignore[misc]
        redaction.redact("nothing-secret-here")
    finally:
        patterns.REDACTION_PREFIX_PATTERNS = original  # type: ignore[misc]
    assert saw_called, "redact() did not consume patterns.REDACTION_PREFIX_PATTERNS"


def test_policy_consumes_the_published_tables() -> None:
    # As above: with TIER3_PATTERN swapped for one that matches anything,
    # every command must classify Tier 3.
    original = patterns.TIER3_PATTERN
    try:
        patterns.TIER3_PATTERN = re.compile(r".+")  # type: ignore[misc]
        assert policy.classify("shell_exec", "ls").name == "IRREVERSIBLE"
    finally:
        patterns.TIER3_PATTERN = original  # type: ignore[misc]


# --- Redaction: positive (catches the secret) + negative (does not over-scrub) ---


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("htpasswd -b users alice SAMPLE", "htpasswd -b users alice [REDACTED]"),
        ("htpasswd -bnB alice SAMPLE", "htpasswd -bnB alice [REDACTED]"),
        ("htpasswd -nb \\\n  alice SAMPLE", "htpasswd -nb \\\n  alice [REDACTED]"),
        ("sudo -- htpasswd -nb alice SAMPLE", "sudo -- htpasswd -nb alice [REDACTED]"),
        (
            "htpasswd -b -r 5000 -- file alice SAMPLE",
            "htpasswd -b -r 5000 -- file alice [REDACTED]",
        ),
        (
            "htpasswd -cB -C 10 -b 'user file' alice 'SAMPLE x'",
            "htpasswd -cB -C 10 -b 'user file' alice [REDACTED]",
        ),
        ("sudo /usr/bin/htpasswd -nb alice SAMPLE", "sudo /usr/bin/htpasswd -nb alice [REDACTED]"),
        ('wpa_passphrase "guest wifi" "SAMPLE words"', 'wpa_passphrase "guest wifi" [REDACTED]'),
        (r"wpa_passphrase guest\ wifi SAMPLE\ words", r"wpa_passphrase guest\ wifi [REDACTED]"),
        ("curl -b sid=SAMPLE https://example.org", "curl -b [REDACTED] https://example.org"),
        ("curl --expand-cookie sid=SAMPLE URL", "curl --expand-cookie [REDACTED] URL"),
        ("curl --expand-cookie=sid=SAMPLE URL", "curl --expand-cookie=[REDACTED] URL"),
        ("curl -bsid=SAMPLE -b 'a=1; b=SAMPLE'", "curl -b[REDACTED] -b [REDACTED]"),
        ('curl --cookie="sid=SAMPLE" -o file', "curl --cookie=[REDACTED] -o file"),
        ('curl -b sid="SAMPLE$(id)"; pwd', 'curl -b "[REDACTED]$(id)"; pwd'),
        ("curl -b \\\n  sid=SAMPLE", "curl -b \\\n  [REDACTED]"),
        ("echo SAMPLE | sudo -S id", "echo [REDACTED] | sudo -S id"),
        ("echo SAMPLE words | sudo -SE id", "echo [REDACTED] [REDACTED] | sudo -SE id"),
        ("echo -n 'SAMPLE text'|sudo -u account -S id", "echo -n [REDACTED]|sudo -u account -S id"),
        (r"printf '%s\n' SAMPLE | sudo --stdin id", r"printf '%s\n' [REDACTED] | sudo --stdin id"),
        ("printf %s SAMPLE SAMPLE | sudo -S id", "printf %s [REDACTED] [REDACTED] | sudo -S id"),
        (
            r"printf '%s\n' SAMPLE visible | sudo -S id",
            r"printf '%s\n' [REDACTED] visible | sudo -S id",
        ),
        (
            "printf %s alice:SAMPLE SAMPLE | sudo -n -- chpasswd",
            "printf %s alice:[REDACTED] [REDACTED] | sudo -n -- chpasswd",
        ),
        ("echo alice:SAMPLE | chpasswd", "echo alice:[REDACTED] | chpasswd"),
        ("echo alice:SAMPLE words | chpasswd", "echo alice:[REDACTED] [REDACTED] | chpasswd"),
        ("echo 'alice:SAMPLE x' | sudo chpasswd", "echo 'alice:[REDACTED]' | sudo chpasswd"),
        (r"printf '%s\n' alice:SAMPLE | chpasswd", r"printf '%s\n' alice:[REDACTED] | chpasswd"),
        (
            r"printf '%s:%s\n' alice SAMPLE bob SAMPLE | sudo chpasswd",
            r"printf '%s:%s\n' alice [REDACTED] bob [REDACTED] | sudo chpasswd",
        ),
        (
            r"printf 'alice:%s\n' SAMPLE | chpasswd",
            r"printf 'alice:%s\n' [REDACTED] | chpasswd",
        ),
        (
            "for h in a; do curl -b sid=SAMPLE $h; done",
            "for h in a; do curl -b [REDACTED] $h; done",
        ),
        (
            "if true; then htpasswd -nb al SAMPLE; fi",
            "if true; then htpasswd -nb al [REDACTED]; fi",
        ),
        ("if ! wpa_passphrase wifi SAMPLE", "if ! wpa_passphrase wifi [REDACTED]"),
        ("{ echo SAMPLE | sudo -S id; }", "{ echo [REDACTED] | sudo -S id; }"),
        ("time echo alice:SAMPLE | chpasswd", "time echo alice:[REDACTED] | chpasswd"),
        ("chpasswd <<< 'alice:SAMPLE'", "chpasswd <<< 'alice:[REDACTED]'"),
        ("chpasswd <<<alice:SAMPLE host:port", "chpasswd <<<alice:[REDACTED] host:port"),
        (
            "sudo chpasswd <<'EOF'\nalice:SAMPLE x\nbob:SAMPLE\nEOF\nhost:port",
            "sudo chpasswd <<'EOF'\nalice:[REDACTED]\nbob:[REDACTED]\nEOF\nhost:port",
        ),
    ],
)
def test_positional_credentials(command: str, expected: str) -> None:
    assert redaction.redact_counted(command) == (expected, expected.count("[REDACTED]"))
    assert redaction.redact_counted(expected) == (expected, 0)


@pytest.mark.parametrize(
    "command",
    [
        "htpasswd -B users alice",
        "htpasswd -b users alice",
        "htpasswd -n alice",
        "htpasswd --nonsense-b file user sample",
        "htpasswd -nb alice # usage comment",
        "wpa_passphrase 'guest wifi' < input",
        "echo wpa_passphrase guest docs",
        "echo 'curl -b sid=example'",
        "echo do curl -b sid=example",
        "grep then curl -b sid=example",
        "do=1 docurl -b sid=example",
        r"echo text\; curl -b sid=example",
        "curl -b cookies.txt --cookie=/tmp/jar --cookie-jar out",
        "curl -b - https://example.org/?q=test",
        "curl --cookie= https://example.org/?q=test",
        "curl --expand-cookie= https://example.org/?q=test",
        "curl --expand-cookie jar.txt https://example.org/?q=test",
        "curl -H 'X-Test: -b sid=sample' https://example.org",
        "curl -o -b https://example.org/?q=test",
        "curl --header -b https://example.org/?q=test",
        "curl --cookie -b https://example.org/?q=test",
        "curl -- -b sid=example",
        "git checkout -b branch=name",
        "echo status | sudo -s",
        "echo status | sudo -uS id",
        "echo status | sudo cat -S",
        "echo status | sudo -- cat -S",
        "echo status || sudo -S id",
        "echo status | chpasswd-helper",
        "echo name:value | cut -d: -f1",
        "chpasswd < accounts",
        "cat <<EOF\nhost:port\nEOF",
    ],
)
def test_positional_credentials_leave_other_arguments_visible(command: str) -> None:
    assert redaction.redact_counted(command) == (command, 0)


@pytest.mark.parametrize(
    "option",
    [
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-ascii",
        "--data-urlencode",
        "--expand-data",
        "--expand-data-urlencode",
        "--json",
        "--url-query",
        "--noproxy",
        "--proxy-header",
        "-Gd",
    ],
)
def test_curl_values_do_not_change_cookie_positions(option: str) -> None:
    target = "https://example.invalid/path?q=one"
    prefix = f"curl {option} -b"
    assert redaction.redact_counted(f"{prefix} {target}") == (f"{prefix} {target}", 0)
    for flag in ("-b", "--cookie"):
        command = f"{prefix} {flag} sid=SAMPLE {target}"
        expected = f"{prefix} {flag} [REDACTED] {target}"
        assert redaction.redact_counted(command) == (expected, 1)
        assert redaction.redact_counted(expected) == (expected, 0)


@pytest.mark.parametrize(
    "unit",
    [
        "curl -b a=x;",
        "htpasswd -nb a x;",
        "echo x | sudo -u x ",
        "wpa_passphrase 'a; x' b;",
        r"\; curl -b file ",
    ],
)
def test_positional_rules_are_bounded(unit: str) -> None:
    text = unit * (200_000 // len(unit))
    assert_linear_text(redaction.redact, text)


def test_authorization_header_positive_and_negative() -> None:
    # Positive: the structure-preserving pattern collapses the value of
    # `Authorization: <value>` to the placeholder.
    out = redaction.redact("Authorization: superSecret123")
    assert "superSecret123" not in out
    assert "Authorization:" in out  # prefix preserved
    # Negative: "authorization" in body text, without a `:`/`=` separator and
    # value, is untouched.
    assert "the authorization to act" in redaction.redact("he had the authorization to act")


def test_authorization_header_redacts_whole_bearer_value() -> None:
    # B-023 regression: the Authorization regex consumed only the first
    # whitespace-delimited token after `:`, so `Authorization: Bearer <token>`
    # became `Authorization: [REDACTED] <token>` and the bearer value reached
    # the audit log. The whole header value must be consumed.
    out = redaction.redact("Authorization: Bearer abcdef123456")
    assert "abcdef123456" not in out
    assert "Bearer" not in out
    assert "Authorization:" in out


def test_authorization_header_value_stops_at_quote() -> None:
    # Quoted-CLI form: the redactor must stop at the closing quote and not eat
    # the next argv token. Exact-output assertion, because substring checks can
    # mask off-by-one bleed into the next token.
    out = redaction.redact('curl -H "Authorization: Bearer abc.def-ghi" trailing-arg')
    assert out == 'curl -H "Authorization: [REDACTED]" trailing-arg'


def test_authorization_header_handles_basic_auth() -> None:
    # Non-Bearer schemes (Basic, Digest, ...) are redacted as a whole value too.
    out = redaction.redact("Authorization: Basic dXNlcjpwYXNzd29yZA==")
    assert "dXNlcjpwYXNzd29yZA" not in out
    assert "Basic" not in out
    assert "Authorization:" in out


def test_authorization_header_value_stops_at_newline() -> None:
    # Redacting the auth header must not bleed into the next header line.
    out = redaction.redact("Authorization: Bearer abc\nHost: example.org")
    assert "abc" not in out
    assert "Host: example.org" in out


def test_authorization_header_does_not_hide_trailing_shell_suffix() -> None:
    # Audit integrity: bare `Authorization:` redaction must not consume shell
    # suffixes outside the header value.
    text = ": Authorization: cover && echo suffix-output"
    out = redaction.redact(text)
    assert out == ": Authorization: [REDACTED] && echo suffix-output"


def test_authorization_header_json_dict_form() -> None:
    # JSON shape (e.g. a Python `headers={"Authorization": "Bearer X"}` passed
    # verbatim to the audit args): the prefix's optional quotes around key and
    # value let the pattern reach the closing quote without leaking.
    out = redaction.redact('{"Authorization": "Bearer abc.def-ghi"}')
    assert "Bearer" not in out
    assert "abc.def" not in out
    # Basic-auth variant: a base64 user:pass blob must not survive.
    out2 = redaction.redact('{"Authorization": "Basic dXNlcjpwYXNzd29yZA=="}')
    assert "dXNlcjpwYXNzd29yZA" not in out2
    assert "Basic" not in out2


def test_authorization_header_aws_sigv4() -> None:
    # AWS Signature v4 splits its value across commas:
    #   Authorization: AWS4-HMAC-SHA256 Credential=AKI..., SignedHeaders=..., Signature=<hex>
    # The Signature is the request-binding HMAC and is a secret; stopping at
    # the first comma would strand it. The pattern must consume through commas
    # to end of line or the closing quote.
    sigv4 = (
        "Authorization: AWS4-HMAC-SHA256 "
        "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
        "SignedHeaders=host;x-amz-date, "
        "Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024"
    )
    out = redaction.redact(sigv4)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024" not in out
    assert "SignedHeaders" not in out


def test_proxy_authorization_pinned() -> None:
    # Pinned so that narrowing the prefix cannot silently drop
    # `Proxy-Authorization`.
    out = redaction.redact("Proxy-Authorization: Bearer proxysecret123")
    assert "proxysecret123" not in out
    assert "Proxy-Authorization:" in out


def test_authorization_single_quoted_cli_form() -> None:
    # Single-quoted shell form, `curl -H 'Authorization: Bearer X'`: the value
    # must stop at the closing quote. Exact-output assertion, as above.
    out = redaction.redact("curl -H 'Authorization: Bearer abc' trailing-arg")
    assert out == "curl -H 'Authorization: [REDACTED]' trailing-arg"


def test_bearer_positive_and_negative() -> None:
    # The entire token, hyphenated suffix included, must be scrubbed. The
    # full token is asserted so a regression stopping at the hyphen fails.
    out = redaction.redact("Bearer abc.def-ghi")
    assert "abc.def-ghi" not in out
    assert "abc.def" not in out
    assert "-ghi" not in out
    assert "[REDACTED]" in out
    # "Bearer" as a word with no following token must not turn the next
    # punctuation into a placeholder.
    assert "(bearer." in redaction.redact("the messenger (bearer.) arrived")


def test_keyvalue_positive_and_negative() -> None:
    assert "topsecret" not in redaction.redact("password: topsecret")
    # An unrelated word containing "secret" is preserved.
    assert "secretariat" in redaction.redact("the secretariat opened at 9")


def test_json_quoted_key_secrets_redacted() -> None:
    # RED-6: the JSON shape `"key": "value"` puts a quote between keyword and
    # colon, which the earlier rules could not anchor past, so the value
    # leaked verbatim to the audit log. env_json / JSON in command|stdin is
    # the common delivery shape.
    r = redaction.redact
    assert "hunter2" not in r('{"password": "hunter2"}')
    assert "s3cret" not in r('{"secret":"s3cret"}')
    assert "toktok" not in r('{"token": "toktok"}')
    assert "keykey" not in r('{"api_key":"keykey"}')
    # The AWS secret access key has no whole-match fallback: in the
    # JSON-quoted-key shape the prefix rule is the only protection.
    aws = _synth("wJalr", "XUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    assert aws not in r(f'{{"AWS_SECRET_ACCESS_KEY": "{aws}"}}')
    # Compact multi-field: each secret redacted, non-secret fields preserved.
    out = r('{"password":"p1secret","api_key":"k1secret","host":"db01"}')
    assert "p1secret" not in out and "k1secret" not in out and '"host":"db01"' in out


def test_json_quoted_key_negatives_no_overscrub() -> None:
    # Unquoted forms keep the historical single-token behaviour byte-for-byte.
    assert redaction.redact("token=abc next") == "token=[REDACTED] next"
    # `_PATH` breaks the AWS `key[:=]` adjacency: not a secret, not scrubbed.
    assert redaction.redact("SECRET_ACCESS_KEY_PATH=/x") == "SECRET_ACCESS_KEY_PATH=/x"
    # ssh -p22 must remain untouched (the classic under-scrub guard).
    assert redaction.redact("ssh -p22 user@host") == "ssh -p22 user@host"


def test_redaction_is_linear_on_recurring_prefix() -> None:
    # RED-6 regression: a quoted-value lookahead form (`[^"'\r\n]+(?=["'])`)
    # is O(n^2) when the keyword prefix recurs across a large quote-free
    # argument, a ReDoS on the synchronous audit path (it bit an early draft
    # of the RED-6 fix). The lookahead form took tens of seconds on ~1 MB.

    payload = ("DB_PASSWORD=" + "x" * 50 + " ") * 20000  # ~1.2 MB, no quotes
    out = assert_linear_text(redaction.redact, payload)
    assert "xxxxx" not in out


def test_tier3_long_option_rm_positive_and_negative() -> None:
    # RED-7: `rm` long options were under-classified below Tier 3 by the
    # short-flag-only alternatives, so they were permitted in `guarded` and
    # skipped the confirmation broker.
    def c(s: str) -> str:
        return policy.classify("shell_exec", s).name

    assert c("rm --recursive --force /data") == "IRREVERSIBLE"
    assert c("rm --force -r /data") == "IRREVERSIBLE"
    assert c("rm -r --force /data") == "IRREVERSIBLE"
    assert c("rm --no-preserve-root -rf /") == "IRREVERSIBLE"
    assert c("rm a b c --force /data") == "IRREVERSIBLE"
    assert c("rm -rf /data") == "IRREVERSIBLE"  # short form unchanged
    # Negatives: a non-destructive rm and unrelated --force commands.
    assert c("rm file.txt") != "IRREVERSIBLE"
    assert c("npm install --force") != "IRREVERSIBLE"  # not rm


def test_tier3_long_option_is_bounded_no_redos() -> None:
    # RED-7 regression: the long-option alternative bounds the intervening-token
    # count (`{0,16}?`); an unbounded `*?` is O(n^2) on `rm rm rm ...` because
    # classify retries every `rm ` position with no `--force` to find.

    payload = "rm " * 200000  # ~600 KB of `rm `, no destructive flag
    assert_linear_text(lambda text: policy.classify("shell_exec", text), payload)


def test_pem_block_positive_and_negative() -> None:
    blob = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
    out = redaction.redact(blob)
    assert "AAAA" not in out
    # Negative: an unrelated PEM-looking sentence is not redacted.
    assert "begin private investigation" in redaction.redact("we begin private investigation now")


def test_url_creds_positive_and_negative() -> None:
    assert "://[REDACTED]@" in redaction.redact("https://user:pass@host/repo.git")
    # Negative: a colon in the path or in a port spec is not credentials.
    assert "http://host:8080/path" in redaction.redact("http://host:8080/path")


def test_mysql_compact_password_gated_by_family() -> None:
    # Positive: -p inside a mysql command is redacted.
    assert "leaked" not in redaction.redact("mysql -uroot -pleaked db")
    # Negative: -p in ssh/nmap is not redacted (the point of the family gate).
    assert "-p22" in redaction.redact("ssh -p22 user@host")
    assert "-p1-1000" in redaction.redact("nmap -p1-1000 host.example")


def test_provider_token_shapes_positive_and_negative() -> None:
    # Each provider shape collapses to the placeholder. Assertions use the
    # full input token so a partial-prefix capture leaves evidence and fails.
    ghp_token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    out = redaction.redact(ghp_token)
    assert ghp_token not in out
    assert "abcdefghij" not in out
    assert out == "[REDACTED]"
    akia_token = "AKIA0000000000000000"
    out = redaction.redact(akia_token)
    assert akia_token not in out
    assert out == "[REDACTED]"
    # Negative: a too-short look-alike does not trigger.
    assert "ghp_short" in redaction.redact("ghp_short")
    assert "AKIASHORT" in redaction.redact("AKIASHORT")


def test_openai_project_and_service_keys() -> None:
    # The bare `sk-[A-Za-z0-9]{16,}` shape missed the project / service /
    # admin prefixes because the internal hyphen broke the run. Each must
    # collapse whole; assert the full token is gone, not a fragment.
    for tok in (
        "sk-abcdefghijklmnopqrstuvwx",  # classic (unchanged behavior)
        "sk-proj-abcdefghijklmnopqrstuvwxyz1234",
        "sk-svcacct-abcdefghijklmnopqrstuvwxyz12",
        "sk-admin-abcdefghijklmnopqrstuvwxyz1234",
        # URL-safe opaque tail: the project/service body legitimately
        # contains `_` and `-`. A regression to an alnum-only tail would
        # stop at the first separator and leave the rest in the log.
        "sk-proj-abc_def-ghijklmnopqrstuvwxyz1234567890",
    ):
        out = redaction.redact(tok)
        assert tok not in out, tok
        assert out == "[REDACTED]", tok
    # Negative: a hyphenated identifier that merely starts `sk-` is not a
    # key (the run is broken by hyphens before the length floor is met).
    assert "sk-build-step" in redaction.redact("sk-build-step")


def test_google_secret_shapes_positive_and_negative() -> None:
    # Google API key (AIza + 35) and OAuth access token (ya29.<...>).
    api = "AIzaSyD-1234567890abcdefghijklmnopqrstuv"
    assert redaction.redact(api) == "[REDACTED]"
    oauth = "ya29.A0ARrdaM-abcdefghijklmnop1234567890"
    out = redaction.redact(oauth)
    assert "A0ARrdaM" not in out
    assert "[REDACTED]" in out
    # ya29 tokens are opaque and carry additional dots in the body; the
    # whole token must collapse, not just the run up to the next dot.
    dotted = "ya29.A0ARrdaMabcdefghijklmnop.1234567890abcdefghijklmnop"
    out_dotted = redaction.redact(dotted)
    assert "1234567890abcdefghijklmnop" not in out_dotted
    assert out_dotted == "[REDACTED]"
    # Negative: the bare prefixes without a long value are left intact.
    assert "AIza" in redaction.redact("the AIza prefix alone")
    assert "ya29 release" in redaction.redact("ya29 release notes")


def test_stripe_keys_positive_and_negative() -> None:
    for tok in (
        _synth("sk_live_", "0123456789abcdefABCDEFgh"),
        _synth("sk_test_", "0123456789abcdefABCDEFgh"),
        _synth("rk_live_", "51HCs0123456789abcdefABCDEF"),
        # Over-long body: an upper bound would have left a tail. The run is
        # unbounded so even a 110-char value collapses whole.
        _synth("sk_live_", "A" * 110),
    ):
        assert redaction.redact(tok) == "[REDACTED]", tok
    # Negative: `pk_live_` (publishable, not secret) and a non-Stripe
    # `sk_` word are not in scope; the env qualifier is required.
    assert "sk_local_thing" in redaction.redact("sk_local_thing")


def test_registry_and_jwt_shapes_positive_and_negative() -> None:
    # GitLab PAT, npm token, PyPI upload token.
    assert redaction.redact(_synth("glpat-", "ABCDEF1234567890abcd")) == "[REDACTED]"
    assert redaction.redact("npm_abcdefghijklmnopqrstuvwxyz0123456789") == "[REDACTED]"
    # Longer-than-reference npm token still collapses whole (unbounded body).
    assert redaction.redact("npm_" + "a" * 44) == "[REDACTED]"
    pypi = "pypi-AgEIcHlwaS5vcmcCABCDEFxyz1234567890abcd"
    assert redaction.redact(pypi) == "[REDACTED]"
    # JWT: header.payload.signature; both leading segments start `ey`.
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
    out = redaction.redact(jwt)
    assert "eyJzdWIiOiIxMjM0NTY3ODkwIn0" not in out
    assert "[REDACTED]" in out
    # Compact JWT with a small claim set: the payload segment is short
    # (`{"sub":"1"}`) but the token is still a bearer credential and must
    # be redacted (the header floor is the anchor, not the payload length).
    compact = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dozjgNryP4J3jVmNHl0w5N"
    out_compact = redaction.redact(compact)
    assert "eyJzdWIiOiIxIn0" not in out_compact
    assert "[REDACTED]" in out_compact
    # Negatives: short look-alikes / a dotted version string do not trigger.
    assert "glpat-short" in redaction.redact("glpat-short")
    assert "app.eyeball.v2" in redaction.redact("app.eyeball.v2")


def test_anthropic_and_huggingface_shapes_positive_and_negative() -> None:
    # AI-provider tokens that arrive bare in command args (audit pass
    # 2026-06-21, SEC-4). Built via _synth so the synthetic fixtures do not
    # trip secret-scanning push protection; assert the full token is gone.
    for tok in (
        # Anthropic: the `sk-ant-` hyphens break the bare `sk-<alnum>` run, so
        # this needs its own rule; the opaque body (URL-safe `_`/`-`) collapses
        # whole rather than stopping at the first separator.
        _synth("sk-ant-api03-", "abcdefghij_klmnopqrst-uvwxyz0123456789ABCD"),
        _synth("sk-ant-admin01-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
        # HuggingFace user access token (`hf_` + >=34 alnum); unbounded body.
        _synth("hf_", "a" * 34),
        _synth("hf_", "Z" * 50),
    ):
        assert redaction.redact(tok) == "[REDACTED]", tok
    # Negatives: short look-alikes stay intact (length floor not met).
    assert "sk-ant-tier" in redaction.redact("sk-ant-tier list")
    assert "hf_short" in redaction.redact("hf_short")


# --- Policy: positive (classifies high) + negative (near-miss stays low) ---


def test_tier3_positive_and_negative() -> None:
    assert policy.classify("shell_exec", "rm -rf /tmp/x").name == "IRREVERSIBLE"
    assert policy.classify("shell_exec", "shutdown -h now").name == "IRREVERSIBLE"
    # Negative: the start is anchored with `(?<![\w])`, so "shutdown" preceded
    # by a word char does not match. The heuristic is intentionally
    # conservative for boundary-adjacent forms such as "graceful-shutdown.md"
    # (`-` is a non-word char, so the anchor still fires); do not over-narrow
    # this test.
    assert policy.classify("shell_exec", "echo theshutdown").name == "REVERSIBLE"


def test_tier2_positive_and_negative() -> None:
    assert policy.classify("shell_exec", "systemctl restart nginx").name == "STATEFUL"
    assert policy.classify("shell_exec", "apt-get install foo").name == "STATEFUL"
    # Negative: `systemctl status` (read-only) is not Tier 2.
    assert policy.classify("shell_exec", "systemctl status nginx").name == "REVERSIBLE"


def test_priv_esc_positive_and_negative() -> None:
    assert policy.classify("shell_exec", "sudo ls /root").name == "STATEFUL"
    assert policy.classify("shell_exec", "doas ls /root").name == "STATEFUL"
    # Negative: "sudoku" must not match `\bsudo\b`.
    assert policy.classify("shell_exec", "echo sudoku-fan").name == "REVERSIBLE"


def test_tier_anchor_catches_nonword_start_alternatives() -> None:
    # POL-1 (adversarial audit): the anchor must let alternatives that begin
    # with a non-word char (> / :) fire. A leading `\b` made them dead code,
    # so disk-wipe-by-redirect, the fork bomb and >/etc/ writes classified
    # Tier 1 and were admitted in guarded mode.
    from relay_shell.policy import Tier, classify

    assert classify("shell_exec", "> /dev/sda") == Tier.IRREVERSIBLE
    assert classify("shell_exec", "cat /dev/zero > /dev/sda") == Tier.IRREVERSIBLE
    assert classify("shell_exec", ":(){ :|:& };:") == Tier.IRREVERSIBLE
    assert classify("shell_exec", "echo x >> /etc/passwd") == Tier.STATEFUL
    assert classify("shell_exec", "echo x > /etc/sudoers") == Tier.STATEFUL
    # Controls still classify high.
    assert classify("shell_exec", "rm -rf /") == Tier.IRREVERSIBLE
    assert classify("shell_exec", "dd if=/dev/zero of=/dev/sda") == Tier.IRREVERSIBLE
    assert classify("shell_exec", "systemctl restart nginx") == Tier.STATEFUL
    # No new false positives where the verb is only a substring.
    assert classify("shell_exec", "echo hello > /dev/null") == Tier.REVERSIBLE
    assert classify("shell_exec", "charm install foo") == Tier.REVERSIBLE
    assert classify("shell_exec", "ls -la") == Tier.REVERSIBLE


def test_windows_pwsh_tier3_positive_and_negative() -> None:
    # WIN-1 / ADR 0011: destructive PowerShell-7 cmdlets and cmd.exe verbs on a
    # Windows OpenSSH target must classify Tier 3, not fall through to Tier 1
    # (which would escape guarded/readonly mode and the ADR 0009 broker).
    def c(s: str) -> str:
        return policy.classify("ssh_exec", s).name

    for s in (
        # pwsh cmdlets (Remove-Item is Tier 3 only WITH -Recurse/-Force).
        r"Remove-Item -Recurse -Force C:\data",
        r"Remove-Item C:\logs -Recurse",
        r"Remove-Item -Path C:\x -Force",
        "Clear-Disk -Number 1",
        "Format-Volume -DriveLetter D",
        "Initialize-Disk 2",
        "Stop-Computer",
        "Restart-Computer -Force",
        "Remove-Service -Name Foo",
        "Remove-LocalUser bob",
        "Remove-LocalGroup admins",
        "Clear-EventLog -LogName System",
        # cmd.exe verbs reachable from pwsh (need the recursive/quiet flag).
        r"del /s /q C:\temp",
        r"del C:\temp /q",
        r"rd /s C:\x",
        r"rmdir /s /q C:\x",
        "format C:",
        "format /q /fs:ntfs D:",
        "diskpart",
        "vssadmin delete shadows /all",
        "bcdedit /set {default} recoveryenabled No",
        "cipher /w:C:",
        r"reg delete HKLM\Software\Foo /f",
        "reg.exe delete HKCU\\Foo",
        "sc delete Spooler",
        "wevtutil cl System",
    ):
        assert c(s) == "IRREVERSIBLE", s

    # Negatives: benign look-alikes must NOT over-classify to Tier 3.
    for s in (
        "Format-Table -AutoSize",  # formatting cmdlet, not disk format
        "Format-List Name",
        "Get-ChildItem -Recurse",  # a read, even with -Recurse
        r"Remove-Item single.txt",  # single-file delete, no -Recurse/-Force (parity with `rm file`)
        "format the report for A:",  # prose, not `format <drive>`
        "echo the Model del entry",  # `del` as a substring / no /s|/q
        r"del C:\onefile.txt",  # single delete, no /s or /q flag
        "Get-Service Spooler",  # read
        "Get-Item C:\\x",
    ):
        assert c(s) != "IRREVERSIBLE", s


def test_windows_pwsh_tier2_positive_and_negative() -> None:
    # WIN-1: stateful Windows operations (service control, package install,
    # firewall/registry changes, user/task creation, execution policy) classify
    # Tier 2: the Windows analogues of systemctl / apt / ufw / crontab.
    def c(s: str) -> str:
        return policy.classify("ssh_exec", s).name

    for s in (
        "Stop-Service Spooler",
        "Start-Service W32Time",
        "Restart-Service Spooler",
        "Set-Service Foo -StartupType Disabled",
        "sc stop Spooler",
        "sc.exe start Spooler",
        "net stop Spooler",
        "net start W32Time",
        "Install-Module Pester",
        "Install-Package Foo",
        "Uninstall-Module Foo",
        "choco install git",
        "winget install Vim.Vim",
        "Remove-NetFirewallRule -Name X",
        "Disable-NetFirewallRule -Name X",
        "New-NetFirewallRule -DisplayName X -Action Allow",
        "netsh advfirewall set allprofiles state off",
        r"reg add HKLM\Software\Foo /v Bar /d 1",
        "sc config Spooler start= disabled",
        "New-LocalUser bob",
        "Register-ScheduledTask -TaskName X",
        "schtasks /create /tn X /tr foo.exe /sc daily",
        "Set-ExecutionPolicy Bypass -Scope Process",
    ):
        assert c(s) == "STATEFUL", s

    # Negatives: read-only counterparts must stay low.
    for s in (
        "Get-Service Spooler",
        "Get-NetFirewallRule",
        "Get-LocalUser",
        "Get-ScheduledTask",
        "Get-ExecutionPolicy",
        "winget list",
        "choco list --local-only",
    ):
        assert c(s) == "REVERSIBLE", s


def test_windows_runas_priv_esc() -> None:
    # WIN-1: `runas` is the Windows sudo/doas/pkexec analogue; it also covers
    # PowerShell's `Start-Process -Verb RunAs` (the verb matches \brunas\b
    # case-insensitively). PRIV_ESC_PATTERN bumps it to Tier 2.
    def c(s: str) -> str:
        return policy.classify("ssh_exec", s).name

    assert c("runas /user:Administrator cmd.exe") == "STATEFUL"
    assert c("Start-Process pwsh -Verb RunAs") == "STATEFUL"
    # Negative: a word merely containing "runas" must not trip \brunas\b.
    assert c("echo runasteroid") == "REVERSIBLE"


def test_windows_classification_is_redos_bounded() -> None:
    # WIN-1 regression: the bounded-gap Windows rules (`Remove-Item ...
    # -Recurse`, `del ... /s`, `format ... <drive>`) use the same `{0,N}?`
    # ceiling as the RED-7 `rm` long-option rule, so classify stays linear on
    # a large argument that repeats the verb with no destructive flag.

    for payload in (
        "Remove-Item " * 100000,  # ~1.2 MB, never a -Recurse/-Force
        "del " * 200000,  # ~0.8 MB, never a /s or /q
        "format " * 200000,  # never a drive letter
    ):
        assert_linear_text(lambda text: policy.classify("ssh_exec", text), payload)


def test_redaction_compound_keyword_assignments() -> None:
    # RED-1 (adversarial audit): a secret keyword ending a compound name
    # (DB_PASSWORD=, APP_SECRET=, API_TOKEN=) is preceded by `_`, so a
    # `\b`-anchored prefix pattern never fired and the value leaked into the
    # audit log. The trailing `\s*[:=]\s*\S+` still gates it.
    for c in (
        "export DB_PASSWORD=prod-p@ss",
        "docker run -e API_TOKEN=abc123xyz svc",
        "REDIS_PASSWORD=hunter2",
        "myapp_secret=topsecret",
    ):
        out = redaction.redact(c)
        assert "[REDACTED]" in out, c
    joined = " ".join(
        redaction.redact(c)
        for c in (
            "export DB_PASSWORD=prod-p@ss",
            "API_TOKEN=abc123xyz",
            "REDIS_PASSWORD=hunter2",
            "myapp_secret=topsecret",
        )
    )
    for leaked in ("prod-p@ss", "abc123xyz", "hunter2", "topsecret"):
        assert leaked not in joined, leaked
    # Negative: ordinary key=value args are not over-redacted.
    for c in ("description=hello", "ls --color=auto", "filename=report.csv", "count=42"):
        assert "[REDACTED]" not in redaction.redact(c), c


def test_pem_redaction_matches_and_is_redos_bounded() -> None:

    # Still redacts a real PEM private-key block. v19: this one is unquoted, where each
    # line would be a separate shell command, so the line breaks stay visible and each
    # line is replaced; quoted, the block still collapses to one placeholder.
    key = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIBdummy" * 40 + "\n-----END RSA PRIVATE KEY-----"
    assert redaction.redact(key) == "[REDACTED]\n[REDACTED]\n[REDACTED]"
    assert redaction.redact(f"echo '{key}'") == "echo '[REDACTED]'"
    # RED-2: many unterminated BEGIN markers must not drive O(n^2) backtracking
    # on the synchronous audit redaction path.
    blob = "-----BEGIN PRIVATE KEY-----\n" * 6400
    out = assert_linear_text(redaction.redact, blob)
    # v16: an unterminated block is collapsed too (header plus key-like body),
    # so a key cut off by the argument cap cannot leak its first 500 characters.
    assert "[REDACTED]" in out


# --- 2026-10-14 audit: ReDoS in the classifier and the CLI-flag redaction rule ---


@pytest.mark.parametrize(
    "payload",
    [
        "\n" * 3000,
        " " * 30000,
        "\n \n " * 3000,
        "dd " * 30000,
        "; " * 20000,
    ],
    ids=["newlines", "spaces", "newline-space", "dd-repeat", "separators"],
)
def test_classifier_is_linear_on_whitespace_and_dd_runs(payload: str) -> None:
    # The classifier runs before the deny list on every call, so super-linear
    # backtracking here blocks the event loop for every connected session.
    assert_linear_text(lambda text: policy.classify("shell_exec", text), payload)


def test_cli_flag_redaction_is_not_quadratic_on_hyphen_digit_runs() -> None:
    assert_linear_text(redaction.redact, "-1" * 9000)


def test_growth_check_distinguishes_slow_linear_and_quadratic_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = gc.isenabled()
    now = 0

    def work(cost: int) -> int:
        nonlocal now
        now += cost
        return cost

    monkeypatch.setattr("helpers.thread_time", lambda: now)
    assert assert_linear(lambda n: work(10 * n), 1, 4) == 40
    # Both large batches in the first pair were interrupted. Subsequent
    # pairs run on a slower machine and must be compared at its own speed.
    delays = iter([1, 12, 1, 12, 4, 16, 4, 16, 4, 16, 4, 16])
    assert assert_linear(lambda _: work(next(delays)), 1, 4) == 12
    with pytest.raises(AssertionError, match="4x input"):
        assert_linear(lambda n: work(n * n), 1, 4)
    delays = iter([1, 16, 1, 16, 1, 4, 1, 4, 1, 16, 1, 16])
    with pytest.raises(AssertionError, match="4x input"):
        assert_linear(lambda _: work(next(delays)), 1, 4)
    with pytest.raises(ZeroDivisionError):
        assert_linear(lambda n: n // 0, 1, 4)
    assert gc.isenabled() == before


@pytest.mark.parametrize("quadratic", [False, True])
def test_growth_check_compares_sizes_at_the_same_speed(
    monkeypatch: pytest.MonkeyPatch, quadratic: bool
) -> None:
    # Each speed lasts for two batches. Measuring both small batches first
    # would reject linear work on a slowdown and miss quadratic work on a speedup.
    now = 0
    speeds = iter(([3, 3, 1, 1] if quadratic else [1, 1, 3, 3]) * 3)
    monkeypatch.setattr("helpers.thread_time", lambda: now)

    def work(n: int) -> int:
        nonlocal now
        now += next(speeds) * (n * n if quadratic else n)
        return n

    if quadratic:
        with pytest.raises(AssertionError, match="4x input"):
            assert_linear(work, 1, 4)
    else:
        assert assert_linear(work, 1, 4) == 4


def test_tier_still_detected_after_the_redos_rewrite() -> None:
    assert policy.classify("shell_exec", "dd if=/dev/zero of=/dev/sda bs=1M") == Tier.IRREVERSIBLE
    assert policy.classify("shell_exec", "ls\n\n   rm -rf /srv/data") == Tier.IRREVERSIBLE
    assert policy.classify("shell_exec", "bash -c '   rm -rf /srv/data'") == Tier.IRREVERSIBLE
    assert policy.classify("shell_exec", "FOO=1   sudo rm -rf /srv/data") == Tier.IRREVERSIBLE


def test_authorization_redaction_does_not_swallow_following_commands() -> None:
    # Regression: a bare-value Authorization consumed the rest of the command
    # line, so a destructive command after `;` vanished from the audit record.
    out = redaction.redact("echo authorization: x; rm -rf /var/lib/db")
    assert "x" not in out.split(";")[0].split("[REDACTED]")[-1]
    assert "rm -rf /var/lib/db" in out


@pytest.mark.parametrize(
    "line",
    [
        "SECRET_KEY={v}",
        "DJANGO_SECRET_KEY={v}",
        "ENCRYPTION_KEY={v}",
        "PRIVATE_KEY={v}",
        "SECRET_KEY_BASE={v}",
        'export SIGNING_KEY="{v}"',
    ],
)
def test_compound_key_variable_names_are_redacted(line: str) -> None:
    value = _synth("zx", "Q9pL3vT7mK2wR8")
    out = redaction.redact(line.format(v=value))
    assert value not in out and "[REDACTED]" in out


def test_pgp_private_key_block_is_redacted() -> None:
    body = _synth("lQdGBF", "abcdefghijklmnop")
    block = f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n{body}\n-----END PGP PRIVATE KEY BLOCK-----"
    out = redaction.redact(f"gpg --import <<'EOF'\n{block}\nEOF")
    assert body not in out


def test_patterns_version_is_17_or_later() -> None:
    assert int(patterns.PATTERNS_VERSION) >= 17


@pytest.mark.parametrize(
    ("keyword", "ordinary"),
    [
        ("ssh_passphrase=", "ssh_passphrase_file="),
        ("AWS_ACCESS_KEY_ID=", "AWS_ACCESS_KEY_ID_PATH="),
        ("WIFI_PSK=", "worktopsK="),
        ("client_assertion=", "client_assertion_type="),
        ("Mcp-Session-Id: ", "Mcp-Session-Identity: "),
        ("SESSION_ID=", "SESSION_IDLE_TIMEOUT="),
        ("--access-key ", "--access-key-file "),
        ("--psk ", "--psk-file "),
        ("--client-assertion ", "--client-assertion-type "),
        ("--session-id ", "--session-id-file "),
        ("--pass ", "--pass-through "),
        ("--signing-key ", "--signing-key-path "),
    ],
)
def test_credential_names_keep_other_options_visible(keyword: str, ordinary: str) -> None:
    target = "tool " + keyword + '"SAMPLE VALUE"; echo visible'
    red = redaction.redact(target)
    assert "SAMPLE" not in red and "VALUE" not in red and "[REDACTED]" in red
    assert red.endswith("; echo visible")
    clean = "tool " + ordinary + "sample"
    assert redaction.redact(clean) == clean


@pytest.mark.parametrize(
    ("prefix", "value"),
    [
        ("ASIA", "Q" * 16),
        ("glrt-", "a_3-" * 5),
        ("gldt-", "a" * 20),
        ("gloas-", "A" * 48),
        ("xapp-", "1-A12345678-123456789-" + "a" * 32),
    ],
)
def test_additional_credential_shapes_have_a_matching_fast_path(prefix: str, value: str) -> None:
    example = _synth(prefix, value)
    assert redaction.redact(example + "; echo ok") == "[REDACTED]; echo ok"
    ordinary = _synth(prefix, "example")
    assert redaction.redact(ordinary) == ordinary


@pytest.mark.parametrize(
    ("pattern", "direct", "other"),
    [
        (patterns.SUDO_STDIN_COMMAND, "/usr/bin/sudo -u ops -S id", "sudo -u ops id -S"),
        (patterns.SHELL_COMMAND_STRING, "bash -lc 'echo hello'", "sh script 'echo hello'"),
    ],
)
def test_credential_input_is_scoped_to_the_reader(
    pattern: re.Pattern[str], direct: str, other: str
) -> None:
    assert pattern.fullmatch(direct)
    assert not pattern.fullmatch(other)


@pytest.mark.parametrize(
    ("tool", "command", "tier"),
    [
        ("shell_exec", "sh -c 're\\\nboot'", Tier.IRREVERSIBLE),
        ("shell_exec", "sh -c 'trun\\\ncate -s 0 log'", Tier.STATEFUL),
        ("shell_exec", "sh -c 'sh -c \"re\\\nboot\"'", Tier.IRREVERSIBLE),
        ("shell_exec", "bash <<< 're\\\nboot'", Tier.IRREVERSIBLE),
        ("shell_exec", "eval 're\\\nboot'", Tier.IRREVERSIBLE),
        ("shell_exec", "printf '%s' 're\\\nboot'", Tier.REVERSIBLE),
        ("shell_exec", "sh -c 'printf \"%s\" re\\\nboot'", Tier.REVERSIBLE),
        ("shell_exec", "pwsh -C 'Restart-`\nComputer'", Tier.IRREVERSIBLE),
        ("shell_exec", "PowerShell.exe -Command 'Stop-`\r\nService sample'", Tier.STATEFUL),
        ("shell_exec", "pwsh -Command 'Get-`\nService sample'", Tier.REVERSIBLE),
        ("shell_exec", "pwsh -Command 'Stop-``\nService sample'", Tier.REVERSIBLE),
        ("shell_exec", "printf 'Stop-`\nService sample'", Tier.REVERSIBLE),
        ("ssh_exec", "Restart-`\nComputer", Tier.IRREVERSIBLE),
        ("ssh_spawn", "Stop-`\nService sample", Tier.STATEFUL),
        ("ssh_fanout", "Get-`\nService sample", Tier.REVERSIBLE),
        ("session_send", "Stop-`\r\nService sample", Tier.STATEFUL),
    ],
)
def test_a_program_has_its_own_continuations(tool: str, command: str, tier: Tier) -> None:
    assert policy.classify(tool, command) == tier


def test_a_command_string_keeps_the_stricter_decision() -> None:
    command = "sh -c 're\\\nboot'"
    assert policy.Policy("open").check("shell_exec", command).allowed
    guarded = policy.Policy("guarded").check("shell_exec", command)
    assert not guarded.allowed and guarded.tier is Tier.IRREVERSIBLE
    assert policy.classify("shell_exec", "reboot; sh -c 'true'") is Tier.IRREVERSIBLE
    deny = policy.Policy("guarded", allow="sh", deny="boot").check("shell_exec", command)
    assert not deny.allowed and "DENY" in deny.reason
    assert "eval" in policy.opaque_reasons("sh -c 'ev\\\nal echo'")
    assert "eval" not in policy.opaque_reasons("printf '%s' 'ev\\\nal echo'")


def test_only_a_program_from_an_open_descriptor_raises_the_floor() -> None:
    guarded = policy.Policy("guarded")
    assert guarded.check("shell_exec", "cat <&3").allowed
    assert guarded.check("shell_exec", "sh -c 'cat' <&3").allowed
    hidden = "sh -c bash <&3"
    call = guarded.check("shell_exec", hidden)
    assert not call.allowed and call.tier == Tier.STATEFUL
    assert "a program read from standard input" in call.basis
    assert policy.Policy("open").check("shell_exec", hidden).allowed
    relaxed = policy.Policy("guarded", opaque_tier=Tier.REVERSIBLE)
    assert relaxed.check("shell_exec", hidden).allowed
    assert not policy.Policy("open", deny="bash").check("shell_exec", hidden).allowed


@pytest.mark.parametrize(
    ("action", "read"),
    [
        ("btrfs subvolume delete /example", "btrfs subvolume list /example"),
        ("btrfs -q subvol delete /example", "btrfs subvol show /example"),
        ("restic forget --prune example", "restic snapshots"),
        ("restic prune", "restic stats"),
        ("borg delete example", "borg list example"),
        ("borg repo-delete", "borg repo-info"),
        ("borg compact", "borg info"),
        ("rclone purge sample:example", "rclone ls sample:example"),
        ("qm destroy 101", "qm status 101"),
        ("pct destroy 101", "pct status 101"),
        ("virsh vol-delete image", "virsh vol-info image"),
        ("btrfs --format json subvolume delete /x", "btrfs --format json subvolume list /x"),
        ("restic -r 'my repo' prune", "restic -r prune snapshots"),
        ("borg --repo=example compact", "borg --repo delete list"),
        ("rclone --config cfg purge sample:", "rclone --config purge ls sample:"),
        ("virsh -c qemu:///system vol-delete image", "virsh -c vol-delete list"),
    ],
)
def test_storage_and_guest_actions_in_command_position(action: str, read: str) -> None:
    for command in (action, f"true && /usr/bin/{action}", f"sudo -n {action}"):
        assert patterns.TIER3_PATTERN.search(command)
        assert patterns.matches_tier3(command)
        assert policy.classify("shell_exec", command) is Tier.IRREVERSIBLE
    for data in (read, f'printf "%s" "{action}"', f"my-{action}"):
        assert not patterns.TIER3_PATTERN.search(data)
        assert not patterns.matches_tier3(data)
        assert policy.classify("shell_exec", data) is Tier.REVERSIBLE


def test_storage_verbs_end_at_command_breaks() -> None:
    for text in ("restic prune; true", "sh -c 'borg repo-delete'", "ssh host qm destroy 101"):
        assert policy.classify("shell_exec", text) is Tier.IRREVERSIBLE
    for text in (
        "restic forgetful",
        "qm destroy-template 101",
        "virsh vol-delete.xml",
        "borg list delete",
        "rclone ls purge",
        "btrfs subvolume\ndelete /example",
        "restic --repo path\nprune",
        "borg -v; compact",
    ):
        assert policy.classify("shell_exec", text) is Tier.REVERSIBLE


def test_storage_option_scan_stays_linear() -> None:
    prefix = "restic " + "--quiet " * 6
    assert patterns.matches_tier3(prefix + "prune")
    assert not patterns.matches_tier3(prefix + "--quiet prune")
    assert not assert_linear_text(patterns.matches_tier3, "restic --repo prune snapshots;" * 2500)


@pytest.mark.parametrize("opened", ["$(('", '$(("', "\"${x#'", '"${x#"'])
@pytest.mark.parametrize("key", ["\x03", "\x08", "\x0c", "\x15", "\x17", "\x1b", "\x1c", "\x7f"])
@pytest.mark.parametrize("field", ["", "data", "line", "stdin"])
def test_editing_keys_end_nested_quoted_values(opened: str, key: str, field: str) -> None:
    text = (
        opened
        + "password=synthetic-before"
        + key
        + "Authorization:synthetic-after;echo visible"
        + opened[-1]
    )
    shown = redaction.redact(text, field=field)
    assert ";echo visible" in shown
    assert "synthetic-before" not in shown
    assert "synthetic-after" not in shown
    assert key in shown


@pytest.mark.parametrize("opened", ["$(('", '$(("', "\"${x#'", '"${x#"'])
@pytest.mark.parametrize("field", ["command", "script"])
def test_nested_quote_control_characters_in_scripts_remain_data(opened: str, field: str) -> None:
    text = opened + "\x03Authorization:synthetic;echo visible" + opened[-1]
    assert (
        redaction.redact(text, field=field) == opened + "\x03Authorization:[REDACTED]" + opened[-1]
    )


@pytest.mark.parametrize("opened", ["$(('", '$(("', "\"${x#'", '"${x#"'])
def test_nested_quoted_values_without_editing_keys_remain_masked(opened: str) -> None:
    text = opened + "Authorization:synthetic;echo data" + opened[-1]
    assert redaction.redact(text, field="data") == opened + "Authorization:[REDACTED]" + opened[-1]
