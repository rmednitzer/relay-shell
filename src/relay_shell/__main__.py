"""Entrypoint: ``relay-shell`` / ``python -m relay_shell``.

Without flags it serves MCP on the configured transport. ``--version`` prints
the package version before loading settings. Other operator tasks include
``--check-config``, ``--verify-deploy``,
``--verify-audit`` and OAuth client administration (``--auth-*``).

Transport and all behaviour come from ``RELAY_SHELL_*`` environment variables (see
``.env.example``). Logging goes to **stderr** only: the stdio transport owns
stdout/stdin for JSON-RPC, so a stray stdout write would corrupt the stream.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import signal
import stat
import sys
from pathlib import Path
from typing import BinaryIO

import anyio
from mcp.server.mcpserver import MCPServer

from . import __version__
from .audit import verify_chain
from .config import get_settings
from .notices import config_warnings
from .server import Relay, build_server, http_transport_kwargs
from .verifier import Status, verify_deploy


def _access_path_only(record: logging.LogRecord) -> bool:
    """Remove queries before Uvicorn or a parent handler formats the access event."""
    # Uvicorn 0.58.0 passes the raw request target as the third of five
    # arguments. Its AccessFormatter also unpacks these fields directly.
    args = record.args
    if (
        record.msg == '%s - "%s %s HTTP/%s" %d'
        and isinstance(args, tuple)
        and len(args) == 5
        and isinstance(args[2], str)
    ):
        record.args = (*args[:2], args[2].partition("?")[0], *args[3:])
        return True

    # A changed format could put a query in the message itself. Keep a
    # visible diagnostic without sending the original to an access formatter.
    logging.getLogger("relay_shell").log(
        max(record.levelno, logging.WARNING),
        "Omitted request details due to an unexpected Uvicorn access log format",
    )
    return False


def _configure_logging() -> None:
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    for handler in list(root.handlers):
        root.removeHandler(handler)
    stderr = logging.StreamHandler(sys.stderr)
    stderr.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root.addHandler(stderr)


def _note_env_file() -> None:
    """Say so when settings are being read from a ``.env`` in the working directory.

    pydantic-settings looks for ``.env`` relative to the process working directory,
    and its values (policy mode, deny list, audit path ...) override the defaults. A
    service started from a shared or attacker-writable directory would pick up
    someone else's file, so make the source visible in the log.
    """
    env = Path(".env")
    if env.is_file():
        logging.getLogger("relay_shell").warning(
            "reading settings from %s in the working directory; run from a directory "
            "only the service account can write (systemd: WorkingDirectory=)",
            env.resolve(),
        )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="relay-shell",
        description=(
            "MCP server for audited shell and SSH operations. Without flags it "
            "serves MCP on RELAY_SHELL_TRANSPORT (stdio by default). Behaviour is "
            "configured via RELAY_SHELL_* environment variables; see "
            ".env.example for the full surface."
        ),
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the package version and exit without loading settings. Use alone.",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--check-config",
        action="store_true",
        help=(
            "Load settings, construct the server (audit sink, policy, "
            "inventory, OAuth if enabled) WITHOUT starting a transport, "
            "and exit 0 if everything initialized cleanly. Exits 2 on "
            "invalid configuration or a degraded audit sink. Intended "
            "for CI pipelines that bake an image."
        ),
    )
    modes.add_argument(
        "--verify-deploy",
        action="store_true",
        help=(
            "Compare each shipped deploy template (systemd unit + "
            "drop-in, logrotate, Caddyfile) against the file the "
            "installer is expected to have laid down on this host. "
            "Exits 0 if every entry matches, 2 if any DRIFT / MISSING / "
            "ABSENT_TEMPLATE is found. Intended for production drift "
            "detection and image-bake validation."
        ),
    )
    parser.add_argument(
        "--templates-dir",
        type=Path,
        default=None,
        help=(
            "Override the shipped-templates lookup. Default: the wheel's "
            "packaged copy, falling back to deploy/ next to this file."
        ),
    )
    parser.add_argument(
        "--install-prefix",
        type=Path,
        default=None,
        help=(
            "Treat this directory as a chroot-style root: each absolute "
            "install path is rebased under it. Used by tests and "
            "image-bake validation."
        ),
    )
    modes.add_argument(
        "--verify-audit",
        action="store_true",
        help=(
            "Verify the tamper-evident hash chain of an audit jsonl file "
            "(RELAY_SHELL_AUDIT_CHAIN=true). Fail-closed: exits 0 only when "
            "the file exists, carries a chained record, verifies clean, and is "
            "anchored to genesis. Exits 2 otherwise: a missing/empty log, a "
            "chain broken by an edit / reorder / insertion / interior "
            "deletion, or a non-genesis start (head-truncation). Pass "
            "--segment to accept a mid-stream rotation segment that "
            "legitimately starts at seq > 0. Tail-truncation is not detectable "
            "from one file; compare the latest seq against the off-host copy. "
            "Reads RELAY_SHELL_AUDIT_PATH unless --audit-path overrides it."
        ),
    )
    parser.add_argument(
        "--audit-path",
        type=str,
        default=None,
        help=(
            "Override the audit file for --verify-audit. Default: the "
            "configured RELAY_SHELL_AUDIT_PATH. Useful for verifying a "
            "rotated or shipped-off-host copy."
        ),
    )
    parser.add_argument(
        "--segment",
        action="store_true",
        help=(
            "For --verify-audit: accept a chain that is internally valid but "
            "starts at seq > 0 (a mid-stream rotation segment). Without it, a "
            "non-genesis start is treated as head-truncation and fails. A "
            "missing/empty log and a broken chain still fail regardless."
        ),
    )
    modes.add_argument(
        "--auth-list",
        action="store_true",
        help=(
            "List the registered OAuth clients and whether each is approved or "
            "pending (RELAY_SHELL_AUTH_STATE_DIR). A newly registered client stays "
            "pending until approved."
        ),
    )
    modes.add_argument(
        "--auth-import-client",
        nargs=2,
        metavar=("CLIENT_ID", "FILE"),
        help=(
            "Import reviewed local metadata for an HTTPS client ID. "
            "Requires HTTP, OAuth and separate operator approval. No network lookup."
        ),
    )
    modes.add_argument(
        "--auth-approve",
        metavar="CLIENT_ID",
        default=None,
        help="Approve a pending OAuth client so /authorize will issue it a code.",
    )
    modes.add_argument(
        "--auth-reject",
        metavar="CLIENT_ID",
        default=None,
        help=(
            "Remove an OAuth client with its approval, codes and tokens. Under "
            "single-client lockdown this reopens registration."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_out",
        help=(
            "Emit machine-readable output for --verify-deploy, --verify-audit "
            "and --auth-list (ignored otherwise)."
        ),
    )
    return parser


def _check_config() -> int:
    """Validate config + build the server without starting a transport.

    Returns 0 on success, 2 on any initialization failure or a degraded
    audit sink. All output goes to stderr so the stdio transport's
    contract is preserved even when this is called from a parent process
    that pipes our streams.
    """
    try:
        settings = get_settings()
    except Exception as exc:  # noqa: BLE001
        print(f"relay_shell: invalid configuration: {exc}", file=sys.stderr)
        return 2
    try:
        # build_server registers every tool and (for http+auth) constructs
        # the OAuth provider, validating audit path, ssh_config parse, and
        # the OAuth state dir as side effects of construction. The Relay
        # built inside is exposed as `mcp.relay` so we can read the audit
        # degraded flag here without opening the audit file a second time.
        server = build_server(settings)
        relay: Relay | None = getattr(server, "relay", None)
        if relay is None:  # defensive — build_server is expected to set it
            relay = Relay(settings)
    except Exception as exc:  # noqa: BLE001
        print(f"relay_shell: build_server failed: {exc}", file=sys.stderr)
        return 2

    if relay.audit.degraded:
        print(
            f"relay_shell: audit sink degraded ({relay.audit.degraded_reason}); "
            f"refuse this configuration for production deployment.",
            file=sys.stderr,
        )
        return 2

    for warning in config_warnings(settings):
        print(f"relay_shell: note: {warning}", file=sys.stderr)
    print(
        f"relay_shell: config OK "
        f"(transport={settings.transport}, "
        f"policy={settings.policy_mode}, "
        f"audit={settings.audit_path})",
        file=sys.stderr,
    )
    return 0


def _verify_deploy(
    templates_dir: Path | None,
    install_prefix: Path | None,
    json_out: bool,
) -> int:
    """Run drift detection and print a report.

    Returns 0 if every finding is OK, 2 otherwise. Errors never escape as
    tracebacks: ``verify_deploy()`` itself folds template-resolution failures
    into structured ``ABSENT_TEMPLATE`` findings.
    """
    report = verify_deploy(templates_dir=templates_dir, install_prefix=install_prefix)

    if json_out:
        payload = {
            "ok": report.ok,
            "findings": [
                {
                    "name": f.name,
                    "template": f.template,
                    "install_path": f.install_path,
                    "status": f.status.value,
                    "detail": f.detail,
                }
                for f in report.findings
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        # Column widths chosen so the longest name + status + path stays
        # under 100 cols for typical install paths.
        name_w = max((len(f.name) for f in report.findings), default=0)
        status_w = max((len(f.status.value) for f in report.findings), default=0)
        for f in report.findings:
            line = f"{f.name:<{name_w}}  {f.status.value:<{status_w}}  {f.install_path}"
            if f.detail and f.status is not Status.OK:
                line += f"  ({f.detail})"
            print(line)
        if report.ok:
            print("relay-shell: verify-deploy OK", file=sys.stderr)
        else:
            drift = len(report.by_status(Status.DRIFT))
            missing = len(report.by_status(Status.MISSING))
            absent = len(report.by_status(Status.ABSENT_TEMPLATE))
            print(
                f"relay-shell: verify-deploy FAILED "
                f"(drift={drift}, missing={missing}, absent_template={absent})",
                file=sys.stderr,
            )

    return 0 if report.ok else 2


def _verify_audit(audit_path: str | None, json_out: bool, segment: bool = False) -> int:
    """Verify the audit hash chain and print a report (fail-closed).

    Exits 0 only when the file exists, has at least one chained record, the
    chain verifies clean, and it is genesis-anchored (``--segment`` relaxes
    the anchor for a mid-stream rotation segment). A missing / empty /
    unchained log, a broken chain, or an unflagged non-genesis start exits 2,
    so the integrity check never blesses an absent or head-truncated trail.
    ``verify_chain`` never raises.
    """
    path = audit_path
    if path is None:
        try:
            path = get_settings().audit_path
        except Exception as exc:  # noqa: BLE001
            print(f"relay_shell: invalid configuration: {exc}", file=sys.stderr)
            return 2

    result = verify_chain(path)
    # Fail-closed: an integrity check must not return 0 for an absent, empty,
    # or head-truncated log just because no in-region break was found.
    if not result.present:
        reason, passed = f"audit file not found or unreadable: {path}", False
    elif result.records == 0:
        reason, passed = (
            "no chained records found — is RELAY_SHELL_AUDIT_CHAIN enabled, "
            "and has the server logged anything?",
            False,
        )
    elif not result.ok:
        reason, passed = result.reason, False
    elif not result.anchored and not segment:
        reason, passed = (
            f"{result.reason} — refusing a non-genesis start without --segment "
            "(possible head-truncation; pass --segment for a rotation segment)",
            False,
        )
    else:
        reason, passed = result.reason, True

    if json_out:
        print(
            json.dumps(
                {
                    "ok": passed,
                    "chain_ok": result.ok,
                    "present": result.present,
                    "anchored": result.anchored,
                    "segment_mode": segment,
                    "path": path,
                    "records": result.records,
                    "start_seq": result.start_seq,
                    "broken_at": result.broken_at,
                    "reason": reason,
                },
                indent=2,
            )
        )
    else:
        print(reason)
        summary = "relay-shell: verify-audit OK"
        if not passed:
            tail = f" (line {result.broken_at})" if result.broken_at else ""
            summary = f"relay-shell: verify-audit FAILED{tail}"
        print(summary, file=sys.stderr)
    return 0 if passed else 2


def _auth_admin(args: argparse.Namespace) -> int:
    """Manage local OAuth registrations. 0 ok, 2 on any failure."""
    from .auth.admin import approve_client, import_client, list_clients, reject_client
    from .auth.oauth import StoreUnreadableError

    try:
        settings = get_settings()
        state_dir = settings.auth_state_dir
    except Exception as exc:  # noqa: BLE001
        print(f"relay_shell: invalid configuration: {exc}", file=sys.stderr)
        return 2
    if args.auth_import_client is not None:
        client_id, filename = args.auth_import_client
        try:
            import_client(settings, client_id, Path(filename))
        except (OSError, ValueError, RecursionError, StoreUnreadableError):
            # Neither the document nor decoder or filesystem errors are safe to echo.
            print(
                "relay_shell: import refused. Check settings, metadata and local state. "
                "Inspect --auth-list before retrying.",
                file=sys.stderr,
            )
            return 2
        print("Client pending. Verify the registration with --auth-list before --auth-approve.")
        return 0
    try:
        if args.auth_approve is not None:
            if not approve_client(state_dir, args.auth_approve):
                print(
                    f"relay_shell: no such client or registration expired: {args.auth_approve}",
                    file=sys.stderr,
                )
                return 2
            print(f"approved {args.auth_approve}")
            return 0
        if args.auth_reject is not None:
            if not reject_client(state_dir, args.auth_reject):
                print(f"relay_shell: no such client: {args.auth_reject}", file=sys.stderr)
                return 2
            print(f"rejected {args.auth_reject}")
            return 0
        rows = list_clients(state_dir)
    except (FileNotFoundError, StoreUnreadableError, OSError) as exc:
        print(f"relay_shell: {exc}", file=sys.stderr)
        return 2
    if args.json_out:
        print(
            json.dumps(
                [
                    {
                        "client_id": r.client_id,
                        "status": r.status,
                        "redirect_uris": list(r.redirect_uris),
                        "legacy": r.legacy,
                    }
                    for r in rows
                ],
                indent=2,
            )
        )
    else:
        for r in rows:
            suffix = " (carried over)" if r.legacy else ""
            print(f"{r.client_id}  {r.status}{suffix}  {' '.join(r.redirect_uris)}")
        if not rows:
            print("no clients registered")
    return 0


def _install_sigterm_handler() -> None:
    """Convert SIGTERM into a KeyboardInterrupt so the shutdown finally
    block in ``main`` runs.

    systemd's ``systemctl stop`` and container orchestrators deliver
    SIGTERM by default. Python's default SIGTERM handler terminates the
    process without raising, which would skip ``relay.sessions.shutdown()``
    and ``relay.ssh.close_all()`` and leave long-running PTY children and
    SSH forwards behind. Re-raising as KeyboardInterrupt threads through
    the same path Ctrl-C uses. While serving stdio, the loop instead
    cancels the transport and its input together.
    """

    def _on_sigterm(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    with contextlib.suppress(ValueError):  # main thread only
        signal.signal(signal.SIGTERM, _on_sigterm)


async def _feed_stdin(source: int, writer: BinaryIO) -> None:
    """Pass bytes without interpreting lines or modifying the client's fd flags."""
    try:
        os.set_blocking(writer.fileno(), False)
        while True:
            await anyio.wait_readable(source)
            try:
                data = os.read(source, 65536)
            except BlockingIOError:
                continue
            if not data:
                return
            while data:
                await anyio.wait_writable(writer.fileno())
                written = writer.write(data)
                if written:
                    data = data[written:]
    finally:
        # EOF also releases a worker blocked halfway through a line.
        writer.close()


async def _run_stdio(server: MCPServer, relay: Relay | None) -> None:
    """Cancel the SDK and its input together, then clean up on the serving loop."""
    loop = asyncio.get_running_loop()
    try:
        async with contextlib.AsyncExitStack() as stack, anyio.create_task_group() as group:
            mode = os.fstat(0).st_mode
            if stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or os.isatty(0):
                # The SDK reads in a worker thread. Cancelling its awaiter cannot
                # wake read(2) on the client's pipe. Give it a pipe we can end,
                # leaving the SDK in charge of JSON-RPC and stdio isolation.
                source = os.dup(0)
                stack.callback(os.close, source)
                read_fd, write_fd = os.pipe()
                with os.fdopen(read_fd, "rb", buffering=0):
                    writer = stack.enter_context(os.fdopen(write_fd, "wb", buffering=0))
                    inheritable = os.get_inheritable(0)
                    os.dup2(read_fd, 0, inheritable=False)
                stack.callback(os.dup2, source, 0, inheritable=inheritable)
                group.start_soon(_feed_stdin, source, writer)

            for sig in (signal.SIGTERM, signal.SIGINT):
                old = signal.getsignal(sig)
                if old != signal.SIG_IGN:
                    loop.add_signal_handler(sig, group.cancel_scope.cancel)
                    stack.callback(signal.signal, sig, old)
                    stack.callback(loop.remove_signal_handler, sig)
            try:
                await server.run_stdio_async()
            finally:
                group.cancel_scope.cancel()
    finally:
        if relay is not None:
            await _shutdown(relay)


def main(argv: list[str] | None = None) -> int:
    """Build and run the server. Returns a process exit code."""
    parser = _build_arg_parser()
    arguments = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(arguments)

    if args.version:
        # argparse's version action would exit successfully even if a requested
        # deployment or audit check never ran.
        if arguments != ["--version"]:
            parser.error("--version must be used alone")
        print(f"{parser.prog} {__version__}")
        return 0

    _configure_logging()
    _install_sigterm_handler()

    if args.verify_deploy:
        return _verify_deploy(args.templates_dir, args.install_prefix, args.json_out)

    if args.verify_audit:
        return _verify_audit(args.audit_path, args.json_out, args.segment)

    if (
        args.auth_list
        or args.auth_import_client is not None
        or args.auth_approve is not None
        or args.auth_reject is not None
    ):
        return _auth_admin(args)

    if args.check_config:
        return _check_config()

    log = logging.getLogger("relay_shell")
    _note_env_file()
    try:
        settings = get_settings()
    except Exception as exc:  # noqa: BLE001
        print(f"relay_shell: invalid configuration: {exc}", file=sys.stderr)
        return 2

    try:
        server = build_server(settings)
    except Exception as exc:  # noqa: BLE001
        print(f"relay_shell: build_server failed: {exc}", file=sys.stderr)
        return 2
    for warning in config_warnings(settings):
        log.warning("unsafe setting: %s", warning)
    log.info(
        "relay_shell starting (transport=%s, policy=%s, audit=%s)",
        settings.transport,
        settings.policy_mode,
        settings.audit_path,
    )
    relay: Relay | None = getattr(server, "relay", None)
    exit_code = 0
    try:
        if settings.transport == "http":
            logging.getLogger("uvicorn.access").addFilter(_access_path_only)
            server.run(transport="streamable-http", **http_transport_kwargs(settings))
        else:
            asyncio.run(_run_stdio(server, relay))
    except KeyboardInterrupt:
        log.info("relay_shell stopped (interrupt)")
    except Exception as exc:  # noqa: BLE001
        log.error("relay_shell exited with error: %s", exc)
        exit_code = 1
    finally:
        # Graceful shutdown: tear down live PTY sessions and the SSH
        # connection cache + forwards so long-running children are reaped
        # instead of waiting on GC / process exit.
        if settings.transport == "http" and relay is not None:
            with contextlib.suppress(Exception):
                asyncio.run(_shutdown(relay))
    return exit_code


async def _shutdown(relay: Relay) -> None:
    with contextlib.suppress(Exception):
        await relay.sessions.shutdown()
    with contextlib.suppress(Exception):
        await relay.ssh.close_all()


if __name__ == "__main__":
    raise SystemExit(main())
