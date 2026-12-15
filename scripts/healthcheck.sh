#!/usr/bin/env bash
set -euo pipefail

# Probe for the relay-shell HTTP transport. Exit 0 = healthy.
# For the stdio transport, liveness is the supervising client's concern.
#
#   healthcheck.sh          liveness: GET / gets any HTTP response (the listener is up)
#   healthcheck.sh --ready  readiness: GET /readyz returns 200 (ADR 0021), i.e. the
#                           audit sink is recording and, with OAuth on, the token
#                           store directory is usable. 503 means not ready.

HOST="${RELAY_SHELL_HTTP_HOST:-127.0.0.1}"
PORT="${RELAY_SHELL_HTTP_PORT:-8080}"
# An IPv6 literal (e.g. ::1, which the server accepts as its bind host) must be
# bracketed in a URL; unbracketed, curl rejects the URL and the probe reports the
# service down while it is up.
if [[ "$HOST" == *:* && "$HOST" != \[* ]]; then
    HOST="[$HOST]"
fi
MODE=live
case "${1:-}" in
    "") ;;
    --ready) MODE=ready ;;
    *)
        echo "usage: $0 [--ready]" >&2
        exit 2
        ;;
esac

if [[ "$MODE" == ready ]]; then
    URL="http://${HOST}:${PORT}/readyz"
else
    URL="http://${HOST}:${PORT}/"
fi

# curl's exit status is checked separately: on connection failure --write-out
# already emits 000, so a `|| echo 000` fallback would produce 000000 and could
# report the failure as healthy.
if ! code="$(curl --globoff -s -o /dev/null -w '%{http_code}' --max-time 5 "$URL")" ||
    [[ ! "$code" =~ ^[1-5][0-9]{2}$ ]]; then
    echo "relay-shell: UNHEALTHY (no response from $URL)"
    exit 1
fi
if [[ "$MODE" == ready ]]; then
    if [[ "$code" != 200 ]]; then
        echo "relay-shell: NOT READY (HTTP $code from $URL)"
        exit 1
    fi
    echo "relay-shell: ready (HTTP $code from $URL)"
    exit 0
fi
# Any HTTP response (including 401/403/404 from the auth/edge layer) proves the
# listener is up.
echo "relay-shell: ok (HTTP $code from $URL)"
exit 0
