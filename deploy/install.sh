#!/usr/bin/env bash
set -euo pipefail

# relay-shell installer - idempotent. Creates a dedicated service account and venv,
# installs the package from this checkout with locked dependencies, lays down the
# systemd unit, hardening drop-in and logrotate config, and writes
# /etc/relay-shell/relay-shell.env from .env.example if it is absent. It does NOT
# enable or start the service: review the unit and configuration first.
#
# The service must be stopped. Installer-owned files are snapshotted first
# (scripts/installer_transaction.py); an interrupted run must be restored with
# `install.sh --recover` before installing again.
#
# Location: deploy/install.sh   Run as: root (sudo)   Usage: install.sh [--recover]

SCRIPT_NAME="$(basename "$0")"
PREFIX="/var/lib/relay-shell"
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

log() { echo "[$(date -Iseconds)] [$SCRIPT_NAME] $*"; }
die() { log "FATAL: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root"

# A root-owned lock directory avoids following attacker-created /run/lock links.
LOCK_DIR=/run/relay-shell-installer
[ ! -L "$LOCK_DIR" ] || die "installer lock directory is a symlink"
mkdir -p "$LOCK_DIR"
[ "$(stat -c %u "$LOCK_DIR")" -eq 0 ] || die "installer lock directory is not root-owned"
chmod 0700 "$LOCK_DIR"
exec 9>"$LOCK_DIR/lock"
flock -n 9 || die "another installer holds the lock"

require_stopped() {
    local state
    state=$(systemctl is-active relay-shell 2>/dev/null) || true
    case "$state" in
        inactive|failed|unknown) ;;
        *) log "FATAL: relay-shell must remain stopped (state: $state)" >&2; return 1 ;;
    esac
}
require_stopped || exit 1

RECOVERY_ROOT=/var/backups/relay-shell-installer
[ ! -L "$RECOVERY_ROOT" ] || die "recovery directory is a symlink"
mkdir -p "$RECOVERY_ROOT"
[ "$(stat -c %u "$RECOVERY_ROOT")" -eq 0 ] || die "recovery directory is not root-owned"
chmod 0700 "$RECOVERY_ROOT"
TRANSACTION_DRIVER="$SRC_DIR/scripts/installer_transaction.py"
case "${1:-}" in
    --recover)
        [ "$#" -eq 1 ] || die "usage: install.sh [--recover]"
        /usr/bin/python3 "$TRANSACTION_DRIVER" restore
        systemctl daemon-reload
        /usr/bin/python3 "$TRANSACTION_DRIVER" complete-restoration
        log "Interrupted installation restored and verified; service remains stopped"
        exit 0 ;;
    "") [ "$#" -eq 0 ] || die "usage: install.sh [--recover]" ;;
    *) die "usage: install.sh [--recover]" ;;
esac
if [ -e "$RECOVERY_ROOT/pending.json" ] || [ -L "$RECOVERY_ROOT/pending.json" ]; then
    die "unfinished installation requires explicit recovery with install.sh --recover"
fi

BUILD_DIR=
TRANSACTION=
TRANSACTION_PHASE=building
TARGETS=("$PREFIX/venv" /etc/relay-shell /etc/systemd/system/relay-shell.service
         /etc/systemd/system/relay-shell.service.d /etc/logrotate.d/relay-shell)
finish() {
    local result=$? rollback_ok=true
    trap - EXIT
    trap '' HUP INT TERM
    if [ -n "$BUILD_DIR" ]; then
        sudo -u relay-shell rm -rf -- "$BUILD_DIR" || result=1
    fi
    if [ "$result" -ne 0 ] && [ "$TRANSACTION_PHASE" != building ]; then
        # begin can fail or be interrupted on either side of publishing the
        # pending record. Once it returned, a missing record is a recovery error.
        if [ "$TRANSACTION_PHASE" = preparing ] &&
            [ ! -e "$RECOVERY_ROOT/pending.json" ] && [ ! -L "$RECOVERY_ROOT/pending.json" ]; then
            log "Preparation failed with no pending transaction. Managed targets unchanged by installer."
            log "Retained private recovery snapshot: $TRANSACTION"
            exit "$result"
        fi
        log "Installation failed; restoring prior runtime and managed configuration"
        if require_stopped && /usr/bin/python3 "$TRANSACTION_DRIVER" restore &&
            systemctl daemon-reload &&
            /usr/bin/python3 "$TRANSACTION_DRIVER" complete-restoration; then
            rollback_ok=true
        else
            rollback_ok=false
        fi
        if [ "$rollback_ok" = true ]; then
            log "Prior runtime and configuration restored; service remains stopped"
        else
            log "FATAL: automatic restoration incomplete; explicit recovery required" >&2
        fi
        log "Retained private recovery snapshot: $TRANSACTION"
    elif [ -n "$TRANSACTION" ]; then
        if [ "$TRANSACTION_PHASE" = mutating ] && ! /usr/bin/python3 "$TRANSACTION_DRIVER" complete; then
            log "FATAL: transaction completion unresolved; retain snapshot: $TRANSACTION" >&2
            exit 1
        fi
        rm -rf -- "$TRANSACTION" || log "WARN: private snapshot cleanup incomplete: $TRANSACTION"
    fi
    exit "$result"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Install a managed file. If the target exists and differs from the shipped template (a
# local edit, or an older release), keep one copy of it first so an upgrade never destroys
# an operator's change silently (A14-D15). The copy lives outside the directories that
# systemd and logrotate scan, so a stale copy is never read as configuration.
# SC-1: the copies live in the verified root-private recovery root, never under the
# service-owned home: the installer runs as root, and a directory or name the service
# account controls could redirect that write (a planted symlink) onto any file.
BACKUP_DIR="$RECOVERY_ROOT/preinstall"
prepare_backup_dir() {
    [ ! -L "$BACKUP_DIR" ] || die "pre-install backup directory is a symlink: $BACKUP_DIR"
    if [ ! -e "$BACKUP_DIR" ]; then
        mkdir -m 0700 -- "$BACKUP_DIR" || die "cannot create pre-install backup directory"
    fi
    if [ -L "$BACKUP_DIR" ] || [ ! -d "$BACKUP_DIR" ]; then
        die "pre-install backup directory is not a directory: $BACKUP_DIR"
    fi
    [ "$(stat -c %u -- "$BACKUP_DIR")" -eq "$(id -u)" ] ||
        die "pre-install backup directory is not owned by the installing user: $BACKUP_DIR"
    chmod 0700 -- "$BACKUP_DIR"
}
install_managed() {
    local mode="$1" src="$2" dst="$3" saved
    if [ -e "$dst" ] && ! cmp -s "$src" "$dst"; then
        prepare_backup_dir
        # mktemp creates a new file (O_EXCL, 0600) and never follows an existing name.
        saved=$(mktemp "$BACKUP_DIR/$(printf '%s' "$dst" | tr '/' '_').$(date +%Y%m%dT%H%M%S).XXXXXX") ||
            die "cannot create pre-install backup file"
        cp -pT -- "$dst" "$saved"
        log "WARN: $dst differs from the shipped template; previous copy saved as $saved"
    fi
    install -m "$mode" "$src" "$dst"
}

# Refuse an unsupported/missing profile before changing accounts or installation state.
INSTALL_PYTHON=python3
PROBE_PYTHON=(python3)
if [ -x "$PREFIX/venv/bin/python" ]; then
    INSTALL_PYTHON="$PREFIX/venv/bin/python"
    # The existing interpreter is service-owned and must never execute as root.
    PROBE_PYTHON=(sudo -u relay-shell "$INSTALL_PYTHON")
fi
PYTHON_PROFILE=$("${PROBE_PYTHON[@]}" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
case "$PYTHON_PROFILE" in
    3.12|3.14) ;;
    *) die "no qualified dependency lock for Python $PYTHON_PROFILE" ;;
esac
RUNTIME_LOCK="$SRC_DIR/requirements/runtime-py$PYTHON_PROFILE.txt"
[ -r "$RUNTIME_LOCK" ] || die "runtime dependency lock missing"
[ -r "$SRC_DIR/requirements-build.txt" ] || die "build tooling lock missing"
BOOTSTRAP_LOCK="$SRC_DIR/requirements-bootstrap.txt"
[ -r "$BOOTSTRAP_LOCK" ] || die "installer bootstrap lock missing"

log "Ensuring service account 'relay-shell'"
if ! id relay-shell >/dev/null 2>&1; then
    useradd --system --create-home --home-dir "$PREFIX" \
            --shell /usr/sbin/nologin relay-shell
fi

# Build with locked tooling in an owned disposable environment, not in the runtime.
BUILD_DIR=$(sudo -u relay-shell mktemp -d "$PREFIX/.build-XXXXXXXX")
sudo -u relay-shell "$INSTALL_PYTHON" -m venv "$BUILD_DIR/venv"
sudo -u relay-shell "$BUILD_DIR/venv/bin/python" -m pip install --quiet \
    --only-binary=:all: --no-deps --require-hashes -r "$BOOTSTRAP_LOCK"
sudo -u relay-shell "$BUILD_DIR/venv/bin/python" -m pip install --quiet \
    --only-binary=:all: --require-hashes -r "$SRC_DIR/requirements-build.txt"
sudo -u relay-shell "$BUILD_DIR/venv/bin/python" -m build --wheel --no-isolation \
    --outdir "$BUILD_DIR/dist" "$SRC_DIR"
shopt -s nullglob
wheels=("$BUILD_DIR"/dist/*.whl)
[ "${#wheels[@]}" -eq 1 ] || die "expected one locally built wheel"

# Freeze only installer-owned runtime/configuration. Mutable auth, SSH and audit
# state are not restored. /var/backups is outside the service-owned home.
TRANSACTION=$(mktemp -d "$RECOVERY_ROOT/install-XXXXXXXX")
printf '%s\n' "${TARGETS[@]}" >"$TRANSACTION/targets.txt"
for index in "${!TARGETS[@]}"; do
    target=${TARGETS[$index]}
    [ ! -L "$target" ] || die "managed target is a symlink: $target"
    if [ -e "$target" ]; then
        cp -a -- "$target" "$TRANSACTION/$index"
    fi
done
require_stopped || exit 1
TRANSACTION_PHASE=preparing
/usr/bin/python3 "$TRANSACTION_DRIVER" begin "$TRANSACTION"
TRANSACTION_PHASE=mutating
log "Creating venv at $PREFIX/venv"
if [ ! -x "$PREFIX/venv/bin/python" ]; then
    sudo -u relay-shell python3 -m venv "$PREFIX/venv"
fi
sudo -u relay-shell "$PREFIX/venv/bin/python" -m pip install --quiet \
    --only-binary=:all: --no-deps --require-hashes -r "$BOOTSTRAP_LOCK"
sudo -u relay-shell "$PREFIX/venv/bin/python" -m pip install --quiet \
    --only-binary=:all: --require-hashes -r "$RUNTIME_LOCK"
sudo -u relay-shell "$PREFIX/venv/bin/python" -m pip install --quiet \
    --no-index --no-deps --force-reinstall "${wheels[0]}"
# This venv is dedicated to Relay Shell. Remove distributions left by older
# dependency graphs; pip install/check alone do not enforce the locked inventory.
sudo -u relay-shell "$PREFIX/venv/bin/python" "$SRC_DIR/scripts/reconcile_runtime.py" \
    "$RUNTIME_LOCK" "$SRC_DIR/pyproject.toml" --prune
sudo -u relay-shell "$PREFIX/venv/bin/python" -m pip check

log "Audit log directory"
mkdir -p /var/log/relay-shell
chown relay-shell:relay-shell /var/log/relay-shell
if [ ! -e /var/log/relay-shell/audit.jsonl ]; then
    install -o relay-shell -g relay-shell -m 0600 /dev/null /var/log/relay-shell/audit.jsonl
fi
chattr +a /var/log/relay-shell/audit.jsonl 2>/dev/null || \
    log "WARN: could not set append-only (non-ext filesystem?)"

log "Installing systemd unit + hardening drop-in"
install_managed 0644 "$SRC_DIR/deploy/systemd/relay-shell.service" /etc/systemd/system/relay-shell.service
mkdir -p /etc/systemd/system/relay-shell.service.d
install_managed 0644 "$SRC_DIR/deploy/systemd/relay-shell.service.d/hardening.conf" \
        /etc/systemd/system/relay-shell.service.d/hardening.conf
systemctl daemon-reload

log "Installing logrotate config"
install_managed 0644 "$SRC_DIR/deploy/logrotate/relay-shell" /etc/logrotate.d/relay-shell

# DEP-2: 0750 root:relay-shell, not world-listable 0755: the env files hold
# deployment config. systemd reads the EnvironmentFile as root, so the service
# is unaffected.
install -d -m 0750 -o root -g relay-shell /etc/relay-shell
[ -e /etc/relay-shell/relay-shell.env ] || {
    install -m 0640 -o root -g relay-shell "$SRC_DIR/.env.example" /etc/relay-shell/relay-shell.env
    log "Wrote /etc/relay-shell/relay-shell.env from .env.example - EDIT IT before starting"
    log "For the HTTP service set RELAY_SHELL_TRANSPORT=http there (the example selects stdio)"
}

log "Done. Review /etc/relay-shell/relay-shell.env and the unit, then:"
log "  systemctl enable --now relay-shell"
log "  (HTTP transport: put deploy/Caddyfile in front; restrict the CIDRs)"
