#!/usr/bin/env bash
# Aegida agent installer for Linux servers (RHEL/Rocky/Alma, SLES, Debian/Ubuntu, Raspberry Pi OS).
# The server runs only the agent; it reports to the console on your MacBook over pinned TLS.
#
#   sudo ./install/install-linux.sh
#   sudo ./install/install-linux.sh --uninstall
#
# Upgrading from Sentinel (the old name): the old service is stopped, /var/lib/sentinel is MOVED to
# /var/lib/aegida (enrollment, pinned console fingerprint, baseline, quarantine, fix records), Aegida is started
# and checked, and only then are the old unit, command and /opt/sentinel removed. No re-enrollment is needed.
#
# Report first, act second: prints exactly what it will do and waits for you to type INSTALL.
set -euo pipefail
umask 022

PREFIX="/opt/aegida"
BIN="/usr/local/bin/aegida-agent"
UNIT="/etc/systemd/system/aegida-agent.service"
STATE="/var/lib/aegida"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib-migrate.sh
. "$SRC/install/lib-migrate.sh"
OLD_PREFIX="/opt/sentinel"
OLD_BIN="/usr/local/bin/sentinel-agent"
OLD_UNIT="/etc/systemd/system/sentinel-agent.service"
OLD_STATE="/var/lib/sentinel"
MIGRATE=0
[[ -e "$OLD_PREFIX" || -e "$OLD_UNIT" ]] && MIGRATE=1
UNINSTALL=0
[[ "${1:-}" == "--uninstall" ]] && UNINSTALL=1
[[ $# -gt 0 && $UNINSTALL -eq 0 ]] && { echo "unknown option: $1" >&2; exit 2; }

[[ "$(uname -s)" == "Linux" ]] || { echo "this script is for Linux" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

gate() {
  printf '\n%s\nType %s to continue: ' "$2" "$1"
  read -r ans
  [[ "$ans" == "$1" ]] || { echo "aborted, nothing changed"; exit 1; }
}

if [[ $UNINSTALL -eq 1 ]]; then
  echo "Will remove: $UNIT, $PREFIX, $BIN"
  [[ $MIGRATE -eq 1 ]] && echo "  and the old Sentinel install: $OLD_UNIT, $OLD_PREFIX, $OLD_BIN"
  echo "Will KEEP: $STATE (baseline, quarantine, enrollment) - delete by hand if wanted"
  [[ -e "$OLD_STATE" ]] && echo "  and the old $OLD_STATE"
  gate UNINSTALL "Quarantined files stay in $STATE/quarantine."
  systemctl disable --now aegida-agent 2>/dev/null || true
  systemctl disable --now sentinel-agent 2>/dev/null || true
  rm -f "$UNIT" "$BIN" "$OLD_UNIT" "$OLD_BIN"
  [[ -L /usr/sbin/aegida-agent ]] && rm -f /usr/sbin/aegida-agent
  [[ -L /usr/sbin/sentinel-agent ]] && rm -f /usr/sbin/sentinel-agent
  rm -rf "$OLD_PREFIX"
  [[ -d /run/systemd/system ]] && systemctl daemon-reload
  rm -rf "$PREFIX"
  echo "uninstalled"
  exit 0
fi

PY="$(command -v python3 || true)"
[[ -n "$PY" ]] || { echo "python3 not found (RHEL: dnf install python3; SLES: zypper in python3)" >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' \
  || { echo "need Python 3.8+, found $("$PY" -V)" >&2; exit 1; }
"$PY" -c 'import venv, ensurepip' 2>/dev/null \
  || { echo "python venv module missing (Debian/Pi: apt install python3-venv)" >&2; exit 1; }

PSUTIL_SRC="pip (PyPI)"
"$PY" -c 'import psutil' 2>/dev/null && PSUTIL_SRC="system package (already installed)"

MODE="fresh install"
[[ -d "$PREFIX" ]] && MODE="UPDATE of existing install (enrollment, baseline and quarantine in $STATE are kept)"
if [[ $MIGRATE -eq 1 ]]; then
  MODE="UPGRADE from Sentinel: old service stopped, $OLD_STATE moved to $STATE, old install removed after a health check"
  if [[ -e "$OLD_STATE" && -e "$STATE" && -n "$(ls -A "$STATE" 2>/dev/null)" ]]; then
    echo "both $OLD_STATE and $STATE exist; move or delete one by hand, then rerun. Nothing changed." >&2; exit 1
  fi
fi
cat <<EOF
=== Aegida install plan (Linux agent) ===
Mode:        $MODE
Source:      $SRC
Python:      $PY ($("$PY" -V 2>&1))
Install to:  $PREFIX  (code + venv; psutil from $PSUTIL_SRC)
Command:     $BIN
Service:     $UNIT (root) - installed but NOT started until you enroll
State:       $STATE (mode 700)
SELinux:     $(command -v getenforce >/dev/null && getenforce || echo "n/a")
EOF
if [[ $MIGRATE -eq 1 ]]; then cat <<EOF
Migration:   stop sentinel-agent, move $OLD_STATE -> $STATE (no re-enrollment needed),
             start aegida-agent, then delete $OLD_UNIT, $OLD_BIN and $OLD_PREFIX once it runs.
             Files earlier fixes wrote (e.g. 01-sentinel-hardening.conf) keep their names so Revert still works.
EOF
fi
echo "Nothing is scanned, quarantined or changed by this installer."
gate INSTALL "Proceed with installation?"

OLD_RAN=0
if [[ $MIGRATE -eq 1 ]]; then
  echo "[0/4] stopping Sentinel and moving its state"
  systemctl is-active --quiet sentinel-agent 2>/dev/null && OLD_RAN=1
  systemctl is-enabled --quiet sentinel-agent 2>/dev/null && OLD_RAN=1
  systemctl disable --now sentinel-agent 2>/dev/null || true
  move_dir "$OLD_STATE" "$STATE"
fi

echo "[1/4] copying files"
mkdir -p "$PREFIX"
cp -a "$SRC/." "$PREFIX/"
# the phone app's signing key has no business on a server
rm -rf "${PREFIX:?}/android/signing"
rm -rf "$PREFIX/venv" "$PREFIX/.git"
find "$PREFIX" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$PREFIX"
# cp -a keeps the source's modes; the service runs as root, but read-only commands should work for other users too
chmod -R a+rX,go-w "$PREFIX"
[[ -f "$PREFIX/local.conf" ]] && chmod 600 "$PREFIX/local.conf"

echo "[2/4] venv"
"$PY" -m venv --system-site-packages "$PREFIX/venv"
if ! "$PREFIX/venv/bin/python" -c 'import psutil' 2>/dev/null; then
  "$PREFIX/venv/bin/pip" install -q -r "$PREFIX/requirements.txt"
fi

echo "[3/4] $BIN"
cat > "$BIN" <<EOF
#!/bin/sh
# cd first: python -m searches the current directory, which must never be attacker-controlled
cd "$PREFIX" || exit 1
AEGIDA_STATE="\${AEGIDA_STATE:-$STATE}" PYTHONPATH="$PREFIX" exec "$PREFIX/venv/bin/python" -m aegida_agent "\$@"
EOF
chmod 755 "$BIN"
# openSUSE/RHEL sudo secure_path often omits /usr/local/bin, so `sudo aegida-agent` fails.
# Ask sudo itself (sudo -l doesn't show a compiled-in secure_path, as on openSUSE); we're root, so no password.
if command -v sudo >/dev/null && ! sudo -n sh -c 'command -v aegida-agent' >/dev/null 2>&1; then
  ln -sf "$BIN" /usr/sbin/aegida-agent
  echo "  sudo's secure_path lacks /usr/local/bin; linked /usr/sbin/aegida-agent so 'sudo aegida-agent' works"
fi
mkdir -p "$STATE"
chmod 700 "$STATE"

echo "[4/4] systemd unit (not enabled yet)"
cat > "$UNIT" <<EOF
[Unit]
Description=Aegida host security agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN run
Environment=AEGIDA_STATE=$STATE
Restart=on-failure
RestartSec=30
Nice=10
IOSchedulingClass=idle
# The agent must see the real /tmp, /home and /etc to do its job, so no PrivateTmp/ProtectHome.
# No NoNewPrivileges either: with SELinux enforcing, it stops everything the agent starts from switching to its own
# SELinux domain. Package scripts then fail halfway through an update (exit status 127), and docker can't be run.

[Install]
WantedBy=multi-user.target
EOF
if [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
else
  echo "  warning: systemd is not running here; start the agent another way (e.g. aegida-agent run under your init)"
fi
[[ -x /sbin/restorecon ]] && restorecon -R "$PREFIX" "$BIN" "$UNIT" "$STATE" 2>/dev/null || true
if [[ -d /run/systemd/system ]] && systemctl is-active --quiet aegida-agent; then
  echo "restarting running agent so it uses the new code"
  systemctl restart aegida-agent
  sleep 5
  systemctl is-active --quiet aegida-agent || {
    echo "INSTALL FAILED: the new code is in place but the agent isn't running. Its last log lines:" >&2
    journalctl -u aegida-agent -n 15 --no-pager >&2 || true
    exit 1
  }
  echo "  aegida-agent is running"
elif [[ -d /run/systemd/system && $OLD_RAN -eq 1 ]]; then
  echo "starting the agent (it was enrolled and running as Sentinel)"
  systemctl enable --now aegida-agent
fi

if [[ $MIGRATE -eq 1 ]]; then
  echo "checking the new install before removing the old one"
  ok=1
  if [[ $OLD_RAN -eq 1 ]]; then
    sleep 8
    if systemctl is-active --quiet aegida-agent; then echo "  aegida-agent is running"
    else ok=0; echo "  aegida-agent is NOT running (journalctl -u aegida-agent)"; fi
  fi
  [[ -f "$STATE/agent.json" || $OLD_RAN -eq 0 ]] || { ok=0; echo "  $STATE/agent.json is missing"; }
  if [[ $ok -eq 1 ]]; then
    rm -f "$OLD_UNIT" "$OLD_BIN"
    [[ -L /usr/sbin/sentinel-agent ]] && rm -f /usr/sbin/sentinel-agent
    rm -rf "$OLD_PREFIX"
    [[ -d /run/systemd/system ]] && systemctl daemon-reload
    echo "  removed the old Sentinel install"
  else
    note_migrated "$OLD_PREFIX" "$PREFIX"
    cat <<EOF
  The old install was kept so you can go back. To return to Sentinel:
    sudo systemctl disable --now aegida-agent; sudo mv $STATE $OLD_STATE; sudo systemctl enable --now sentinel-agent
EOF
  fi
fi

if [[ $MIGRATE -eq 1 && -f "$STATE/agent.json" ]]; then
  cat <<EOF

Upgraded from Sentinel. Enrollment, baseline, quarantine and fix records were kept; nothing to re-enroll.
The agent reports to the same console. Check it with: systemctl status aegida-agent
EOF
  exit 0
fi

cat <<EOF

Installed. Next steps:
  1. Try a local scan first (report only, changes nothing):  sudo aegida-agent scan
  2. In the console on your Mac, click "+ Add agent" and run command (2) "On your SERVER" here.
     Use the Mac's Tailscale IP (run 'tailscale ip -4' on the Mac), port 8766, and the --fingerprint.
     NOT the http://127.0.0.1:8765 command: that one is only for the Mac itself.
  3. If you run nginx/apache, the agent reads their access logs for scanners and prompt-injection probes.
EOF
