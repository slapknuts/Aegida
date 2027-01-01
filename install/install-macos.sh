#!/usr/bin/env bash
# Aegida installer for macOS: web console (runs as you) + agent (runs as root).
#
#   sudo ./install/install-macos.sh                  # console + local agent
#   sudo ./install/install-macos.sh --remote-agents  # also accept your server's agent over TLS on :8766
#   sudo ./install/install-macos.sh --uninstall
#
# Upgrading from Sentinel (the old name): this installer finds the old install, stops it, MOVES its agent state
# and console database to the Aegida folders (same TLS key, so enrolled servers keep trusting the console),
# starts Aegida, checks it, and only then removes the old launchd jobs and /usr/local/sentinel.
#
# Report first, act second: prints exactly what it will do and waits for you to type INSTALL.
set -euo pipefail
umask 022        # the console runs as you, not root: it must be able to read what this script writes

PREFIX="/usr/local/aegida"
BIN="/usr/local/bin/aegida-agent"
CONSOLE_LABEL="com.aegida.console"
AGENT_LABEL="com.aegida.agent"
AGENT_PLIST="/Library/LaunchDaemons/${AGENT_LABEL}.plist"
AGENT_STATE="/Library/Application Support/Aegida"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib-migrate.sh
. "$SRC/install/lib-migrate.sh"
OLD_PREFIX="/usr/local/sentinel"
OLD_BIN="/usr/local/bin/sentinel-agent"
OLD_CONSOLE_LABEL="com.sentinel.console"
OLD_AGENT_LABEL="com.sentinel.agent"
OLD_AGENT_PLIST="/Library/LaunchDaemons/${OLD_AGENT_LABEL}.plist"
OLD_STATE="/Library/Application Support/Sentinel"
REMOTE=0
UNINSTALL=0
for a in "$@"; do
  case "$a" in
    --remote-agents) REMOTE=1 ;;
    --uninstall) UNINSTALL=1 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

[[ "$(uname -s)" == "Darwin" ]] || { echo "this script is for macOS" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME="${SUDO_USER:?run via sudo from your normal account, not a root shell}"
USER_UID="$(id -u "$USER_NAME")"
USER_HOME="$(dscl . -read "/Users/$USER_NAME" NFSHomeDirectory | awk '{print $2}')"
CONSOLE_PLIST="$USER_HOME/Library/LaunchAgents/${CONSOLE_LABEL}.plist"
CONSOLE_DATA="$USER_HOME/.aegida-console"
OLD_CONSOLE_PLIST="$USER_HOME/Library/LaunchAgents/${OLD_CONSOLE_LABEL}.plist"
OLD_CONSOLE_DATA="$USER_HOME/.sentinel-console"
MIGRATE=0
[[ -e "$OLD_PREFIX" || -e "$OLD_AGENT_PLIST" || -e "$OLD_CONSOLE_PLIST" ]] && MIGRATE=1
KEPT_REMOTE=0
for pl in "$CONSOLE_PLIST" "$OLD_CONSOLE_PLIST"; do
  if [[ $REMOTE -eq 0 && -f "$pl" ]] && grep -q "0.0.0.0:8766" "$pl"; then
    REMOTE=1; KEPT_REMOTE=1   # an update keeps remote agents on; uninstall + reinstall to turn them off
  fi
done

gate() {  # gate WORD "message"
  printf '\n%s\nType %s to continue: ' "$2" "$1"
  read -r ans
  [[ "$ans" == "$1" ]] || { echo "aborted, nothing changed"; exit 1; }
}

if [[ $UNINSTALL -eq 1 ]]; then
  echo "Will remove:"
  echo "  launchd: $AGENT_PLIST, $CONSOLE_PLIST"
  echo "  files:   $PREFIX, $BIN"
  [[ $MIGRATE -eq 1 ]] && echo "  old Sentinel install: $OLD_AGENT_PLIST, $OLD_CONSOLE_PLIST, $OLD_PREFIX, $OLD_BIN"
  echo "Will KEEP (delete by hand if you want): $AGENT_STATE (baseline, quarantine), $CONSOLE_DATA (database)"
  for d in "$OLD_STATE" "$OLD_CONSOLE_DATA"; do [[ -e "$d" ]] && echo "  and the old $d"; done
  gate UNINSTALL "Quarantined files stay in $AGENT_STATE/quarantine."
  launchctl bootout "system/$AGENT_LABEL" 2>/dev/null || true
  launchctl bootout "gui/$USER_UID/$CONSOLE_LABEL" 2>/dev/null || true
  launchctl bootout "system/$OLD_AGENT_LABEL" 2>/dev/null || true
  launchctl bootout "gui/$USER_UID/$OLD_CONSOLE_LABEL" 2>/dev/null || true
  rm -f "$AGENT_PLIST" "$CONSOLE_PLIST" "$BIN" "$OLD_AGENT_PLIST" "$OLD_CONSOLE_PLIST" "$OLD_BIN"
  rm -rf "$PREFIX" "$OLD_PREFIX"
  echo "uninstalled"
  exit 0
fi

PY="$(command -v python3 || true)"
[[ -n "$PY" ]] || { echo "python3 not found. Install Xcode Command Line Tools: xcode-select --install" >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
  || { echo "need Python 3.9+, found $("$PY" -V)" >&2; exit 1; }

CONSOLE_ARGS="<string>-m</string><string>aegida_console</string>"
[[ $REMOTE -eq 1 ]] && CONSOLE_ARGS+="<string>--agent-listen</string><string>0.0.0.0:8766</string>"

MODE="fresh install"
[[ -d "$PREFIX" ]] && MODE="UPDATE of existing install (enrollment, baseline, quarantine and console database are kept)"
if [[ $MIGRATE -eq 1 ]]; then
  MODE="UPGRADE from Sentinel: old jobs stopped, data moved to the Aegida folders, old install removed after a health check"
  # refuse up front, before anything is stopped, if both old and new folders already hold data
  for pair in "$OLD_STATE|$AGENT_STATE" "$OLD_CONSOLE_DATA|$CONSOLE_DATA"; do
    o="${pair%%|*}"; n="${pair##*|}"
    if [[ -e "$o" && -e "$n" && -n "$(ls -A "$n" 2>/dev/null)" ]]; then
      echo "both $o and $n exist; move or delete one by hand, then rerun. Nothing changed." >&2; exit 1
    fi
  done
fi
cat <<EOF
=== Aegida install plan (macOS) ===
Mode:            $MODE
Source:          $SRC
Python:          $PY ($("$PY" -V 2>&1))
Install to:      $PREFIX  (code + venv with psutil)
Command:         $BIN
Console:         LaunchAgent for $USER_NAME -> http://127.0.0.1:8765/  (loopback only)
Remote agents:   $([[ $REMOTE -eq 1 ]] && echo "YES - TLS listener on 0.0.0.0:8766$([[ $KEPT_REMOTE -eq 1 ]] && echo ' (kept from your current install)' || echo ' (macOS firewall will ask to allow python)')" || echo "no (rerun with --remote-agents to add your server)")
Agent:           LaunchDaemon $AGENT_PLIST (root) - installed but NOT started until you enroll it
Agent state:     $AGENT_STATE
EOF
if [[ $MIGRATE -eq 1 ]]; then cat <<EOF
Migration:       stop $OLD_AGENT_LABEL + $OLD_CONSOLE_LABEL
                 move "$OLD_STATE" -> "$AGENT_STATE"
                 move $OLD_CONSOLE_DATA -> $CONSOLE_DATA  (same TLS key: enrolled servers keep working)
                 after the health check: delete $OLD_PREFIX, $OLD_BIN and the old plists
EOF
fi
echo "Nothing is scanned, quarantined or changed on your system by this installer."
gate INSTALL "Proceed with installation?"

OLD_AGENT_RAN=0
if [[ $MIGRATE -eq 1 ]]; then
  echo "[0/5] stopping Sentinel and moving its data"
  launchctl print "system/$OLD_AGENT_LABEL" >/dev/null 2>&1 && OLD_AGENT_RAN=1
  launchctl bootout "system/$OLD_AGENT_LABEL" 2>/dev/null || true
  launchctl bootout "gui/$USER_UID/$OLD_CONSOLE_LABEL" 2>/dev/null || true
  move_dir "$OLD_STATE" "$AGENT_STATE"
  move_dir "$OLD_CONSOLE_DATA" "$CONSOLE_DATA"
fi

echo "[1/5] copying files"
mkdir -p "$PREFIX"
rsync -a --delete --exclude venv --exclude '.git' --exclude '__pycache__' --exclude 'android/signing' "$SRC/" "$PREFIX/"
chown -R root:wheel "$PREFIX"
# rsync keeps the source's modes, and an editor or tool may have left files there readable only by their owner.
# Now that root owns the copy, that would lock out the console, which runs as $USER_NAME.
chmod -R a+rX,go-w "$PREFIX"
[[ -f "$PREFIX/local.conf" ]] && chmod 600 "$PREFIX/local.conf"

echo "[2/5] creating venv + installing psutil"
"$PY" -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip
"$PREFIX/venv/bin/pip" install -q -r "$PREFIX/requirements.txt"

echo "[3/5] installing $BIN"
cat > "$BIN" <<EOF
#!/bin/sh
# cd first: python -m searches the current directory, which must never be attacker-controlled
cd "$PREFIX" || exit 1
PYTHONPATH="$PREFIX" exec "$PREFIX/venv/bin/python" -m aegida_agent "\$@"
EOF
chmod 755 "$BIN"

echo "[4/5] console LaunchAgent for $USER_NAME"
mkdir -p "$USER_HOME/Library/LaunchAgents" "$USER_HOME/Library/Logs"
cat > "$CONSOLE_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$CONSOLE_LABEL</string>
  <key>ProgramArguments</key><array><string>$PREFIX/venv/bin/python</string>$CONSOLE_ARGS</array>
  <key>WorkingDirectory</key><string>$PREFIX</string>
  <key>EnvironmentVariables</key><dict><key>PYTHONPATH</key><string>$PREFIX</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$USER_HOME/Library/Logs/aegida-console.log</string>
  <key>StandardErrorPath</key><string>$USER_HOME/Library/Logs/aegida-console.log</string>
</dict></plist>
EOF
chown "$USER_NAME" "$CONSOLE_PLIST"
launchctl bootout "gui/$USER_UID/$CONSOLE_LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$USER_UID" "$CONSOLE_PLIST"

echo "[5/5] agent LaunchDaemon (not started yet)"
mkdir -p "$AGENT_STATE"
chmod 700 "$AGENT_STATE"
cat > "$AGENT_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$AGENT_LABEL</string>
  <key>ProgramArguments</key><array><string>$BIN</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>StandardOutPath</key><string>/Library/Logs/aegida-agent.log</string>
  <key>StandardErrorPath</key><string>/Library/Logs/aegida-agent.log</string>
</dict></plist>
EOF
chown root:wheel "$AGENT_PLIST"
chmod 644 "$AGENT_PLIST"

AGENT_STARTED=0
if launchctl print "system/$AGENT_LABEL" >/dev/null 2>&1; then
  AGENT_STARTED=1
  echo "restarting running agent so it uses the new code"
  launchctl kickstart -k "system/$AGENT_LABEL"
elif [[ $OLD_AGENT_RAN -eq 1 ]]; then
  AGENT_STARTED=1
  echo "starting the agent (it was enrolled and running as Sentinel)"
  launchctl bootstrap system "$AGENT_PLIST"
fi

echo "checking that it works"
sleep 2
answers=0                  # two in a row, so a console that is still shutting down doesn't count
for _ in $(seq 1 20); do
  if curl -fsS -o /dev/null --max-time 2 http://127.0.0.1:8765/api/ui/state 2>/dev/null; then answers=$((answers + 1)); else answers=0; fi
  [[ $answers -ge 2 ]] && break
  sleep 1
done
ok=1
if [[ $answers -ge 2 ]]; then echo "  console answers on 127.0.0.1:8765"
else ok=0; echo "  console did NOT answer on 127.0.0.1:8765"; fi
if [[ $AGENT_STARTED -eq 1 ]]; then
  sleep 3
  if launchctl print "system/$AGENT_LABEL" 2>/dev/null | grep "state = running" >/dev/null; then echo "  agent is running"
  else ok=0; echo "  agent is NOT running (see /Library/Logs/aegida-agent.log)"; fi
fi
if [[ $MIGRATE -eq 1 ]]; then
  if [[ $ok -eq 1 ]]; then
    rm -f "$OLD_AGENT_PLIST" "$OLD_CONSOLE_PLIST" "$OLD_BIN"
    rm -rf "$OLD_PREFIX"
    echo "  removed the old Sentinel install (logs in ~/Library/Logs and /Library/Logs are left)"
  else
    note_migrated "$OLD_PREFIX" "$PREFIX"
    cat <<EOF
  The old install was kept so you can go back. To return to Sentinel:
    sudo launchctl bootout system/$AGENT_LABEL; launchctl bootout gui/$USER_UID/$CONSOLE_LABEL
    sudo mv "$AGENT_STATE" "$OLD_STATE"; sudo mv "$CONSOLE_DATA" "$OLD_CONSOLE_DATA"
    sudo launchctl bootstrap system $OLD_AGENT_PLIST; launchctl bootstrap gui/$USER_UID $OLD_CONSOLE_PLIST
EOF
  fi
fi
if [[ $ok -eq 0 ]]; then
  cat >&2 <<EOF

INSTALL FAILED: the files were copied, but Aegida isn't working (see above). Your data is untouched.
Last lines of the console's log ($USER_HOME/Library/Logs/aegida-console.log):
EOF
  tail -n 8 "$USER_HOME/Library/Logs/aegida-console.log" >&2 || true
  exit 1
fi
cat <<EOF

Installed. Next steps:
  1. Open http://127.0.0.1:8765/ and set the admin password.
  2. Click "+ Add agent" and run the command it shows. Add --start to launch the agent service:
       sudo aegida-agent enroll --console http://127.0.0.1:8765 --code <CODE> --start
  3. Optional, for keylogger auditing: System Settings > Privacy & Security > Full Disk Access,
     add $PREFIX/venv/bin/python. Without it the Input Monitoring / Accessibility audit is skipped.
     [VERIFY] Granting FDA applies to that interpreter binary; only this agent should run it.
  4. Review findings, then press Rebaseline so later scans show only what's new.
EOF
[[ $REMOTE -eq 1 ]] && grep -m1 fingerprint "$USER_HOME/Library/Logs/aegida-console.log" 2>/dev/null || true
