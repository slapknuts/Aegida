#!/usr/bin/env bash
# Aegida DEMO console: a simulated fleet behind Tailscale Funnel, for showing Aegida to people
# who aren't on your tailnet. It never talks to a real agent (no agent listener; commands are simulated).
#
#   ./demo/run-demo.sh setup        venv + packages + demo fleet (first time)
#   ./demo/run-demo.sh start        run the demo console on 127.0.0.1:8775 (background)
#   ./demo/run-demo.sh funnel-on    publish it at https://<this machine>.ts.net:8443  (asks you to type PUBLIC)
#   ./demo/run-demo.sh status       what's running and what's public
#   ./demo/run-demo.sh funnel-off   stop publishing it
#   ./demo/run-demo.sh stop         stop the demo console
#   ./demo/run-demo.sh reseed       rebuild the fake fleet (accounts and 2FA are kept; asks you to type RESEED)
#
# Report first, act second: every step prints what it is about to do.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="${AEGIDA_DEMO_STATE:-$HOME/.aegida-demo}"
PORT="${AEGIDA_DEMO_PORT:-8775}"
FUNNEL_PORT="${AEGIDA_DEMO_FUNNEL_PORT:-8443}"      # Funnel allows 443, 8443 or 10000
VENV="$ROOT/demo/.venv"
PY="$VENV/bin/python"
PIDF="$STATE/demo.pid"
LOG="$STATE/demo.log"

say()  { printf '\n==> %s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
gate() { printf '\n%s\nType %s to continue (anything else cancels): ' "$2" "$1"; read -r ans; [[ "$ans" == "$1" ]] || die "cancelled"; }

ts() {
  if command -v tailscale >/dev/null 2>&1; then tailscale "$@"
  elif [[ -x /Applications/Tailscale.app/Contents/MacOS/Tailscale ]]; then /Applications/Tailscale.app/Contents/MacOS/Tailscale "$@"
  else die "tailscale CLI not found"; fi
}

ts_name() {
  ts status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))'
}

running() { [[ -f "$PIDF" ]] && kill -0 "$(cat "$PIDF")" 2>/dev/null; }

# What (if anything) Tailscale Serve/Funnel already sends to port $1: prints the target, empty if the port is free.
port_target() {
  ts serve status --json 2>/dev/null | python3 -c '
import json, sys
port = sys.argv[1]
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for hp, cfg in (d.get("Web") or {}).items():
    if hp.rsplit(":", 1)[-1] == port:
        for h in (cfg.get("Handlers") or {}).values():
            print(h.get("Proxy") or h.get("Path") or h.get("Text") or "in use"); sys.exit(0)
        print("in use"); sys.exit(0)
if port in (d.get("TCP") or {}):
    t = d["TCP"][port]
    print(t.get("TCPForward") or "in use (TCP)")
' "$1"
}

cmd="${1:-status}"
case "$cmd" in
  setup)
    [[ "$STATE" != "$HOME/.aegida-console" ]] || die "the demo must not use your real console's folder"
    say "Plan: create $VENV, install psutil + qrcode, build the demo fleet in $STATE (mode 700)."
    say "Your real console (~/.aegida-console, port 8765) is not touched."
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install -q --upgrade pip
    "$VENV/bin/pip" install -q -r "$ROOT/requirements.txt"
    mkdir -p "$STATE"; chmod 700 "$STATE"
    (cd "$ROOT" && "$PY" -m aegida_console.demo_seed --state "$STATE")
    say "Next: ./demo/run-demo.sh start, then open http://127.0.0.1:$PORT/ on THIS machine to create your admin + 2FA."
    ;;
  start)
    running && { say "already running (pid $(cat "$PIDF"))"; exit 0; }
    [[ -x "$PY" ]] || die "run setup first"
    NAME="$(ts_name)"
    say "Starting demo console: 127.0.0.1:$PORT, state $STATE, public name $NAME, log $LOG"
    (cd "$ROOT" && nohup "$PY" -m aegida_console --demo --state "$STATE" --gui "127.0.0.1:$PORT" \
        --public-host "$NAME" --trust-proxy >>"$LOG" 2>&1 & echo $! >"$PIDF")
    sleep 2
    running || { tail -20 "$LOG"; die "it didn't start"; }
    curl -fsS "http://127.0.0.1:$PORT/api/ui/state" | grep -q '"demo": true' || die "console answered but isn't in demo mode"
    say "Running (pid $(cat "$PIDF")). Local: http://127.0.0.1:$PORT/"
    ;;
  funnel-on)
    running || die "start the demo first"
    curl -fsS "http://127.0.0.1:$PORT/api/ui/state" | grep -q '"demo": true' || die "port $PORT isn't the demo console; refusing to publish it"
    NAME="$(ts_name)"
    say "Current Serve/Funnel config on this machine:"
    ts serve status || true
    TGT="$(port_target "$FUNNEL_PORT")"
    if [[ -n "$TGT" && "$TGT" != "http://127.0.0.1:$PORT" ]]; then
      die "port $FUNNEL_PORT already serves $TGT. Publishing the demo there would replace it (and on 443/10000 could make a private app public).
Funnel only allows 443, 8443 and 10000. Run the demo on a machine with a free one, or set AEGIDA_DEMO_FUNNEL_PORT to a free port."
    fi
    gate PUBLIC "This makes https://$NAME:$FUNNEL_PORT/ reachable by ANYONE on the internet.
It serves the demo console only (127.0.0.1:$PORT, simulated fleet, sign-in + 2FA required).
Your real console (127.0.0.1:8765) and the agent port stay private."
    ts funnel --bg --https="$FUNNEL_PORT" "http://127.0.0.1:$PORT"     # Tailscale 1.52+ syntax
    say "Public: https://$NAME:$FUNNEL_PORT/   (turn off with: ./demo/run-demo.sh funnel-off)"
    ;;
  funnel-off)
    TGT="$(port_target "$FUNNEL_PORT")"
    [[ -z "$TGT" ]] && { say "nothing is published on :$FUNNEL_PORT"; exit 0; }
    [[ "$TGT" == "http://127.0.0.1:$PORT" ]] || die "port $FUNNEL_PORT serves $TGT, not the demo; leaving it alone"
    say "Removing the demo's Funnel on :$FUNNEL_PORT"
    ts funnel --https="$FUNNEL_PORT" off || true
    ts serve status || true
    ;;
  status)
    if running; then echo "demo console: running (pid $(cat "$PIDF")) on 127.0.0.1:$PORT"; else echo "demo console: stopped"; fi
    ts serve status 2>/dev/null || true
    ;;
  stop)
    running || { say "not running"; exit 0; }
    say "Stopping pid $(cat "$PIDF")"
    kill "$(cat "$PIDF")"; rm -f "$PIDF"
    ;;
  reseed)
    gate RESEED "Rebuild the fake fleet in $STATE? Findings/commands/audit are replaced; accounts and 2FA are kept."
    (cd "$ROOT" && "$PY" -m aegida_console.demo_seed --state "$STATE" --reset)
    ;;
  *) die "unknown command: $cmd (setup|start|funnel-on|funnel-off|status|stop|reseed)";;
esac
