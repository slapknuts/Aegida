#!/usr/bin/env bash
# Aegida DEMO console on the server, public at https://aegida-demo.<tailnet>.ts.net through the front door.
#
#   sudo bash demo/server-demo.sh plan        read-only: what install/sidecar would do, what exists already
#   sudo bash demo/server-demo.sh install     demo console as a locked-down service on 127.0.0.1:8775 (type DEMO)
#   sudo bash demo/server-demo.sh sidecar     its own Tailscale node "aegida-demo" with Funnel on 443 (type PUBLIC)
#   sudo bash demo/server-demo.sh status      service, node, public URL
#   sudo bash demo/server-demo.sh uninstall   remove the service, node and demo data (type REMOVE)
#   sudo bash demo/server-demo.sh migrate     upgrade from the Sentinel demo: keep its data (accounts, 2FA), remove the
#                                             old service, user, container and node state (type MIGRATE); then run
#                                             install, sidecar (new node "aegida-demo") and the front-door cutover
#   sudo bash demo/server-demo.sh reseed      rebuild the made-up fleet, keeping demo accounts (type RESEED)
#
# Then put it behind the WAF + rate limits:  sudo bash frontdoor/frontdoor.sh install
#                                             sudo bash frontdoor/frontdoor.sh cutover aegida-demo
#
# Safety:
#   - --demo mode: simulated fleet, no agent listener, commands are simulated. It can't reach any real machine.
#   - Runs as its own system user (aegida-demo) with a sandboxed systemd unit; data in /var/lib/aegida-demo (700).
#   - Binds 127.0.0.1 only. The first admin can only be created from the server itself (use the SSH tunnel printed below).
#   - Its own Tailscale node, so none of the server's existing Serve/Funnel ports change.
#   - The Tailscale auth key is read hidden, used once, and never written to disk or the container's config.
set -Eeuo pipefail
umask 027

CONF="${AEGIDA_LOCAL_CONF:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/local.conf}"
# shellcheck source=/dev/null
[[ -f "$CONF" ]] && . "$CONF"
TAILNET="${TAILNET:?set TAILNET in $CONF (copy local.conf.example to local.conf)}"
NODE=aegida-demo
HOST="$NODE.$TAILNET"
PORT=8775
SVC=aegida-demo
SUSER=aegida-demo
OPT=/opt/aegida-demo
STATE=/var/lib/aegida-demo
UNIT=/etc/systemd/system/$SVC.service
C=aegida-demo-ts
TS_IMAGE="${TS_IMAGE:-tailscale/tailscale:v1.104.4}"
TS_STATE=/var/lib/aegida-demo-ts
TS_CFG=/etc/aegida-demo-ts
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# the pre-rename demo (Sentinel)
OLD_SVC=sentinel-demo; OLD_USER=sentinel-demo; OLD_OPT=/opt/sentinel-demo; OLD_STATE=/var/lib/sentinel-demo
OLD_C=sentinel-demo-ts; OLD_TS_STATE=/var/lib/sentinel-demo-ts; OLD_TS_CFG=/etc/sentinel-demo-ts

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok   %s\n' "$*"; }
info() { printf '   ..   %s\n' "$*"; }
bad()  { printf '   FAIL %s\n' "$*"; }
die()  { printf '\nSTOP: %s\n' "$*" >&2; exit 1; }
gate() { printf '\n%s\nType %s to continue (anything else stops, nothing changed yet): ' "$2" "$1"; local a; read -r a
         [[ "$a" == "$1" ]] || { echo "Stopped."; exit 1; }; }
[[ "$(id -u)" == 0 ]] || die "run with sudo"
[[ -f "$SRC/aegida_console/demo_seed.py" ]] || die "run this from the unzipped Aegida folder (demo_seed.py not found under $SRC)"

relabel() { command -v restorecon >/dev/null 2>&1 && restorecon -R "$@" 2>/dev/null || true; }
code() { curl -s -o /dev/null -m 5 -w '%{http_code}' "$@" || true; }

do_plan() {
  say "Plan (read-only)"
  info "service:  $SVC as user $SUSER, $OPT (code + venv), data $STATE, listening 127.0.0.1:$PORT"
  info "node:     container $C ($TS_IMAGE), hostname $NODE, Funnel 443 -> 127.0.0.1:$PORT, then cut over to the front door"
  info "public:   https://$HOST/"
  say "What exists now"
  id "$SUSER" >/dev/null 2>&1 && info "user $SUSER exists" || info "user $SUSER: not yet"
  [[ -f "$UNIT" ]] && info "service: $(systemctl is-active "$SVC" 2>/dev/null || true)" || info "service: not installed"
  docker inspect "$C" >/dev/null 2>&1 && info "container $C exists" || info "container $C: not yet"
  ss -ltn 2>/dev/null | grep -q "127.0.0.1:$PORT " && info "port $PORT in use" || info "port $PORT free"
  echo; echo "Nothing was changed."
}

do_install() {
  command -v python3 >/dev/null || die "python3 missing"
  if ss -ltnp 2>/dev/null | grep -q "127.0.0.1:$PORT " && ! systemctl is-active --quiet "$SVC" 2>/dev/null; then
    die "127.0.0.1:$PORT is already used by something else"
  fi
  [[ -f "$STATE/console.db" ]] && info "existing demo data in $STATE is kept (accounts and 2FA too)"
  say "Install plan"
  cat <<EOF
   1. system user $SUSER (no login shell, no home login)
   2. copy Aegida code to $OPT/app, venv in $OPT/venv with psutil + qrcode (from PyPI)
   3. build the simulated fleet in $STATE (mode 700, owned by $SUSER), unless it exists
   4. systemd unit $SVC: --demo, 127.0.0.1:$PORT, public host $HOST, sandboxed
   Nothing public yet: that's the 'sidecar' step.
EOF
  gate DEMO "Install the demo console?"
  getent group "$SUSER" >/dev/null || groupadd -r "$SUSER"
  id "$SUSER" >/dev/null 2>&1 || useradd -r -g "$SUSER" -d "$STATE" -M -s /sbin/nologin -c "Aegida demo console" "$SUSER"
  ok "user $SUSER"
  # data carried over by 'migrate' still belongs to the old user
  [[ -d "$STATE" ]] && chown -R "$SUSER:$SUSER" "$STATE"
  install -d -m 755 "$OPT"
  rm -rf "$OPT/app.new"
  install -d -m 755 "$OPT/app.new"
  (cd "$SRC" && tar --exclude='__pycache__' --exclude='.venv' --exclude='tests' -cf - .) | tar -xf - -C "$OPT/app.new"
  rm -rf "$OPT/app" && mv "$OPT/app.new" "$OPT/app"
  chown -R root:root "$OPT/app"; chmod -R go-w,o+rX "$OPT/app"
  [[ -x "$OPT/venv/bin/python" ]] || python3 -m venv "$OPT/venv"
  "$OPT/venv/bin/pip" install -q --upgrade pip
  "$OPT/venv/bin/pip" install -q -r "$OPT/app/requirements.txt"
  chmod -R o+rX "$OPT/venv"
  ok "code + venv in $OPT"
  install -d -m 700 -o "$SUSER" -g "$SUSER" "$STATE"
  if [[ ! -f "$STATE/console.db" ]]; then
    (cd "$OPT/app" && runuser -u "$SUSER" -- "$OPT/venv/bin/python" -m aegida_console.demo_seed --state "$STATE")
    ok "simulated fleet built"
  fi
  cat > "$UNIT" <<EOF
[Unit]
Description=Aegida DEMO console (simulated fleet, no real agents)
After=network-online.target

[Service]
User=$SUSER
Group=$SUSER
WorkingDirectory=$OPT/app
ExecStart=$OPT/venv/bin/python -m aegida_console --demo --state $STATE --gui 127.0.0.1:$PORT --public-host $HOST --trust-proxy
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$STATE
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
MemoryMax=512M
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
  relabel "$OPT" "$STATE" "$UNIT"
  systemctl daemon-reload
  systemctl enable --now "$SVC" >/dev/null 2>&1 || true
  systemctl restart "$SVC"
  sleep 3
  if curl -fsS -m 5 "http://127.0.0.1:$PORT/api/ui/state" | grep -q '"demo": true'; then
    ok "demo console answering on 127.0.0.1:$PORT (demo mode confirmed)"
  else
    bad "not answering"; journalctl -u "$SVC" -n 20 --no-pager; exit 1
  fi
  cat <<EOF

Next: create your admin account. It can only be done from the server itself, so tunnel to it from the Mac:
   ssh -N -L $PORT:127.0.0.1:$PORT you@server
   then open http://127.0.0.1:$PORT/ on the Mac (sign-in + 2FA setup). Ctrl-C the ssh when done.
Then: sudo bash demo/server-demo.sh sidecar
EOF
}

do_sidecar() {
  systemctl is-active --quiet "$SVC" || die "install the demo console first"
  docker inspect "$C" >/dev/null 2>&1 && die "container $C already exists (status: sudo bash $0 status)"
  say "Sidecar plan"
  cat <<EOF
   New Tailscale node "$NODE" in container $C (same setup as your other public sites: userspace, host network).
   Funnel on 443 -> 127.0.0.1:$PORT (the demo console, sign-in + 2FA required). Public: https://$HOST/
   Right after this, run the front-door cutover so the WAF and rate limits sit in front of it.
   You need a Tailscale auth key: admin console -> Settings -> Keys -> Generate auth key
   (one-off, not reusable, not ephemeral). It's typed hidden and used once; it isn't saved anywhere.
   The tailnet policy must allow Funnel for this node (same as your other sites) [VERIFY].
EOF
  gate PUBLIC "This makes the demo console reachable by ANYONE on the internet (login + 2FA required)."
  local key="" reuse=""
  if [[ -s "$TS_STATE/tailscaled.state" ]]; then
    info "A saved node identity exists in $TS_STATE (an earlier attempt, maybe still waiting for approval)."
    local ans; read -r -p "   Press Enter to reuse it (no key needed), or type NEW to wipe it and use a new key: " ans
    if [[ "$ans" == "NEW" ]]; then rm -rf "$TS_STATE"; else reuse=1; fi
  fi
  if [[ -z "$reuse" ]]; then
    read -r -s -p "Tailscale auth key (hidden): " key; echo
    [[ "$key" == tskey-* ]] || die "that doesn't look like a Tailscale auth key"
  fi
  install -d -m 700 "$TS_STATE"
  install -d -m 755 "$TS_CFG"
  cat > "$TS_CFG/serve.json" <<'EOF'
{
  "TCP": {"443": {"HTTPS": true}},
  "Web": {"${TS_CERT_DOMAIN}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8775"}}}},
  "AllowFunnel": {"${TS_CERT_DOMAIN}:443": true}
}
EOF
  relabel "$TS_STATE" "$TS_CFG"
  run_node() {   # run_node [env-file]: the sidecar, optionally with a one-time env file for the first login
    docker run -d --name "$C" --restart unless-stopped --network host \
      -e TS_HOSTNAME="$NODE" -e TS_USERSPACE=true -e TS_STATE_DIR=/var/lib/tailscale \
      -e TS_SERVE_CONFIG=/config/serve.json -e TS_AUTH_ONCE=true \
      ${1:+--env-file "$1"} \
      -v "$TS_STATE:/var/lib/tailscale:Z" -v "$TS_CFG:/config:Z" \
      "$TS_IMAGE" >/dev/null
  }
  # First start: the key goes in through a root-only temp file (not the command line), the node logs in and saves
  # its identity in $TS_STATE. Then the container is recreated WITHOUT the key, so it never stays in 'docker inspect'.
  docker rm -f "$C" >/dev/null 2>&1 || true
  if [[ -n "$reuse" ]]; then
    run_node
  else
    local kf; kf="$(mktemp)"; chmod 600 "$kf"
    printf 'TS_AUTHKEY=%s\n' "$key" > "$kf"; key=""
    run_node "$kf"
    rm -f "$kf"
  fi
  ok "container $C started; logging in"
  # Device Approval: if the tailnet holds new machines for approval, wait (up to 10 min) while the user approves it.
  local joined="" told="" tries=20 i=0
  while (( i < tries )); do
    sleep 3; i=$((i+1))
    if docker exec "$C" tailscale status --json 2>/dev/null | grep -q '"BackendState": *"Running"'; then joined=1; break; fi
    if [[ -z "$told" ]] && docker logs "$C" 2>&1 | grep -q "machine authorization required"; then
      told=1; tries=200
      printf '\n   ACTION  Your tailnet has Device Approval on, and this node is waiting for you.\n'
      printf '           Admin console -> Machines -> "%s" (Needs approval) -> ... -> Approve.\n' "$NODE"
      printf '           Waiting up to 10 minutes; this continues by itself once approved.\n\n'
    fi
  done
  if [[ -z "$joined" ]]; then
    bad "the node didn't log in. Tailscale said:"
    docker logs "$C" 2>&1 | grep -v -i authkey | tail -15 | sed 's/^/        /'
    docker rm -f "$C" >/dev/null 2>&1 || true
    if [[ -n "$told" ]]; then
      die "still not approved; removed the container but KEPT its identity. Approve \"$NODE\" in Machines, then run sidecar again and press Enter to reuse it."
    fi
    die "removed the container. If the key was rejected or already used, generate a new one-off key and run sidecar again (type NEW)."
  fi
  docker rm -f "$C" >/dev/null
  run_node
  sleep 5
  docker exec "$C" tailscale status --json 2>/dev/null | grep -q '"BackendState": *"Running"' ||
    die "restarted without the key but it isn't connected; check: docker logs $C"
  ok "node $NODE joined the tailnet"
  info "waiting for the certificate and Funnel (up to 90s)"
  local c2
  for _ in $(seq 1 18); do
    c2="$(code "https://$HOST/")"
    [[ "$c2" =~ ^[23] ]] && break
    sleep 5
  done
  if [[ "$c2" =~ ^[23] ]]; then ok "https://$HOST/ answers HTTP $c2"
  else bad "https://$HOST/ answered '$c2' - check: docker logs $C | tail -30"; fi
  cat <<EOF

Next, put the WAF + rate limits in front of it (adds aegida-demo to the front door, then switches its Funnel):
   sudo bash frontdoor/frontdoor.sh install
   sudo bash frontdoor/frontdoor.sh cutover aegida-demo
EOF
}

do_status() {
  say "Status"
  info "service: $(systemctl is-active "$SVC" 2>/dev/null || echo 'not installed')"
  curl -fsS -m 5 "http://127.0.0.1:$PORT/api/ui/state" 2>/dev/null | grep -q '"demo": true' && ok "demo mode on 127.0.0.1:$PORT" || info "console not answering"
  if docker inspect "$C" >/dev/null 2>&1; then
    info "node: $(docker exec "$C" tailscale status --self --peers=false 2>/dev/null | head -1)"
    docker exec "$C" tailscale serve status 2>/dev/null | sed 's/^/        /'
    info "public https://$HOST/ -> HTTP $(code "https://$HOST/")"
  else info "node: not created"; fi
}

do_uninstall() {
  say "Uninstall plan"
  echo "   stop + remove service $SVC, container $C and its node state, $OPT, demo data $STATE, user $SUSER"
  echo "   Also remove the node in the Tailscale admin console afterwards, and run 'frontdoor.sh install' to drop its front door."
  gate REMOVE "Remove the Aegida demo completely?"
  docker rm -f "$C" >/dev/null 2>&1 || true
  systemctl disable --now "$SVC" >/dev/null 2>&1 || true
  rm -f "$UNIT"; systemctl daemon-reload
  rm -rf "$OPT" "$STATE" "$TS_STATE" "$TS_CFG"
  id "$SUSER" >/dev/null 2>&1 && userdel "$SUSER" || true
  ok "removed"
}

do_migrate() {
  # shellcheck source=../install/lib-migrate.sh
  . "$SRC/install/lib-migrate.sh"
  [[ -e "$OLD_STATE" || -f "/etc/systemd/system/$OLD_SVC.service" ]] || die "no Sentinel demo here; nothing to migrate"
  [[ -e "$STATE" && -n "$(ls -A "$STATE" 2>/dev/null)" ]] && die "$STATE already has data; not merging"
  say "Migrate plan (Sentinel demo -> Aegida demo)"
  cat <<EOF
   1. remove container $OLD_C: https://sentinel-demo.$TAILNET/ stops answering now (it isn't kept)
   2. stop + remove service $OLD_SVC
   3. move $OLD_STATE -> $STATE (demo accounts and their 2FA are kept)
   4. delete $OLD_OPT, the old node state $OLD_TS_STATE + $OLD_TS_CFG, and user $OLD_USER
   Afterwards: install, then sidecar (new node "$NODE", needs a new one-off auth key),
   then frontdoor.sh install + cutover $NODE. Delete the old "sentinel-demo" machine in the Tailscale admin console.
EOF
  gate MIGRATE "Take the Sentinel demo down and move its data?"
  docker rm -f "$OLD_C" >/dev/null 2>&1 || true
  ok "container $OLD_C removed"
  systemctl disable --now "$OLD_SVC" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$OLD_SVC.service"; systemctl daemon-reload
  ok "service $OLD_SVC removed"
  move_dir "$OLD_STATE" "$STATE" || die "could not move $OLD_STATE"
  rm -rf "$OLD_OPT" "$OLD_TS_STATE" "$OLD_TS_CFG"
  id "$OLD_USER" >/dev/null 2>&1 && userdel "$OLD_USER" 2>/dev/null || true
  getent group "$OLD_USER" >/dev/null && groupdel "$OLD_USER" 2>/dev/null || true
  ok "old demo removed; data is in $STATE"
  echo; echo "Next: sudo bash $0 install"
}

do_reseed() {
  [[ -f "$STATE/console.db" ]] || die "no demo data in $STATE; run install first"
  say "Reseed plan"
  echo "   rebuild the made-up fleet (hosts, findings, AI inventory) in $STATE/console.db; demo accounts and 2FA are kept"
  gate RESEED "Rebuild the demo fleet?"
  systemctl stop "$SVC"
  (cd "$OPT/app" && runuser -u "$SUSER" -- "$OPT/venv/bin/python" -m aegida_console.demo_seed --state "$STATE" --reset)
  systemctl start "$SVC"
  ok "demo fleet rebuilt; $SVC restarted"
}

case "${1:-plan}" in
  plan) do_plan ;;
  install) do_install ;;
  sidecar) do_sidecar ;;
  status) do_status ;;
  uninstall) do_uninstall ;;
  migrate) do_migrate ;;
  reseed) do_reseed ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
