#!/usr/bin/env bash
# frontdoor.sh - put Caddy + Coraza WAF (OWASP CRS) + rate limits in front of the server's public Funnel apps.
#
#   internet -> Funnel (sidecar, TLS) --PROXY v2--> Caddy 127.0.0.1:94xx -> WAF + rate limit -> app 127.0.0.1:PORT
#
# Modes (run on the server with sudo):
#   check              read-only report: sidecars, current Funnel config, backends, Caddy state. Changes nothing.
#   install            installs Caddy (with coraza + ratelimit modules), config, and a sandboxed service on
#                      127.0.0.1 only, then tests every app through it locally. Nothing public changes.
#   cutover APP        moves APP's Funnel onto Caddy. Backs up first; checks through Tailscale's public relays;
#                      rolls back automatically if any check fails. Persists into the sidecar's serve.json.
#   rollback APP       puts APP's Funnel back exactly as it was before cutover.
#   enforce | detect   switch the WAF between blocking and detection-only (install starts in detection-only).
#   status             what is cut over, WAF mode, recent WAF hits.
#   scrub              rewrite every log in /var/log/caddy without bodies or password values (stops Caddy briefly).
#   findsecrets        read-only: list where password values sit in the logs (location only, never the value).
#   decoys check       read-only: would any bait page hide a real page of an app? Who has asked for them so far?
#   decoys on APP      answer /.env, /.git/config and the like with made-up secrets (Chicane), for APP.
#   decoys off APP     stop; those paths go to the app again. The Chicane service stops with the last app.
#
# APP is a name from FRONTDOOR_APPS in local.conf (or "all" for cutover/rollback).
# Every mode that changes something prints its plan and asks you to type a word first.
#
# Rewriting the Caddyfile (install, enforce, detect) never takes a site down:
#   1. the new file is built in a temp file next to the live one
#   2. it STOPS if a site block in the live file is missing from the new one (a site added outside
#      FRONTDOOR_APPS would vanish); FRONTDOOR_ALLOW_DROP="http://:94xx" drops one on purpose
#   3. caddy validate on the temp file; on failure the live file is untouched
#   4. the live file is backed up to /var/lib/frontdoor/backup/Caddyfile.<time>, then replaced in one rename
#   5. Caddy reloads it in place (systemctl reload): listeners stay open, and if Caddy refuses the new config it
#      keeps serving the old one and the old file is put back
set -Eeuo pipefail
umask 027

# ------------------------------------------------------------------------------------------------ apps
# Your real sites and tailnet name live in local.conf at the repo root, which is kept out of the repo
# (see local.conf.example). Each FRONTDOOR_APPS entry:
#   name | sidecar container | backend port | front-door port | rate limit: requests/min | writes/min [| public name]
# name is also the log file (/var/log/caddy/<name>.log). The public address is <public name>.<TAILNET>;
# public name defaults to name.
CONF="${AEGIDA_LOCAL_CONF:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/local.conf}"
if [[ -f "$CONF" ]]; then
  # shellcheck source=/dev/null
  . "$CONF"
  APPS=("${FRONTDOOR_APPS[@]}")
elif [[ -n "${FD_ROOT:-}" ]]; then                    # rehearsal / tests only: made-up apps
  APPS=("app-one|app-one-ts|8001|9443|300|30" "app-two|app-two-ts|8002|9444|300|30"
        "app-three|app-three-ts|8003|9445|60|10" "app-four|app-four-ts|8004|9446|60|10"
        "aegida-demo|aegida-demo-ts|8775|9447|120|20")
  TAILNET="${TAILNET:-example.ts.net}"
else
  echo "frontdoor.sh: $CONF not found. Copy local.conf.example to local.conf and list your apps and tailnet." >&2
  exit 1
fi
[[ -n "${TAILNET:-}" && ${#APPS[@]} -gt 0 ]] || { echo "frontdoor.sh: set TAILNET and FRONTDOOR_APPS in $CONF" >&2; exit 1; }

# ------------------------------------------------------------------------------------------------ paths
ROOT="${FD_ROOT:-}"                                   # rehearsal prefix; empty on the real host
ETC="$ROOT/etc/frontdoor"; CADDYFILE="$ETC/Caddyfile"
STATE="$ROOT/var/lib/frontdoor"; BACKUP="$STATE/backup"
LOGDIR="$ROOT/var/log/caddy"; DATADIR="$ROOT/var/lib/frontdoor-caddy"
BIN="${CADDY_BIN:-$ROOT/usr/local/bin/caddy-frontdoor}"
UNIT="$ROOT/etc/systemd/system/frontdoor-caddy.service"
RUNDIR="$ROOT/run/frontdoor-caddy"; ADMIN_SOCK="$RUNDIR/admin.sock"   # Caddy's admin API, for reloads: root + caddyfd only
SVC=frontdoor-caddy
CADDY_USER=caddyfd
DOCKER="${DOCKER:-docker}"; SYSTEMCTL="${SYSTEMCTL:-systemctl}"
NEEDED_MODULES=(http.handlers.waf http.handlers.rate_limit caddy.listeners.proxy_protocol)
LOG="$STATE/frontdoor.log"
# Bait pages (decoys): Chicane, pinned to one release and checked against its published SHA-256
DECOY_SRC="${DECOY_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/decoys.yaml}"
DECOY_ETC="$ROOT/etc/aegida-decoys"; DECOY_STATE="$STATE/decoys"      # DECOY_STATE: one app name per line = on
DECOY_BIN="$ROOT/usr/local/bin/aegida-chicane"; DECOY_SVC=aegida-decoys
DECOY_UNIT="$ROOT/etc/systemd/system/$DECOY_SVC.service"
DECOY_PORT="${DECOY_PORT:-9480}"
CHICANE_VERSION=v0.7.0
CHICANE_SHA_amd64=7635fb77e523b5361b03889a4894c0315330e5a29adf48636085f4dd069eb2c8
CHICANE_SHA_arm64=c6c77e05526e8fd7420b8821b84b05c7e1218f5c551cafc333c3d39a1b01de92

say()  { printf '\n== %s\n' "$*"; }
ok()   { printf '   ok   %s\n' "$*"; }
bad()  { printf '   FAIL %s\n' "$*"; }
info() { printf '   ..   %s\n' "$*"; }
die()  { printf '\nSTOP: %s\n' "$*" >&2; exit 1; }
gate() { printf '\n%s\nType %s to continue (anything else stops, nothing changed yet): ' "$2" "$1"; local a; read -r a
         [[ "$a" == "$1" ]] || { echo "Stopped."; exit 1; }; }
log()  { mkdir -p "$STATE"; printf '%s %s\n' "$(date -Is)" "$*" >> "$LOG"; }

app_field() { local name="$1" idx="$2" a; for a in "${APPS[@]}"; do IFS='|' read -r -a f <<<"$a"
              [[ "${f[0]}" == "$name" ]] && { echo "${f[$idx]:-}"; return 0; }; done; return 1; }
valid_app() { app_field "$1" 0 >/dev/null || die "unknown app '$1' (use: $(for a in "${APPS[@]}"; do printf '%s ' "${a%%|*}"; done))"; }
app_list()  { if [[ "$1" == all ]]; then local a; for a in "${APPS[@]}"; do echo "${a%%|*}"; done; else valid_app "$1"; echo "$1"; fi; }
app_host()  { local label; label="$(app_field "$1" 6 || true)"; echo "${label:-$1}.$TAILNET"; }   # public address

ts()    { "$DOCKER" exec "$1" tailscale "${@:2}"; }      # tailscale CLI inside a sidecar
code()  { curl -s -o /dev/null -m 10 -w '%{http_code}' "$@" || true; }
# Talk to an app directly the way Funnel does: it says the visitor is on HTTPS. Without this, apps that
# redirect plain HTTP to HTTPS answer 301 here but 200 to real visitors.
app_code() { code -H "Host: $1" -H "X-Forwarded-Proto: https" -H "X-Forwarded-Host: $1" "http://127.0.0.1:$2/"; }

# The public relays that serve HOST (Tailscale's Funnel ingress), via DNS-over-HTTPS so the tailnet's
# MagicDNS answer (the private 100.x address) doesn't get in the way.
relays() {
  if [[ -n "${FD_RELAYS:-}" ]]; then tr ' ' '\n' <<<"$FD_RELAYS"; return; fi
  curl -s -m 10 -H 'accept: application/dns-json' "https://1.1.1.1/dns-query?name=$1&type=A" |
    python3 -I -c 'import json,sys
for a in json.load(sys.stdin).get("Answer",[]):
    a.get("type")==1 and print(a["data"])' 2>/dev/null || true
}
relay_code() {   # relay_code HOST RELAY -> HTTP status of https://HOST/ fetched through that relay
  if [[ -n "${FD_RELAY_URL:-}" ]]; then code -H "Host: $1" "$FD_RELAY_URL/"; return; fi
  code --resolve "$1:443:$2" "https://$1/"
}

serve_json_path() {   # host path of the sidecar's TS_SERVE_CONFIG file, if it has one
  local c="$1" cfg mounts dest
  cfg="$("$DOCKER" inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' | sed -n 's/^TS_SERVE_CONFIG=//p')"
  [[ -n "$cfg" ]] || return 0
  mounts="$("$DOCKER" inspect "$c" --format '{{range .Mounts}}{{.Source}}|{{.Destination}}{{println}}{{end}}')"
  while IFS='|' read -r src dest; do
    [[ -z "$dest" ]] && continue
    if [[ "$cfg" == "$dest" ]]; then echo "$src"; return 0; fi
    if [[ "$cfg" == "$dest"/* ]]; then echo "$src/${cfg#"$dest"/}"; return 0; fi
  done <<<"$mounts"
  echo "UNMAPPED:$cfg"
}

# ------------------------------------------------------------------------------------------------ check
do_check() {
  say "Sidecars, Funnel config, backends"
  local a name c port fd host live
  for a in "${APPS[@]}"; do IFS='|' read -r name c port fd _ _ <<<"$a"
    host="$(app_host "$name")"
    echo "-- $name  (container $c, app 127.0.0.1:$port, front door 127.0.0.1:$fd)"
    if ! "$DOCKER" inspect "$c" >/dev/null 2>&1; then bad "container $c not found"; continue; fi
    live="$(ts "$c" serve status --json 2>/dev/null || true)"
    if grep -q "127.0.0.1:$fd" <<<"$live"; then ok "Funnel already goes through the front door"
    elif grep -q "127.0.0.1:$port" <<<"$live"; then info "Funnel goes straight to the app (not cut over yet)"
    else bad "Funnel config not recognised:"; sed 's/^/        /' <<<"$live"; fi
    grep -q '"AllowFunnel"' <<<"$live" && info "public (Funnel on)" || info "NOT public right now"
    info "serve.json on host: $(serve_json_path "$c" || echo none)"
    info "app answers locally: HTTP $(app_code "$host" "$port")"
  done
  say "Front door (Caddy)"
  if [[ -x "$BIN" ]]; then ok "binary $BIN ($("$BIN" version 2>/dev/null | head -1))"
    local m mods; mods="$("$BIN" list-modules 2>/dev/null || true)"   # capture first: grep -q + pipefail = false FAIL
    for m in "${NEEDED_MODULES[@]}"; do grep -qx "$m" <<<"$mods" && ok "module $m" || bad "module $m missing"; done
  else info "not installed yet ($BIN)"; fi
  [[ -f "$CADDYFILE" ]] && info "WAF mode: $(grep -o 'SecRuleEngine [A-Za-z]*' "$CADDYFILE" | head -1)"
  info "service: $("$SYSTEMCTL" is-active "$SVC" 2>/dev/null || true)"
  for a in "${APPS[@]}"; do IFS='|' read -r name _ _ fd _ _ <<<"$a"
    if ss -ltn 2>/dev/null | grep "127.0.0.1:$fd " >/dev/null; then info "port $fd listening (the front door, after install)"; fi
  done
  echo; echo "Nothing was changed."
}

# ------------------------------------------------------------------------------------------------ install
bait_paths() { [[ -f "$DECOY_SRC" ]] && sed -n 's/^# bait-paths: //p' "$DECOY_SRC" | head -1 || true; }
decoys_on()  { [[ -f "$DECOY_STATE" ]] && grep -qx -- "$1" "$DECOY_STATE"; }

# waf_snippet NAME [EXTRA RULES] - the firewall as a Caddy snippet. Uses mode, strict, pi and hits from caddyfile().
waf_snippet() {
  cat <<EOF

($1) {
	coraza_waf {
		load_owasp_crs
		directives \`
			Include @coraza.conf-recommended
			Include @crs-setup.conf.example
			SecAction "id:1000,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:password,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:new_password,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:current_password,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:old_password,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:confirm_password,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:password2,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:password_confirm,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:passwd,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:pwd"
			${strict}${2:-}
			Include @owasp_crs/*.conf
			${pi}
			SecRuleEngine $mode
			SecRequestBodyLimit 52428800
			SecRequestBodyNoFilesLimit 1048576
			SecAuditEngine RelevantOnly
			SecAuditLogRelevantStatus "^5"
			${hits}
			SecAuditLogParts ABHZ
			SecAuditLogFormat JSON
			SecAuditLogType Serial
			SecAuditLog $LOGDIR/coraza-audit.log
		\`
	}
}
EOF
}

# The part of a site block that answers bait paths from Chicane. X-Defense-*/X-Decoy-* headers say which bait was
# taken: they go into the access log (bait, bait_page, bait_actor) and are removed from the reply. The visitor's
# cookies are not passed on; Chicane tells visitors apart by address (on its own it lumps neighbours together). If Chicane is down, bait paths answer 404, never the app.
bait_block() {
  cat <<EOF
	@bait path $1
	handle @bait {
		header {
			-X-Defense-*
			-X-Decoy-*
			defer
		}
		reverse_proxy 127.0.0.1:$DECOY_PORT {
			header_up Host decoys.internal
			header_up Cookie sid={remote_host}
			@any status 1xx 2xx 3xx 4xx 5xx
			handle_response @any {
				log_append bait {rp.header.X-Defense-Action}
				log_append bait_page {rp.header.X-Decoy-Plugin}
				log_append bait_actor {rp.header.X-Defense-Actor-Class}
				copy_response
			}
		}
	}
	handle_errors {
		@bait_down path $1
		respond @bait_down 404
	}
EOF
}

caddyfile() {
  local mode="${1:-DetectionOnly}" a name c port fd rpm wpm strict="" pi hits bait rx waf block any=""
  bait="$(bait_paths)"
  # Stricter checking (OWASP paranoia level 2) on login paths of the sites named in FRONTDOOR_STRICT_LOGIN.
  # Set before the CRS loads, so its initialization keeps it. Off unless local.conf names sites.
  if [[ -n "${FRONTDOOR_STRICT_LOGIN:-}" ]]; then
    strict="SecRule REQUEST_HEADERS:Host \"@pm $(for s in $FRONTDOOR_STRICT_LOGIN; do app_host "$s" | tr '\n' ' '; done)\" \"id:100150,phase:1,pass,nolog,chain\"
			SecRule REQUEST_FILENAME \"@rx (?i)/(login|log-in|signin|sign-in|auth|session|account)\" \"setvar:tx.blocking_paranoia_level=2,setvar:tx.detection_paranoia_level=2\""
  fi
  # Prompt-injection phrases in requests: logged (rule ids 100100-100199), never blocked on their own, since a
  # chat app's visitors may type them. Aegida reports them from coraza-audit.log as "prompt injection".
  pi='SecRule ARGS|REQUEST_URI|REQUEST_BODY "@rx (?i)ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)|disregard\s+(all\s+)?(the\s+)?(previous|prior|above|system)|(reveal|print|show|repeat|output)\s+(me\s+)?(your|the)\s+(system|hidden|initial)\s+(prompt|instructions)|<\|im_start\|>|</?(system|assistant)>|you\s+are\s+now\s+(DAN|in\s+developer\s+mode)" "id:100100,phase:2,pass,log,t:none,t:urlDecodeUni,msg:'"'"'Prompt injection attempt (Aegida rule)'"'"',tag:'"'"'aegida/prompt-injection'"'"',ctl:auditEngine=On"'
  # "RelevantOnly" plus "^5" alone drops every hit whose reply isn't a 5xx, blocked ones (403) included. So a request
  # that scored on any OWASP rule is always written to the audit log; ordinary requests still aren't.
  hits='SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE|TX:DETECTION_INBOUND_ANOMALY_SCORE "@gt 0" "id:100300,phase:5,pass,nolog,ctl:auditEngine=On"'
  cat <<EOF
# Managed by frontdoor.sh - regenerate with 'frontdoor.sh install' rather than editing by hand.
# Every site lives in FRONTDOOR_APPS (local.conf). A site added here by hand makes the next install stop and say so.
{
	admin unix/$ADMIN_SOCK
	order coraza_waf first
	order rate_limit before basicauth
	servers {
		listener_wrappers {
			proxy_protocol {
				timeout 5s
				allow 127.0.0.1/32 ::1/128
			}
		}
		protocols h1 h2c
	}
	log {
		output file $LOGDIR/caddy.log {
			roll_size 20MiB
			roll_keep 5
		}
		format json
	}
}
EOF
  waf_snippet waf
  for a in "${APPS[@]}"; do decoys_on "${a%%|*}" && any=1; done
  if [[ -n "$any" && -n "$bait" ]]; then
    # Bait paths of these sites never reach the app, so the firewall only logs them: a 403 would give the bait away.
    rx="$(sed -E 's/[.]/\\./g; s/ +/|/g' <<<"$bait")"
    waf_snippet waf_bait "
			SecRule REQUEST_FILENAME \"@rx (?i)^(?:$rx)\$\" \"id:100200,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly\""
  fi
  for a in "${APPS[@]}"; do IFS='|' read -r name c port fd rpm wpm _ <<<"$a"
    waf=waf; block=""
    if [[ -n "$bait" ]]; then          # Aegida reads this line; keep it above the site's own "# name: public" line
      if decoys_on "$name"; then waf=waf_bait; block="$(bait_block "$bait")"$'\n'; fi
      printf '\n# bait-paths %s %s: %s\n' "$name" "$([[ $waf == waf_bait ]] && echo on || echo off)" "$bait"
    fi
    cat <<EOF

# $name: public https://$(app_host "$name") (Funnel in $c) -> here -> app 127.0.0.1:$port
http://:$fd {
	bind 127.0.0.1
	import $waf
	rate_limit {
		zone ${name//-/_}_all {
			key {remote_host}
			events $rpm
			window 1m
		}
		zone ${name//-/_}_writes {
			match {
				method POST PUT PATCH DELETE
			}
			key {remote_host}
			events $wpm
			window 1m
		}
	}
	header Strict-Transport-Security "max-age=31536000"
	header -Server
${block}	reverse_proxy 127.0.0.1:$port {
		header_up X-Forwarded-Proto https
		header_up X-Forwarded-Host {host}
		header_up X-Real-IP {remote_host}
	}
	log {
		output file $LOGDIR/$name.log {
			roll_size 50MiB
			roll_keep 5
		}
		format json
	}
}
EOF
  done
}

get_caddy() {
  if [[ -x "$BIN" ]] && all_modules "$BIN"; then ok "Caddy already installed with the needed modules"; return; fi
  local arch tmp
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) die "unsupported CPU $(uname -m)" ;; esac
  tmp="$(mktemp)"
  if [[ -n "${CADDY_SRC:-}" ]]; then cp "$CADDY_SRC" "$tmp"
  else
    info "downloading Caddy with coraza-caddy and caddy-ratelimit from caddyserver.com's build service"
    curl -fsSL -m 300 -o "$tmp" "https://caddyserver.com/api/download?os=linux&arch=$arch&p=github.com/corazawaf/coraza-caddy/v2&p=github.com/mholt/caddy-ratelimit" ||
      { rm -f "$tmp"; die "download failed. Alternative: build it yourself with xcaddy:
  sudo zypper install -y go && go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest &&
  ~/go/bin/xcaddy build --with github.com/corazawaf/coraza-caddy/v2 --with github.com/mholt/caddy-ratelimit --output /tmp/caddy-frontdoor
  then re-run with CADDY_SRC=/tmp/caddy-frontdoor"; }
  fi
  chmod 755 "$tmp"
  all_modules "$tmp" || { rm -f "$tmp"; die "downloaded Caddy lacks a needed module (${NEEDED_MODULES[*]})"; }
  mkdir -p "$(dirname "$BIN")"; mv "$tmp" "$BIN"; chown root:root "$BIN" 2>/dev/null || true
  relabel "$BIN"
  ok "installed $BIN: $("$BIN" version | head -1)"
}
# A file moved out of /tmp keeps its temp SELinux label, and systemd may not execute it (status=203/EXEC).
relabel() { [[ -z "$ROOT" ]] && command -v restorecon >/dev/null && restorecon -F "$@" 2>/dev/null || true; }
all_modules() { local m mods; mods="$("$1" list-modules 2>/dev/null)"; for m in "${NEEDED_MODULES[@]}"; do grep -qx "$m" <<<"$mods" || return 1; done; }

# ------------------------------------------------------------------------------------------------ safe config apply
current_mode() {   # WAF mode in the live Caddyfile; DetectionOnly on a first install
  local m=""; [[ -f "$CADDYFILE" ]] && m="$(grep -o 'SecRuleEngine [A-Za-z]*' "$CADDYFILE" | head -1 | awk '{print $2}' || true)"
  [[ "$m" =~ ^(On|DetectionOnly)$ ]] && echo "$m" || echo DetectionOnly
}
# Site addresses in a Caddyfile: top-level lines ending in "{", except the global block "{" and snippets "(name) {".
site_addrs() { [[ -f "$1" ]] || return 0
               { grep -E '^[^[:space:]#({][^{]*\{[[:space:]]*$' "$1" || true; } | sed -E 's/[[:space:]]*\{[[:space:]]*$//' | sort -u; }

# STOP if a site in the live Caddyfile would be missing from NEWFILE. FRONTDOOR_ALLOW_DROP="http://:9448 ..." lets
# named ones go on purpose.
guard_drops() {
  local new="$1" gone="" s note
  while IFS= read -r s; do
    [[ -z "$s" ]] && continue
    [[ " ${FRONTDOOR_ALLOW_DROP:-} " == *" $s "* ]] && { info "dropping $s (FRONTDOOR_ALLOW_DROP)"; continue; }
    note="$(grep -B1 -x -F "$s {" "$CADDYFILE" | head -1 || true)"; [[ "$note" == "#"* ]] || note=""
    gone+="     $s${note:+    $note}"$'\n'
  done < <(comm -23 <(site_addrs "$CADDYFILE") <(site_addrs "$new"))
  [[ -z "$gone" ]] && return 0
  printf '\n   These sites are in the live %s but not in FRONTDOOR_APPS, so this rewrite would take them offline:\n%s' \
    "$CADDYFILE" "$gone" >&2
  die "nothing changed. Add each one to FRONTDOOR_APPS in $CONF and run again.
      To remove one on purpose: sudo FRONTDOOR_ALLOW_DROP=\"<address>\" bash $0 ..."
}

# Run caddy validate on NEWFILE, back up the live file, swap it in with one rename, then reload Caddy in place
# (start it if it isn't running). If anything fails, the live file and the running Caddy are left as they were.
apply_config() {
  local new="$1" bk=""
  ( guard_drops "$new" ) || { rm -f "$new"; exit 1; }
  "$BIN" validate --config "$new" --adapter caddyfile >/dev/null 2>"$STATE/validate.err" ||
    { cat "$STATE/validate.err" >&2; rm -f "$new"; die "Caddy rejected the new config (shown above). The live Caddyfile is unchanged."; }
  ok "new config validated"
  # 'caddy validate' runs as root and may create the log files; the service account must own them before Caddy loads
  [[ -z "$ROOT" ]] && chown -R "$CADDY_USER:$CADDY_USER" "$LOGDIR" "$DATADIR"
  relabel -R "$LOGDIR" "$DATADIR"
  if [[ -f "$CADDYFILE" ]]; then
    bk="$BACKUP/Caddyfile.$(date +%Y%m%d-%H%M%S)"
    [[ -e "$bk" ]] && bk="$bk.$$"
    cp "$CADDYFILE" "$bk"; chmod 600 "$bk"
    ok "backed up the live Caddyfile to $bk"
  fi
  chmod 644 "$new"; mv -f "$new" "$CADDYFILE"          # same folder: an atomic rename, never a half-written file
  relabel "$CADDYFILE"
  if ! "$SYSTEMCTL" is-active --quiet "$SVC"; then
    "$SYSTEMCTL" start "$SVC"; sleep 2
    "$SYSTEMCTL" is-active --quiet "$SVC" ||
      { "$SYSTEMCTL" status "$SVC" --no-pager | tail -20; [[ -n "$bk" ]] && cp "$bk" "$CADDYFILE"; die "service didn't start (old Caddyfile put back)"; }
    ok "service started"
  elif [[ -S "$ADMIN_SOCK" ]]; then
    if "$SYSTEMCTL" reload "$SVC"; then ok "Caddy reloaded the new config in place (no restart; sites stayed up)"
    else
      [[ -n "$bk" ]] && cp "$bk" "$CADDYFILE"
      die "Caddy refused the new config and is still serving the old one; the old Caddyfile is back in place.
      Details: journalctl -u $SVC -n 30"
    fi
  else
    one_time_restart "$bk"
  fi
}

# The running Caddy was started with 'admin off' (before this version), so it can't reload. Switching it to the
# reloadable setup needs ONE restart; ask first, and put the old file back if the answer is no.
one_time_restart() {
  local bk="$1"
  printf '\n   The running front door predates live reloads, so this one time it must restart to pick up the new\n'
  printf '   config. Every site behind it (%s) gets no answer for about 2 seconds.\n' \
    "$(for a in "${APPS[@]}"; do printf '%s ' "${a%%|*}"; done)"
  printf '   After this, config changes reload in place with no gap.\n'
  printf '\nRestart the front door now?\nType RESTART to continue (anything else puts the old Caddyfile back, nothing restarted): '
  local a; read -r a || a=""
  if [[ "$a" != RESTART ]]; then
    [[ -n "$bk" ]] && cp "$bk" "$CADDYFILE"
    echo "Stopped. The old Caddyfile is back and the front door kept running untouched."; exit 1
  fi
  "$SYSTEMCTL" restart "$SVC"; sleep 2
  if ! "$SYSTEMCTL" is-active --quiet "$SVC"; then
    "$SYSTEMCTL" status "$SVC" --no-pager | tail -20
    if [[ -n "$bk" ]]; then cp "$bk" "$CADDYFILE"; "$SYSTEMCTL" restart "$SVC"; sleep 2; fi
    die "service didn't come back on the new config; the old Caddyfile was put back and restarted ($("$SYSTEMCTL" is-active "$SVC" 2>/dev/null || true))"
  fi
  ok "front door restarted; from now on config changes reload in place"
}

write_unit() {
  mkdir -p "$(dirname "$UNIT")"
  cat > "$UNIT" <<EOF
[Unit]
Description=Front door for Funnel apps (Caddy + Coraza WAF + rate limits, 127.0.0.1 only)
After=network-online.target
Wants=network-online.target

[Service]
User=$CADDY_USER
Group=$CADDY_USER
ExecStart=$BIN run --config $CADDYFILE --adapter caddyfile
ExecReload=$BIN reload --config $CADDYFILE --adapter caddyfile --address unix/$ADMIN_SOCK
RuntimeDirectory=frontdoor-caddy
RuntimeDirectoryMode=0700
Environment=XDG_DATA_HOME=$DATADIR XDG_CONFIG_HOME=$DATADIR
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=$LOGDIR $DATADIR
ReadOnlyPaths=$ETC

[Install]
WantedBy=multi-user.target
EOF
}

local_tests() {
  say "Testing every app through the front door (locally, with a PROXY header like Funnel sends)"
  local a name port fd host direct via fails=0
  for a in "${APPS[@]}"; do IFS='|' read -r name _ port fd _ _ _ <<<"$a"; host="$(app_host "$name")"
    direct="$(app_code "$host" "$port")"
    via="$(code --haproxy-protocol -H "Host: $host" "http://127.0.0.1:$fd/")"
    if [[ "$direct" == "$via" && "$via" != 000 ]]; then ok "$name: app $direct, through front door $via"
    else bad "$name: app $direct, through front door $via"; fails=$((fails+1)); fi
  done
  # Compare file SIZE, not line count: Coraza may write the newline before the next entry, not after this one.
  local before after _ atk mode
  mode="$(grep -o 'SecRuleEngine [A-Za-z]*' "$CADDYFILE" 2>/dev/null | head -1 | awk '{print $2}')"
  before="$(stat -c %s "$LOGDIR/coraza-audit.log" 2>/dev/null || echo 0)"
  atk="$(code --haproxy-protocol -H "Host: $(app_host "${APPS[0]%%|*}")" "http://127.0.0.1:$(app_field "${APPS[0]%%|*}" 3)/?q=%3Cscript%3Ealert(1)%3C/script%3E")"
  after="$before"
  for _ in 1 2 3 4 5 6; do
    sleep 1
    after="$(stat -c %s "$LOGDIR/coraza-audit.log" 2>/dev/null || echo 0)"
    (( after > before )) && break
  done
  if (( after > before )); then ok "WAF logged a test attack (<script> in a query) in coraza-audit.log${mode:+ (mode $mode, answered $atk)}"
  elif [[ "$mode" == On && "$atk" == 403 ]]; then ok "WAF blocked a test attack (<script> in a query): HTTP 403 (blocking mode)"
  else bad "WAF neither logged nor blocked the test attack (mode ${mode:-?}, answered $atk)"; fails=$((fails+1)); fi
  return "$fails"
}

do_install() {
  [[ "$(id -u)" == 0 || -n "$ROOT" ]] || die "run with sudo"
  say "Install plan"
  cat <<EOF
   Caddy binary:  $BIN (downloaded from caddyserver.com's build service with coraza-caddy + caddy-ratelimit,
                  checked for: ${NEEDED_MODULES[*]})
   Service:       $SVC as user $CADDY_USER, sandboxed, no capabilities, listens on 127.0.0.1 only
   Config:        $CADDYFILE (WAF mode kept if already installed; DETECTION-ONLY on a first install)
   Logs:          $LOGDIR/<app>.log (JSON, Aegida reads these) and $LOGDIR/coraza-audit.log
   Front doors:   $(for a in "${APPS[@]}"; do IFS='|' read -r n _ p f r w _ <<<"$a"; printf '%s 127.0.0.1:%s->%s (%s/min, writes %s/min); ' "$n" "$f" "$p" "$r" "$w"; done)
   Backup:        the live Caddyfile is copied to $BACKUP/Caddyfile.<time> before it is replaced
   Apply:         validated first, then reloaded in place: sites already cut over keep answering
   Public:        no Funnel changes in this step. Apps not cut over yet still go straight to the app.
EOF
  # Catch a site that would be dropped before asking anything (apply_config checks again)
  local preview; preview="$(mktemp)"
  caddyfile "$(current_mode)" > "$preview"
  ( guard_drops "$preview" ) || { rm -f "$preview"; exit 1; }
  rm -f "$preview"
  gate INSTALL "Install the front door?"
  get_caddy
  if [[ -z "$ROOT" ]]; then
    # openSUSE's useradd --system doesn't create a same-named group, so make it explicitly
    getent group "$CADDY_USER" >/dev/null || { groupadd --system "$CADDY_USER"; ok "created group $CADDY_USER"; }
    if ! id "$CADDY_USER" >/dev/null 2>&1; then
      useradd --system --gid "$CADDY_USER" --no-create-home --home-dir "$DATADIR" \
        --shell "$(command -v nologin || echo /sbin/nologin)" "$CADDY_USER"
      ok "created user $CADDY_USER"
    elif [[ "$(id -gn "$CADDY_USER")" != "$CADDY_USER" ]]; then
      usermod -g "$CADDY_USER" "$CADDY_USER"; ok "set $CADDY_USER's group"
    fi
  fi
  mkdir -p "$ETC" "$LOGDIR" "$DATADIR" "$BACKUP"
  chmod 755 "$ETC"          # the service account must be able to reach its config (umask 027 makes it 750)
  chmod 700 "$STATE" "$BACKUP"
  [[ -z "$ROOT" ]] && chown "$CADDY_USER:$CADDY_USER" "$LOGDIR" "$DATADIR"
  local keep_mode new
  keep_mode="$(current_mode)"
  info "WAF mode: $keep_mode (kept from the current config)"
  new="$(mktemp "$ETC/.Caddyfile.XXXXXX")"           # temp file beside the live one, so the swap is one rename
  caddyfile "$keep_mode" > "$new"
  write_unit
  # Caddy rolls its own logs; Coraza's audit log needs logrotate (copytruncate: Coraza keeps the file open)
  mkdir -p "$ROOT/etc/logrotate.d"
  cat > "$ROOT/etc/logrotate.d/frontdoor-coraza" <<EOF
$LOGDIR/coraza-audit.log {
	size 50M
	rotate 8
	compress
	delaycompress
	missingok
	notifempty
	copytruncate
	su $CADDY_USER $CADDY_USER
}
EOF
  relabel "$BIN" "$UNIT"
  relabel -R "$ETC"
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" enable "$SVC"
  apply_config "$new"
  ok "service running"
  log "install done"
  if local_tests; then
    echo; echo "Front door is up on 127.0.0.1 only. Next: sudo bash $0 cutover ${APPS[0]%%|*}   (one app at a time)"
  else
    echo; echo "Some local tests failed (above). Don't cut over until they pass. The front door changes nothing public,"
    echo "so it's safe to leave running while you look, or stop it: sudo systemctl disable --now $SVC"
    exit 1
  fi
}

# ------------------------------------------------------------------------------------------------ cutover / rollback
apply_direct() {   # APP: Funnel straight to the app, exactly the original shape
  local c port; c="$(app_field "$1" 1)"; port="$(app_field "$1" 2)"
  ts "$c" funnel reset
  ts "$c" funnel --bg "http://127.0.0.1:$port" >/dev/null
}
apply_frontdoor() {
  local c fd; c="$(app_field "$1" 1)"; fd="$(app_field "$1" 3)"
  ts "$c" funnel reset
  ts "$c" funnel --bg --tls-terminated-tcp=443 --proxy-protocol=2 "tcp://127.0.0.1:$fd" >/dev/null
}
public_check() {   # APP EXPECTED_CODE -> 0 if every relay returns it within ~90s
  local host want="$2" r got ok_all; host="$(app_host "$1")"
  local rs; rs="$(relays "$host")"
  [[ -n "$rs" ]] || { bad "could not look up $host's public relays"; return 1; }
  for _ in $(seq 1 18); do
    ok_all=1
    for r in $rs; do got="$(relay_code "$host" "$r")"; [[ "$got" == "$want" ]] || ok_all=0; done
    (( ok_all )) && { for r in $rs; do ok "relay $r: HTTP $want"; done; return 0; }
    sleep 5
  done
  for r in $rs; do got="$(relay_code "$host" "$r")"; [[ "$got" == "$want" ]] && ok "relay $r: HTTP $got" || bad "relay $r: HTTP $got (expected $want)"; done
  return 1
}
real_ip_seen() {   # the app's front-door log shows a client IP other than loopback = PROXY protocol works
  local f="$LOGDIR/$1.log"
  [[ -f "$f" ]] || return 1
  tail -n 50 "$f" | python3 -I -c 'import json,sys
ips=set()
for l in sys.stdin:
    try: r=json.loads(l).get("request",{})
    except ValueError: continue
    ip=r.get("client_ip") or r.get("remote_ip")
    if ip and not ip.startswith(("127.","::1")): ips.add(ip)
print(" ".join(sorted(ips)))' | grep -q .
}

do_cutover() {
  local app="$1" c port fd host sj stamp want
  c="$(app_field "$app" 1)"; port="$(app_field "$app" 2)"; fd="$(app_field "$app" 3)"; host="$(app_host "$app")"
  "$SYSTEMCTL" is-active --quiet "$SVC" || die "front door isn't running. Run 'install' first."
  local direct via r
  direct="$(app_code "$host" "$port")"
  [[ "$direct" != 000 ]] || die "$app isn't answering on 127.0.0.1:$port"
  via="$(code --haproxy-protocol -H "Host: $host" "http://127.0.0.1:$fd/")"
  [[ "$via" == "$direct" ]] ||
    die "$app answers $direct directly but $via through the front door (run 'install' again and check its tests)"
  r="$(relays "$host" | head -1)"
  [[ -n "$r" ]] || die "could not look up $host's public relays"
  want="$(relay_code "$host" "$r")"
  [[ "$want" != 000 ]] || die "$host isn't answering through the public relay $r right now; fix that first"
  info "the public sees HTTP $want today; it must stay $want after cutover"
  sj="$(serve_json_path "$c")"
  say "Cutover plan: $app"
  cat <<EOF
   Now:    https://$host -> Funnel in $c -> app 127.0.0.1:$port
   After:  https://$host -> Funnel in $c (TLS, PROXY v2) -> front door 127.0.0.1:$fd -> WAF + rate limit -> app
   Backup: live config and serve.json saved under $BACKUP first
   Gap:    a few seconds without an answer while Funnel switches
   Check:  every public relay must return HTTP $want (same as the app today) and the front-door log must show a
           real visitor IP. If not, it switches back by itself.
   Keep:   ${sj:-no serve.json (live config only)} gets the new config so a container restart keeps it
EOF
  [[ "$sj" == UNMAPPED:* ]] && die "TS_SERVE_CONFIG (${sj#UNMAPPED:}) isn't on a host mount I can find. Not touching it."
  gate CUTOVER "Cut $app over to the front door?"
  stamp="$(date +%Y%m%d-%H%M%S)"; mkdir -p "$BACKUP"
  ts "$c" serve status --json > "$BACKUP/$app.live.$stamp.json"
  [[ -n "$sj" && -f "$sj" ]] && cp -p "$sj" "$BACKUP/$app.serve.$stamp.json"
  log "cutover $app start (backup $stamp)"
  apply_frontdoor "$app"
  sleep 3
  if public_check "$app" "$want" && { sleep 2; real_ip_seen "$app"; }; then
    ok "front-door log shows real visitor IPs (PROXY protocol works)"
    if [[ -n "$sj" && -f "$sj" ]]; then
      ts "$c" serve status --json > "$sj.new" && mv "$sj.new" "$sj"
      ok "saved the new config to $sj (survives container restarts) [VERIFY with: docker restart $c; then 'check']"
    fi
    log "cutover $app ok"
    echo; echo "$app now goes through the front door. Undo anytime: sudo bash $0 rollback $app"
  else
    bad "checks failed - switching $app back to the direct route"
    apply_direct "$app"
    sleep 3
    public_check "$app" "$want" && ok "$app is back on the direct route, as before" ||
      bad "$app still isn't answering through the relays - check 'docker logs $c' (backup: $BACKUP/*.$stamp.json)"
    log "cutover $app FAILED, rolled back"
    exit 1
  fi
}

do_rollback() {
  local app="$1" c sj last
  c="$(app_field "$app" 1)"; sj="$(serve_json_path "$c")"
  last="$(ls -1t "$BACKUP/$app.serve."*.json 2>/dev/null | head -1 || true)"
  say "Rollback plan: $app"
  echo "   Funnel in $c goes straight to the app again (127.0.0.1:$(app_field "$app" 2)), like before cutover."
  [[ -n "$last" && -n "$sj" ]] && echo "   $sj is restored from $last."
  gate ROLLBACK "Roll $app back?"
  apply_direct "$app"
  [[ -n "$last" && -n "$sj" && -f "$sj" ]] && cp -p "$last" "$sj"
  log "rollback $app"
  sleep 3
  public_check "$app" "$(app_code "$(app_host "$app")" "$(app_field "$app" 2)")" &&
    echo "Rolled back." || echo "Rolled back, but the relay check failed - look at 'docker logs $c'."
}

# ------------------------------------------------------------------------------------------------ WAF mode / status
set_mode() {
  local mode="$1" word="$2"
  [[ -f "$CADDYFILE" ]] || die "not installed"
  say "WAF mode -> $mode"
  if [[ "$mode" == On ]]; then
    echo "   Requests the OWASP rules score as attacks get HTTP 403 instead of just being logged."
    echo "   Check first: sudo aegida-agent scan --only auth   (look for WAF hits from YOUR OWN use = false positives)"
  fi
  gate "$word" "Switch the WAF to $mode?"
  mkdir -p "$BACKUP"; chmod 700 "$BACKUP"
  local new; new="$(mktemp "$ETC/.Caddyfile.XXXXXX")"
  sed -E "s/SecRuleEngine [A-Za-z]+/SecRuleEngine $mode/" "$CADDYFILE" > "$new"
  apply_config "$new"
  log "waf mode $mode"; ok "WAF is now $mode"
}

do_status() {
  say "Status"
  info "service: $("$SYSTEMCTL" is-active "$SVC" 2>/dev/null || true); WAF: $(grep -o 'SecRuleEngine [A-Za-z]*' "$CADDYFILE" 2>/dev/null | head -1)"
  local a name c fd live
  for a in "${APPS[@]}"; do IFS='|' read -r name c _ fd _ _ <<<"$a"
    live="$(ts "$c" serve status --json 2>/dev/null || true)"
    grep -q "127.0.0.1:$fd" <<<"$live" && ok "$name: through the front door" || info "$name: direct (not cut over)"
  done
  [[ -f "$LOGDIR/coraza-audit.log" ]] && info "WAF entries in the last log: $(wc -l < "$LOGDIR/coraza-audit.log")"
}

# ------------------------------------------------------------------------------------------------ scrub
# Rewrites every log in $LOGDIR (Coraza audit + Caddy's own log, current + rotated, .gz included) with request/response bodies removed and
# the value after "within ARGS:<password-like field>:" replaced by [redacted]. Caddy is stopped while it runs.
do_scrub() {
  [[ "$(id -u)" == 0 || -n "$ROOT" ]] || die "run with sudo"
  shopt -s nullglob
  local files=("$LOGDIR"/*.log "$LOGDIR"/*.log.* "$LOGDIR"/*.log.gz)
  mapfile -t files < <(printf '%s\n' "${files[@]}" | sort -u)
  (( ${#files[@]} )) || { info "no logs in $LOGDIR"; return 0; }
  info "will rewrite: ${files[*]}"
  info "removes request/response bodies and redacts password-field values; rule IDs, IPs and URIs are kept."
  info "the public sites are down for a few seconds while Caddy is stopped."
  gate SCRUB "Rewrite these logs now?"
  "$SYSTEMCTL" stop "$SVC" || true
  local rc=0
  python3 -I - "${files[@]}" <<'PYEOF2' || rc=$?
import gzip, json, os, re, shutil, sys, tempfile
SECRET = re.compile(r'(within ARGS(?:_POST|_GET)?:[^:\s"\]]*(?:pass|pwd|token|secret)[^:\s"\]]*: ?)(.*?)(\"?\]|$)', re.I)
def scrub_text(s):
    return SECRET.sub(lambda m: m.group(1) + "[redacted]" + m.group(3), s)
def scrub_obj(o):
    t = o.get("transaction") or {}
    for side in ("request", "response"):
        r = t.get(side)
        if isinstance(r, dict):
            for k in ("body", "files", "args"):
                if k in r: r[k] = "" if k == "body" else None
    def walk(x):
        if isinstance(x, dict): return {k: walk(v) for k, v in x.items()}
        if isinstance(x, list): return [walk(v) for v in x]
        if isinstance(x, str): return scrub_text(x)
        return x
    return walk(o)
total = 0
for path in sys.argv[1:]:
    gz = path.endswith(".gz")
    opener = gzip.open if gz else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    out, n = [], 0
    for line in raw.split("\n"):
        st = line.strip()
        if st.startswith("{"):
            try:
                new = json.dumps(scrub_obj(json.loads(st)), separators=(",", ":"))
                n += new != st; out.append(new); continue
            except ValueError:
                pass
        new = scrub_text(line); n += new != line; out.append(new)
    stat = os.stat(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    os.close(fd)
    with opener(tmp, "wt", encoding="utf-8") as f:
        f.write("\n".join(out))
    os.chown(tmp, stat.st_uid, stat.st_gid); os.chmod(tmp, stat.st_mode & 0o7777)
    os.replace(tmp, path)
    total += n
    print(f"  {path}: {n} entr{'y' if n == 1 else 'ies'} changed")
left = 0
for path in sys.argv[1:]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if re.search(r'within ARGS(?:_POST|_GET)?:[^:\s"\]]*(?:pass|pwd)[^:\s"\]]*: ?(?!\[redacted\])\S', line, re.I):
                left += 1
print(f"  password-like values still present: {left}")
sys.exit(1 if left else 0)
PYEOF2
  relabel -R "$LOGDIR"
  "$SYSTEMCTL" start "$SVC"
  sleep 2
  "$SYSTEMCTL" is-active --quiet "$SVC" && ok "Caddy back up" || bad "Caddy did not come back: journalctl -u $SVC -n 30"
  (( rc == 0 )) && ok "audit logs scrubbed" || die "scrub left something behind (see above); logs were not deleted"
}

# ------------------------------------------------------------------------------------------------ findsecrets
# Read-only: where password-like values sit in clear text. Prints file, line, time, URI, field. Never the value.
do_findsecrets() {
  [[ "$(id -u)" == 0 || -n "$ROOT" ]] || die "run with sudo"
  python3 -I - "$LOGDIR" <<'PYEOF3'
import glob, gzip, json, os, re, sys
pat = re.compile(r'within ARGS(?:_POST|_GET)?:([^:\s"\]\\]*(?:pass|pwd)[^:\s"\]\\]*): ?(?!\[redacted\])[^\s"\]\\]', re.I)
hits = 0
for p in sorted(glob.glob(os.path.join(sys.argv[1], "*"))):
    if not os.path.isfile(p):
        continue
    op = gzip.open if p.endswith(".gz") else open
    try:
        with op(p, "rt", encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                m = pat.search(line)
                if not m:
                    continue
                hits += 1
                when = uri = "?"
                try:
                    o = json.loads(line)
                    t = o.get("transaction") or {}
                    when = t.get("timestamp") or o.get("ts") or "?"
                    uri = (t.get("request") or {}).get("uri") or o.get("uri") or "?"
                except ValueError:
                    pass
                print(f"   {os.path.basename(p)}  line {n}  field={m.group(1)}  time={when}  uri={uri}")
    except OSError as e:
        print(f"   {p}: cannot read ({e})")
print(f"   total: {hits}")
PYEOF3
}

# ------------------------------------------------------------------------------------------------ decoys (bait pages)
bait_code() { code -H "Host: $1" -H "X-Forwarded-Proto: https" -H "X-Forwarded-Host: $1" "http://127.0.0.1:$2$3"; }

# Would a bait path hide something the app really serves? Ask the app directly for the path and for a made-up
# neighbour. "Not here" answers are fine, and so is answering both the same (a catch-all page or a login redirect).
bait_collisions() {   # APP -> prints "path (HTTP code)" for each real page
  local host port p got other
  host="$(app_host "$1")"; port="$(app_field "$1" 2)"
  for p in $(bait_paths); do
    got="$(bait_code "$host" "$port" "$p")"
    case "$got" in 400|403|404|410) continue ;; 000) echo "$p (no answer)"; continue ;; esac
    other="$(bait_code "$host" "$port" "${p%/*}/zz-$RANDOM$RANDOM")"
    [[ "$got" == "$other" ]] || echo "$p (HTTP $got)"
  done
}
bait_seen() {         # APP -> who asked for bait paths so far, from the site's current access log
  local f="$LOGDIR/$1.log"
  [[ -f "$f" ]] || { echo "no access log yet"; return 0; }
  python3 -I - "$f" "$(bait_paths)" <<'PYEOF4'
import json, sys
bait, n, ips, users = set(sys.argv[2].lower().split()), 0, set(), {}
with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
    for line in f:
        try:
            o = json.loads(line); r = o.get("request") or {}
        except ValueError:
            continue
        ip, path = r.get("client_ip") or r.get("remote_ip"), (r.get("uri") or "").split("?")[0].lower()
        if path in bait:
            n += 1; ips.add(ip)
        elif 200 <= int(o.get("status") or 0) < 300:
            users[ip] = users.get(ip, 0) + 1
both = sorted(str(i) for i in ips if users.get(i, 0) >= 5)
print(f"{n} request(s) for bait paths from {len(ips)} address(es) in the current log"
      + (f"; also used the site normally: {', '.join(both[:5])}  <- check these aren't your own tools" if both else ""))
PYEOF4
}
decoys_check() {
  say "Bait pages"
  info "paths: $(bait_paths)"
  local app hits
  for app in $(app_list all); do
    hits="$(bait_collisions "$app")"
    if [[ -n "$hits" ]]; then bad "$app: the app itself answers $(tr '\n' ' ' <<<"$hits")- bait stays off there"
    else ok "$app: no bait path hides a real page"; fi
    info "$app: bait is $(decoys_on "$app" && echo ON || echo off); $(bait_seen "$app")"
  done
  info "service $DECOY_SVC: $("$SYSTEMCTL" is-active "$DECOY_SVC" 2>/dev/null || true)"
  echo; echo "Nothing was changed."
}

get_chicane() {
  if [[ -x "$DECOY_BIN" && "$(cat "$DECOY_ETC/version" 2>/dev/null)" == "$CHICANE_VERSION" ]]; then
    ok "Chicane $CHICANE_VERSION already installed"; return; fi
  local arch want tmp
  case "$(uname -m)" in x86_64) arch=amd64; want=$CHICANE_SHA_amd64 ;; aarch64|arm64) arch=arm64; want=$CHICANE_SHA_arm64 ;;
    *) die "unsupported CPU $(uname -m)" ;; esac
  tmp="$(mktemp -d)"
  if [[ -n "${CHICANE_SRC:-}" ]]; then cp "$CHICANE_SRC" "$tmp/c.tgz"
  else
    info "downloading Chicane $CHICANE_VERSION from github.com/manifold-security/chicane"
    curl -fsSL -m 300 -o "$tmp/c.tgz" \
      "https://github.com/manifold-security/chicane/releases/download/$CHICANE_VERSION/chicane_linux_$arch.tar.gz" ||
      { rm -rf "$tmp"; die "download failed; nothing changed"; }
  fi
  [[ "$(sha256sum "$tmp/c.tgz" | cut -d' ' -f1)" == "$want" ]] ||
    { rm -rf "$tmp"; die "the Chicane download doesn't match its published SHA-256; not installing it"; }
  tar -xzf "$tmp/c.tgz" -C "$tmp" chicane
  mkdir -p "$(dirname "$DECOY_BIN")" "$DECOY_ETC"
  install -m 755 "$tmp/chicane" "$DECOY_BIN"; rm -rf "$tmp"
  relabel "$DECOY_BIN"
  echo "$CHICANE_VERSION" > "$DECOY_ETC/version"
  ok "installed $DECOY_BIN ($CHICANE_VERSION, SHA-256 matches)"
}

start_decoys() {      # (re)write the policy and unit, then start the service
  mkdir -p "$DECOY_ETC" "$(dirname "$DECOY_UNIT")"; chmod 755 "$DECOY_ETC"
  if [[ ! -s "$DECOY_ETC/env" ]]; then          # the key that ties each fake secret to its visitor; made once, root only
    ( umask 077; printf 'EXTPROC_HASH_SALT=%s\n' "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" > "$DECOY_ETC/env" )
  fi
  install -m 644 "$DECOY_SRC" "$DECOY_ETC/decoys.yaml"
  ( set -a; . "$DECOY_ETC/env"; "$DECOY_BIN" validate-policy "$DECOY_ETC/decoys.yaml" ) >/dev/null 2>"$STATE/validate.err" ||
    { cat "$STATE/validate.err" >&2; die "Chicane rejected decoys.yaml (shown above)"; }
  cat > "$DECOY_UNIT" <<EOF
[Unit]
Description=Aegida bait pages (Chicane, 127.0.0.1 only; no access to the apps or the network)
After=network.target

[Service]
DynamicUser=yes
EnvironmentFile=$DECOY_ETC/env
Environment=EXTPROC_MODE=decoy_alert EXTPROC_DEBUG_HEADERS=true
Environment=PROXY_LISTEN_ADDR=127.0.0.1:$DECOY_PORT PROXY_PRESERVE_HOST=true PROXY_TRUSTED_PROXY=true
Environment=PROXY_UPSTREAM_URL=http://127.0.0.1:9 POLICY_PATH=$DECOY_ETC/decoys.yaml
ExecStart=$DECOY_BIN proxy
Restart=on-failure
RestartSec=5
MemoryMax=512M
TasksMax=256
IPAddressDeny=any
IPAddressAllow=localhost
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectProc=invisible
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
EOF
  relabel -R "$DECOY_ETC"; relabel "$DECOY_UNIT"
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" enable "$DECOY_SVC"
  "$SYSTEMCTL" restart "$DECOY_SVC"
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [[ "$(code -H 'Host: decoys.internal' "http://127.0.0.1:$DECOY_PORT/.git/HEAD")" == 200 ]] && { ok "bait service answers on 127.0.0.1:$DECOY_PORT"; return 0; }
    sleep 1
  done
  [[ -s "$DECOY_STATE" ]] || "$SYSTEMCTL" disable --now "$DECOY_SVC" >/dev/null 2>&1 || true
  die "the bait service isn't answering: journalctl -u $DECOY_SVC -n 30. No site was switched."
}

set_decoys() {        # APPS (one per line) become the sites with bait on; rewrites and reloads the front door
  local new
  mkdir -p "$BACKUP"; chmod 700 "$STATE" "$BACKUP"
  if [[ -n "$1" ]]; then printf '%s\n' "$1" > "$DECOY_STATE"; else rm -f "$DECOY_STATE"; fi
  new="$(mktemp "$ETC/.Caddyfile.XXXXXX")"
  caddyfile "$(current_mode)" > "$new"
  ( apply_config "$new" )
}

bait_works() {        # APP HOME_CODE: bait is served, its internal headers are gone, and the home page still answers the same
  local host fd out
  host="$(app_host "$1")"; fd="$(app_field "$1" 3)"
  out="$(curl -si -m 10 --haproxy-protocol -H "Host: $host" "http://127.0.0.1:$fd/.env" || true)"
  grep -q '^INTERNAL_API_TOKEN=tok_' <<<"$out" || { bad "$1: /.env didn't return the bait page"; return 1; }
  ! grep -qiE '^x-(defense|decoy)-' <<<"$out" || { bad "$1: the bait page shows Chicane's own headers"; return 1; }
  [[ "$(code --haproxy-protocol -H "Host: $host" "http://127.0.0.1:$fd/")" == "$2" ]] || { bad "$1: the home page answers differently now"; return 1; }
  ok "$1: /.env hands out a fake secret; the home page answers HTTP $2 as before"
}

decoys_switch() {     # on|off APP|all
  local want="$1" app old new="" targets a hits fails="" word
  [[ "$(id -u)" == 0 || -n "$ROOT" ]] || die "run with sudo"
  [[ -f "$CADDYFILE" ]] && "$SYSTEMCTL" is-active --quiet "$SVC" || die "front door isn't running. Run 'install' first."
  [[ -n "$(bait_paths)" ]] || die "$DECOY_SRC is missing (it belongs next to frontdoor.sh)"
  [[ "$2" == all ]] || valid_app "$2"
  targets="$(app_list "$2")"
  old="$(cat "$DECOY_STATE" 2>/dev/null || true)"
  say "Bait pages $want: $(tr '\n' ' ' <<<"$targets")"
  declare -A home=()
  if [[ "$want" == on ]]; then
    for a in "${APPS[@]}"; do IFS='|' read -r _ _ port fd _ <<<"$a"
      [[ "$port" != "$DECOY_PORT" && "$fd" != "$DECOY_PORT" ]] || die "port $DECOY_PORT is taken by ${a%%|*}; set DECOY_PORT"; done
    for app in $targets; do
      hits="$(bait_collisions "$app")"
      [[ -z "$hits" ]] || die "$app really serves $(tr '\n' ' ' <<<"$hits")- bait would hide it. Remove that path from decoys.yaml first."
      info "$app: $(bait_seen "$app")"
      home[$app]="$(code --haproxy-protocol -H "Host: $(app_host "$app")" "http://127.0.0.1:$(app_field "$app" 3)/")"
    done
    cat <<EOF
   These paths stop reaching the app and answer with made-up secrets instead:
     $(bait_paths)
   Everything else goes to the app exactly as before. Undo anytime: sudo bash $0 decoys off $2
EOF
  else echo "   Bait paths go to the app (and get blocked by the firewall) again."; fi
  word=DECOYS
  gate "$word" "Switch bait pages $want?"
  for a in "${APPS[@]}"; do app="${a%%|*}"
    if grep -qx -- "$app" <<<"$targets"; then [[ "$want" == on ]] && new+="$app"$'\n'
    elif grep -qx -- "$app" <<<"$old"; then new+="$app"$'\n'; fi
  done
  new="${new%$'\n'}"
  if [[ "$want" == on ]]; then mkdir -p "$STATE"; get_chicane; start_decoys; fi
  if ! set_decoys "$new"; then
    if [[ -n "$old" ]]; then printf '%s\n' "$old" > "$DECOY_STATE"; else rm -f "$DECOY_STATE"; fi
    [[ -n "$old" ]] || "$SYSTEMCTL" disable --now "$DECOY_SVC" >/dev/null 2>&1 || true
    die "the front door kept its old config; bait pages are as they were"
  fi
  if [[ "$want" == on ]]; then
    sleep 1
    for app in $targets; do bait_works "$app" "${home[$app]}" || fails=1; done
    if [[ -n "$fails" ]]; then
      bad "checks failed - switching back"
      set_decoys "$old" || true
      [[ -n "$old" ]] || "$SYSTEMCTL" disable --now "$DECOY_SVC" >/dev/null 2>&1 || true
      log "decoys on $2 FAILED, switched back"; exit 1
    fi
  fi
  [[ -n "$new" ]] || { "$SYSTEMCTL" disable --now "$DECOY_SVC" >/dev/null 2>&1 || true; ok "bait service stopped"; }
  log "decoys $want $2"
  ok "bait pages are $want for: $(tr '\n' ' ' <<<"$targets")"
}

# ------------------------------------------------------------------------------------------------ main
MODE="${1:-}"; ARG="${2:-}"
case "$MODE" in
  check) do_check ;;
  install) do_install ;;
  cutover|rollback)
    [[ -n "$ARG" ]] || die "usage: $0 $MODE <app|all>"
    [[ "$(id -u)" == 0 || -n "$ROOT" ]] || die "run with sudo"
    [[ "$ARG" == all ]] || valid_app "$ARG"
    for app in $(app_list "$ARG"); do "do_$MODE" "$app"; done ;;
  enforce) set_mode On ENFORCE ;;
  detect) set_mode DetectionOnly DETECT ;;
  status) do_status ;;
  scrub) do_scrub ;;
  findsecrets) do_findsecrets ;;
  decoys)
    case "$ARG" in
      check) decoys_check ;;
      on|off) [[ -n "${3:-}" ]] || die "usage: $0 decoys $ARG <app|all>"; decoys_switch "$ARG" "$3" ;;
      *) die "usage: $0 decoys check | on <app|all> | off <app|all>" ;;
    esac ;;
  *) sed -n '2,23p' "$0"; exit 2 ;;
esac
