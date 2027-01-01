#!/usr/bin/env bash
# open-webui-localhost.sh - re-create a `docker run` Open WebUI container so it listens on 127.0.0.1 only.
#
#   sudo bash tools/open-webui-localhost.sh plan       read-only: what would be carried over (no secret values)
#   sudo bash tools/open-webui-localhost.sh apply      re-create with HOST=127.0.0.1 (asks you to type REBIND)
#   sudo bash tools/open-webui-localhost.sh rollback   go back to the old container (asks you to type ROLLBACK)
#
# Safety:
#   - The old container is stopped and renamed to <name>-pre-localhost, never deleted. Data lives in its
#     volumes/binds, which the new container mounts unchanged.
#   - Environment values (API keys, secret key) go from `docker inspect` to a 0600 env-file and are never
#     printed; the file is removed right after `docker run`.
#   - Refuses if the container uses options this script does not carry over (GPUs, devices, caps, ...).
#   - After starting, checks 127.0.0.1:PORT answers and nothing listens on 0.0.0.0:PORT; otherwise rolls back.
set -Eeuo pipefail
umask 077

NAME="${OWUI_NAME:-open-webui}"
OLD="$NAME-pre-localhost"
DOCKER="${DOCKER:-docker}"; SS="${SS:-ss}"; CURL="${CURL:-curl}"
WAIT="${OWUI_WAIT:-90}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

ok()   { printf '   ok   %s\n' "$*"; }
info() { printf '   ..   %s\n' "$*"; }
bad()  { printf '   FAIL %s\n' "$*"; }
die()  { printf '\nSTOP: %s\n' "$*" >&2; exit 1; }
gate() { printf '\n%s\nType %s to continue (anything else stops, nothing changed yet): ' "$2" "$1"; local a; read -r a
         [[ "$a" == "$1" ]] || die "not confirmed; nothing changed"; }

[[ "$(id -u)" == 0 || -n "${OWUI_TEST:-}" ]] || die "run with sudo"

plan() {   # writes $WORK/args (NUL-separated docker run args), $WORK/env, $WORK/port; prints a summary
  "$DOCKER" inspect "$NAME" > "$WORK/c.json" 2>/dev/null || die "no container named $NAME"
  local img; img="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[0]["Config"]["Image"])' "$WORK/c.json")"
  "$DOCKER" image inspect "$img" > "$WORK/i.json" 2>/dev/null || die "image $img not found locally"
  python3 -I - "$WORK" <<'PYEOF'
import json, os, sys
w = sys.argv[1]
c = json.load(open(os.path.join(w, "c.json")))[0]
i = json.load(open(os.path.join(w, "i.json")))[0]
cfg, hc, icfg = c["Config"], c["HostConfig"], i.get("Config") or {}
problems = []
def chk(cond, what):
    if cond: problems.append(what)
chk(hc.get("Privileged"), "privileged")
chk(hc.get("CapAdd"), "cap-add")
chk(hc.get("CapDrop"), "cap-drop")
chk(hc.get("Devices"), "devices")
chk(hc.get("DeviceRequests"), "GPU/device requests (--gpus)")
chk(hc.get("ExtraHosts"), "extra hosts (--add-host)")
chk(hc.get("Dns"), "custom DNS")
chk(hc.get("SecurityOpt"), "security options")
chk(hc.get("Tmpfs"), "tmpfs mounts")
chk(hc.get("Memory") or hc.get("NanoCpus") or hc.get("CpuShares"), "CPU/memory limits")
chk(cfg.get("User") and cfg.get("User") != icfg.get("User"), "user override")
chk(cfg.get("WorkingDir") and cfg.get("WorkingDir") != icfg.get("WorkingDir"), "workdir override")
chk(cfg.get("Entrypoint") != icfg.get("Entrypoint"), "entrypoint override")
net = hc.get("NetworkMode") or "default"
chk(net != "host", f"network mode {net} (script handles host networking only)")
if problems:
    print("   FAIL this container uses options the script would not carry over: " + ", ".join(problems))
    sys.exit(3)
env = [e for e in (cfg.get("Env") or []) if not e.startswith("HOST=")]
port = next((e.split("=", 1)[1] for e in env if e.startswith("PORT=")), "8080")
env.append("HOST=127.0.0.1")
with open(os.path.join(w, "env"), "w") as f:
    f.write("\n".join(env) + "\n")
open(os.path.join(w, "port"), "w").write(port)
args = ["run", "-d", "--name", None, "--network", "host"]
rp = hc.get("RestartPolicy") or {}
if rp.get("Name"):
    args += ["--restart", rp["Name"] + (f":{rp['MaximumRetryCount']}" if rp["Name"] == "on-failure" and rp.get("MaximumRetryCount") else "")]
args += ["--env-file", os.path.join(w, "env")]
lc = hc.get("LogConfig") or {}
logdesc = "default"
if lc.get("Type"):
    args += ["--log-driver", lc["Type"]]
    for k, v in sorted((lc.get("Config") or {}).items()):
        args += ["--log-opt", f"{k}={v}"]
    logdesc = lc["Type"] + "".join(f" {k}={v}" for k, v in sorted((lc.get("Config") or {}).items()))
mounts = []
for m in c.get("Mounts") or []:
    src = m.get("Name") if m.get("Type") == "volume" else m.get("Source")
    spec = f"{src}:{m['Destination']}" + ("" if m.get("RW", True) else ":ro")
    args += ["-v", spec]
    mounts.append(f"{m.get('Type')} {src} -> {m['Destination']}{'' if m.get('RW', True) else ' (read-only)'}")
args.append(cfg["Image"])
if cfg.get("Cmd") and cfg.get("Cmd") != icfg.get("Cmd"):
    args += cfg["Cmd"]
with open(os.path.join(w, "args"), "wb") as f:
    f.write(b"\0".join(a.encode() if a else b"@NAME@" for a in args))
names = sorted({e.split("=", 1)[0] for e in env})
print(f"   ..   image:    {cfg['Image']}")
print(f"   ..   network:  host     restart: {rp.get('Name') or 'no'}     port: {port}")
print(f"   ..   logging:  {logdesc}  (carried over)")
for m in mounts or ["(none)"]:
    print(f"   ..   mount:    {m}")
print(f"   ..   settings carried over (names only, values never shown): {', '.join(names)}")
print("   ..   change:   HOST=127.0.0.1  (was " + next((e.split('=',1)[1] for e in cfg.get('Env') or [] if e.startswith('HOST=')), "unset, i.e. 0.0.0.0") + ")")
if not mounts:
    print("   FAIL no volumes or binds: chats and settings would not survive re-creating the container")
    sys.exit(4)
PYEOF
}

run_args() { local -a a=(); local x; while IFS= read -r -d '' x; do [[ "$x" == "@NAME@" ]] && x="$NAME"; a+=("$x"); done < <(cat "$WORK/args"; printf '\0'); "$DOCKER" "${a[@]}"; }

listening() { "$SS" -ltnH "sport = :$1" 2>/dev/null | awk '{print $4}'; }

verify() {
  local port="$1" i addrs code
  for ((i = 0; i < WAIT; i += 3)); do
    addrs="$(listening "$port" || true)"
    code="$("$CURL" -s -o /dev/null -m 5 -w '%{http_code}' "http://127.0.0.1:$port/" || true)"
    if [[ -n "$addrs" && "$code" =~ ^[23] ]]; then
      if grep -qvE '^(127\.0\.0\.1|\[::1\]):' <<<"$addrs"; then bad "listening on: $(tr '\n' ' ' <<<"$addrs")"; return 1; fi
      ok "answers on 127.0.0.1:$port (HTTP $code) and listens only on: $(tr '\n' ' ' <<<"$addrs")"; return 0
    fi
    sleep 3
  done
  bad "did not come up on 127.0.0.1:$port within ${WAIT}s (last HTTP code: ${code:-none})"; return 1
}

do_rollback() {
  "$DOCKER" inspect "$OLD" >/dev/null 2>&1 || die "no $OLD container to roll back to"
  info "removing the new $NAME and restoring $OLD"
  "$DOCKER" rm -f "$NAME" >/dev/null 2>&1 || true
  "$DOCKER" rename "$OLD" "$NAME"
  "$DOCKER" update --restart="$(cat "$WORK/restart" 2>/dev/null || echo always)" "$NAME" >/dev/null
  "$DOCKER" start "$NAME" >/dev/null
  ok "old container back as $NAME"
}

MODE="${1:-plan}"
case "$MODE" in
  plan)
    printf '\n== Open WebUI (%s): plan, read-only\n' "$NAME"; plan
    port="$(cat "$WORK/port")"
    info "currently listening on :$port -> $(listening "$port" | tr '\n' ' ')" ;;
  apply)
    printf '\n== Open WebUI (%s): re-create on 127.0.0.1\n' "$NAME"
    "$DOCKER" inspect "$OLD" >/dev/null 2>&1 && die "$OLD already exists (a previous run). Remove it or run rollback first."
    plan
    port="$(cat "$WORK/port")"
    "$DOCKER" inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$NAME" > "$WORK/restart"
    gate REBIND "Open WebUI goes down for up to ${WAIT}s. The old container is kept as $OLD for rollback."
    "$DOCKER" update --restart=no "$NAME" >/dev/null
    "$DOCKER" stop "$NAME" >/dev/null
    "$DOCKER" rename "$NAME" "$OLD"
    ok "old container stopped and kept as $OLD"
    if ! run_args >/dev/null; then rm -f "$WORK/env"; bad "docker run failed"; do_rollback; die "rolled back; nothing changed"; fi
    rm -f "$WORK/env"
    ok "new $NAME started (env-file removed)"
    if verify "$port"; then
      ok "done. Tailscale HTTPS for this machine still points at 127.0.0.1:$port"
      info "after you've checked it in the browser, remove the old one:  sudo docker rm $OLD"
      info "or go back:  sudo bash tools/open-webui-localhost.sh rollback"
    else
      "$DOCKER" logs --tail 20 "$NAME" 2>&1 | sed 's/^/        /' || true
      do_rollback; die "check failed; rolled back to the old container"
    fi ;;
  rollback)
    gate ROLLBACK "Remove the new $NAME and bring back $OLD?"
    do_rollback ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
