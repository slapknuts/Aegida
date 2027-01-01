"""STIG compliance: scan automatically, ask before every single change.

Scanning changes nothing. Where it comes from depends on the machine (content is bundled in rules/stig/, never fetched):
  macOS 27          DISA's macOS STIG rules as published by the macOS Security Compliance Project; each rule's check runs here
  openSUSE Leap 16  an SCAP data stream evaluated by OpenSCAP (`oscap`). DISA has no STIG for openSUSE, so this is the
                    community's general-purpose OS profile, and the console says so
Anything else is reported as "no STIG content for this system".

Applying: one rule, one approval. Each failed rule is its own finding with its own "Review & approve". There is no
"apply all", and STIG rules can never be put on automatic (server.py refuses them too).
  * Only rules on the allow-lists below can be applied. Their scripts touch things this module can record and put back.
    Everything else is "by hand", with the reason: it could lock you out, stop Docker/Tailscale/your sites, or not be undone.
  * The script comes from the bundled content on this machine, never from the console. The console names a rule, and the
    hash of the script you were shown must match the one about to run.
  * Before the script runs, /etc plus the kernel settings, services and permissions it names are recorded in a root-only
    folder. Afterwards the rule is checked again. If it still fails, or sshd/sudo reject the result, everything is put back.
  * Reverting restores only what that rule changed, and refuses if something else has changed those files since.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from . import fixes
from .fixes import Fix, FixError, sh, which
from .model import Finding, SuggestedAction
from .util import IS_LINUX, IS_MAC

CONTENT = Path(__file__).resolve().parent.parent / "rules" / "stig"
ETC = Path("/etc")
OS_RELEASE = Path("/etc/os-release")
SSG_RULE = "xccdf_org.ssgproject.content_rule_"
FIRST_DELAY = 180              # seconds after the agent starts, so a restart or login isn't slowed down
CACHE = "stig.json"
_LOCK = threading.RLock()      # the cache file: the background scan and an approved fix both write it
SCAN_NOW = threading.Event()   # set by the console's "Scan STIG now"
MAX_FILE = 5_000_000           # a bigger file in /etc is recorded by its metadata only (and can't be restored)
# rewritten by the system all the time; never caused by a rule
VOLATILE = re.compile(r"/(mtab|resolv\.conf|ld\.so\.cache|adjtime|\.pwd\.lock|utmpx?|wtmp)$|/cups/subscriptions\.conf")


# ----------------------------------------------------------------------------------------------- which content
def _os_release() -> dict[str, str]:
    try:
        return {k: v.strip().strip('"') for k, _, v in
                (ln.partition("=") for ln in OS_RELEASE.read_text().splitlines()) if v}
    except OSError:
        return {}


def system_name() -> str:
    if IS_MAC:
        return "macOS " + sh(["sw_vers", "-productVersion"], check=False).strip()
    r = _os_release()
    return r.get("PRETTY_NAME") or r.get("NAME") or "this system"


def profile() -> Optional[dict]:
    """The content that fits this machine exactly, or None. Close enough isn't: wrong checks mislead."""
    if IS_MAC and sh(["sw_vers", "-productVersion"], check=False).strip().split(".")[0] == "27":
        return {"id": "macos27", "label": "Apple macOS 27 STIG", "official": True,
                "source": "DISA rules, from the macOS Security Compliance Project 27.1"}
    r = _os_release() if IS_LINUX else {}
    if r.get("ID") == "opensuse-leap" and r.get("VERSION_ID", "").split(".")[0] == "16":
        return {"id": "opensuse16", "label": "openSUSE Leap 16 security profile", "official": False,
                "source": "SCAP Security Guide 0.1.83. DISA publishes no STIG for openSUSE Leap; this community profile is the closest"}
    return None


_RULES: dict[str, dict] = {}


def content(pid: str) -> dict:
    if pid not in _RULES:
        _RULES[pid] = json.loads((CONTENT / f"{pid}.json").read_text())
    return _RULES[pid]


# ----------------------------------------------------------------------------------------------- scanning
def _nice() -> list[str]:
    return [w for w, ok in (("nice", which("nice")),) if ok] + (["-n", "19"] if which("nice") else []) + \
           (["ionice", "-c3"] if IS_LINUX and which("ionice") else [])


MAC_PRELUDE = ('CURRENT_USER=$(/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow lastUserName 2>/dev/null)\n'
               'CURR_USER_UID=$(/usr/bin/id -u "$CURRENT_USER" 2>/dev/null)\nplb=/usr/libexec/PlistBuddy\n')


def _script(body: str, timeout: int) -> tuple[int, str, str]:
    """Run one bundled script. macOS content is written for zsh, the SCAP content for bash."""
    cmd = ["/bin/zsh", "--no-rcs", "-c", MAC_PRELUDE + body] if IS_MAC else ["/bin/bash", "--norc", "-c", body]
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.path.expanduser("~root") if os.geteuid() == 0 else str(Path.home()),
           "LC_ALL": "C" if IS_LINUX else "en_US.UTF-8"}
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         errors="replace", env=env, cwd="/", start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, 9)          # the script's children too, not just the shell
        p.communicate()
        raise FixError(f"timed out after {timeout}s")
    return p.returncode, out, err


def _check_mac(rule: dict) -> str:
    if not rule.get("check") or rule.get("expect") is None or rule["expect"].startswith("a list"):
        return "notchecked"
    try:
        _, out, _ = _script(rule["check"], 60)
    except (FixError, OSError):
        return "error"
    return "pass" if out.strip().lower() == rule["expect"].strip().lower() else "fail"


def _oscap(state: Path, pid: str, only: str | None) -> dict[str, str]:
    c = content(pid)
    if not which("oscap"):
        raise FixError("OpenSCAP isn't installed")
    with tempfile.TemporaryDirectory(dir=state, prefix="stig-scan-") as td:
        ds, res = Path(td) / "content.xml", Path(td) / "results.xml"
        raw = lzma.decompress((CONTENT / c["datastream"]).read_bytes())
        if hashlib.sha256(raw).hexdigest() != c["sha256"]:
            raise FixError("the bundled SCAP content doesn't match its recorded hash; reinstall Aegida")
        ds.write_bytes(raw)
        cmd = _nice() + ["oscap", "xccdf", "eval", "--profile", c["profile_id"], "--results", str(res)]
        if only:
            cmd += ["--rule", SSG_RULE + only]
        try:
            r = subprocess.run(cmd + [str(ds)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               text=True, errors="replace", timeout=300 if only else 7200, cwd="/")
        except subprocess.TimeoutExpired:
            raise FixError("OpenSCAP took too long and was stopped")
        if r.returncode not in (0, 2) or not res.exists():      # 2 = finished, some rules failed
            raise FixError(f"OpenSCAP failed ({r.returncode}): {r.stderr.strip()[-300:]}")
        out = {}
        for _, e in ET.iterparse(res):
            if e.tag.endswith("}rule-result"):
                v = next((x.text for x in e if x.tag.endswith("}result")), None)
                if v and v != "notselected":
                    out[e.get("idref", "").replace(SSG_RULE, "")] = v
                e.clear()
        return out


def evaluate(state: Path, pid: str, only: str | None = None) -> dict[str, str]:
    """{rule: pass | fail | notapplicable | notchecked | error | ...}. Read-only."""
    if pid == "macos27":
        rules = content(pid)["rules"]
        return {k: _check_mac(rules[k]) for k in ([only] if only else rules)}
    return _oscap(state, pid, only)


def load(state: Path) -> dict:
    try:
        return json.loads((state / CACHE).read_text())
    except (OSError, ValueError):
        return {}


def _save(state: Path, data: dict) -> None:
    tmp = state / (CACHE + ".tmp")
    tmp.write_text(json.dumps(data))
    os.chmod(tmp, 0o600)
    os.replace(tmp, state / CACHE)


def scan(state: Path) -> dict:
    """Full scan; keeps the previous results if this one can't run."""
    p = profile()
    if not p:
        return {}
    state.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    try:
        res, err = evaluate(state, p["id"]), None
    except (FixError, OSError, ET.ParseError) as e:
        res, err = None, str(e)
    with _LOCK:
        d = load(state)
        d = d if d.get("profile") == p["id"] else {}
        d.update({"profile": p["id"], "tried_at": time.time(), "error": err})
        if res is not None:
            d.update({"at": time.time(), "secs": round(time.time() - t0), "results": res})
        _save(state, d)
    return d


def recheck(state: Path, pid: str, rule: str) -> str:
    r = evaluate(state, pid, rule).get(rule, "error")
    with _LOCK:
        d = load(state)
        if d.get("profile") == pid and "results" in d:
            d["results"][rule] = r
            _save(state, d)
    return r


def hours(cfg: dict) -> float:
    """How often to scan: 24 h unless agent.json says otherwise; 0 or false turns it off."""
    v = cfg.get("stig_hours", 24)
    return float(v) if isinstance(v, (int, float)) and v > 0 else 0.0


def run_forever(state: Path, cfg: dict, done) -> None:
    """Background thread: a scan every `stig_hours`, or when the console asks. done() makes the agent send a report."""
    started = time.time()
    while True:
        asked = SCAN_NOW.wait(timeout=30)
        try:
            d, every = load(state), hours(cfg) * 3600
            due = every and time.time() - started > FIRST_DELAY and time.time() - (d.get("tried_at") or 0) >= every
            # OpenSCAP was missing at the last try: start as soon as it's there, without waiting a day
            due = due or bool(every and "isn't installed" in str(d.get("error")) and which("oscap"))
            if (asked or due) and profile():
                SCAN_NOW.clear()
                d = scan(state)
                print(f"stig: {d.get('error') or str(len(d.get('results') or {})) + ' rules checked'}", flush=True)
                done()
            SCAN_NOW.clear()
        except Exception as e:  # compliance scanning must never take the agent down
            SCAN_NOW.clear()
            print(f"stig: {type(e).__name__}: {e}", flush=True)
            time.sleep(600)


# ----------------------------------------------------------------------------------------------- what may be applied
# A rule is applicable only if it matches here AND its script passes the SCRIPT_NO test. Everything else is by hand.
LINUX_OK = re.compile(
    r"sysctl_(fs|kernel|net)_\w+|sshd_(disable|do_not|enable|print|rekey|set|x11)_\w+|disable_host_auth|ssh_client_rekey_limit|"
    r"accounts_password_pam_(dcredit|dictcheck|difok|enforce_root|lcredit|maxclassrepeat|maxrepeat|minclass|minlen|ocredit|ucredit)|"
    r"accounts_(maximum|minimum)_age_login_defs|accounts_have_homedir_login_defs|accounts_tmout|accounts_umask_etc_\w+|"
    r"set_password_hashing_(algorithm|min_rounds)_logindefs|banner_etc_issue|logind_session_timeout|"
    r"disable_ctrlaltdel_(burstaction|reboot)|coredump_disable_\w+|sudo_\w+|audit_rules_\w+|"
    r"service_(debug-shell|autofs|kdump|systemd-coredump)_disabled|service_(auditd|chronyd|sshd|rsyslog|systemd-journald)_enabled|"
    r"(file|directory)_(owner|groupowner|permissions)_((backup_)?etc_\w+|cron\w*|sshd\w*|var_log(_messages)?)|"
    r"chronyd_or_ntpd_set_maxpoll|rsyslog_(nolisten|remote_access_monitoring)")
MAC_OK = re.compile(
    r"audit_(auditd_enabled|configure_capacity_notify|control_(group|mode|owner)_configure|files_(group|mode|owner)_configure|"
    r"flags_\w+|folder_(group|owner)_configure|folders_mode_configure|retention_configure|settings_failure_notify)|"
    r"auth_ssh_password_authentication_disable|os_sshd_(?!fips)\w+|os_policy_banner_ssh_\w+|os_home_folders_secure|"
    r"os_(httpd|nfsd|tftpd|uucp)_disable|os_sudo_(log_enforce|timeout_configure)|os_sudoers_timestamp_type_configure|"
    r"os_(asl_log|newsyslog)_files_\w+|os_install_log_retention_configure|os_apple_intelligence_pcc_disable|"
    r"system_settings_(smbd|screen_sharing)_disable")
SCRIPT_NO = re.compile(r"/etc/pam\.d|pam-config|authselect|\b(zypper|dnf|yum)\b|rpm -e|\bdracut\b|grub2|firewall-cmd|dconf|"
                       r"\b(usermod|userdel|chage|semanage|mount|umount)\b|find\s+/\s|/etc/fstab")
# rule -> why it is never applied from here
BY_HAND = [
    (r"sysctl_net_ipv[46]_(conf_\w+_forwarding|ip_forward)|sysctl_net_ipv6_conf_all_forwarding",
     "Docker, Tailscale and VPNs need this machine to forward traffic. Turning it off cuts containers off the network."),
    (r"sysctl_net_ipv4_conf_\w+_rp_filter", "Strict mode drops Tailscale and some Docker traffic."),
    (r"sysctl_net_ipv6_conf_\w+_accept_ra", "Most home networks hand out IPv6 this way; turning it off can drop IPv6."),
    (r"audit_rules_immutable", "Locks the audit settings until a restart, so nothing after it could be applied or undone."),
    (r"package_\w[\w-]*_installed|install_\w+", "Needs new software. Install it with zypper if you want it, then scan again."),
    (r"package_\w[\w-]*_removed", "Removes software, which Aegida can't put back exactly as it was."),
    (r"mount_option_\w+|partition_for_\w+|encrypt_partitions", "Changes disks or mounts. A mistake can stop the machine from starting."),
    (r"grub2_\w+|\w*fips\w*|\w*crypto_policy\w*", "Changes how the system starts or which encryption everything uses."),
    (r"\w*(smartcard|pcsc|opensc|sssd|certmap|piv)\w*", "For organizations that sign in with smart cards. Without one, it locks you out."),
    (r"\w*(firewalld|firewall_enable)\w*", "Use Aegida's own firewall fix under Vulnerabilities: it keeps the ports you use open."),
    (r"(?!auth_ssh)\w*(faillock|systemauth|passwordauth|system_auth|password_auth|pam_wheel)\w*|no_empty_passwords",
     "Edits the sign-in rules (PAM). A mistake there can lock every account out."),
    (r"\w*(usbguard|fapolicy)\w*", "Blocks USB devices or programs that aren't on a list, which has to be written first."),
    (r"networkmanager_dns_mode", "Changes who controls DNS, which Pi-hole and Tailscale rely on."),
    (r"os_root_disable|os_password_hint_remove", "Changes account records, which Aegida can't put back exactly."),
    (r"auth_pam_\w+", "Makes sign-in, su or sudo expect a smart card. Without one, it can lock you out."),
    (r"os_ssh_\w+", "Rewrites every user's own ~/.ssh/config."),
    (r"os_sshd_fips_compliant", "Stops Ed25519 keys and many clients from signing in over SSH."),
    (r"os_sip_enable|os_authenticated_root_enable", "Can only be changed from Recovery."),
    (r"system_settings_softwareupdate_current", "Use Aegida's own update fix under Vulnerabilities."),
    (r"system_settings_gatekeeper\w*", "Use Aegida's own Gatekeeper fix under Vulnerabilities."),
]
# rule -> (risk, what may break). First match wins.
MAY_BREAK = [
    (r"sshd_disable_root_login|os_sshd_permit_root_login_configure", "medium", "Signing in over SSH directly as root stops working. Anything that connects as root, such as backups, needs another account."),
    (r"auth_ssh_password_authentication_disable", "high", "SSH into this Mac works only with a key. Test a new SSH login before you close an open one."),
    (r"sshd_disable_x11\w*|sshd_x11\w*", "low", "Graphical programs shown over SSH (ssh -X) stop working."),
    (r"(sshd_set|os_sshd)_\w*(idle|keepalive|client_alive|timeout)\w*", "medium", "Idle or unused SSH connections, including long-lived tunnels, get closed."),
    (r"sshd_\w+|os_sshd_\w+|disable_host_auth", "medium", "Changes the SSH server. Test a new SSH login before you close an open one."),
    (r"sudo_remove_(nopasswd|no_authenticate)|sudo_\w*|os_sudo\w*", "high", "sudo asks for a password more often. Scripts and scheduled jobs that use sudo without one stop working."),
    (r"accounts_tmout", "medium", "Shells left idle for 15 minutes close, including ones inside tmux."),
    (r"logind_session_timeout", "medium", "Sign-in sessions left idle get closed, with whatever runs in them."),
    (r"accounts_umask\w*", "medium", "New files are private to their owner. Programs that share files between accounts may lose access to new ones."),
    (r"accounts_maximum_age_login_defs", "low", "Passwords of accounts made from now on expire."),
    (r"audit_rules_\w+|service_auditd_enabled|audit_\w+", "low", "More is written to the audit log, which uses disk space and a little CPU."),
    (r"sysctl_kernel_(unprivileged_bpf_disabled|kexec_load_disabled)", "low", "The running kernel keeps this until the next restart, even after a revert."),
    (r"sysctl_kernel_(yama_ptrace_scope|perf_event_paranoid)|coredump\w*|service_systemd-coredump_disabled|sysctl_kernel_core_pattern", "low", "Debugging and crash dumps of programs are limited."),
    (r"sysctl_net_\w+", "medium", "Changes network behaviour. Check your sites, containers and Tailscale afterwards."),
    (r"service_autofs_disabled", "medium", "Network folders that mount themselves on first use stop doing so."),
    (r"file_permissions_cron\w*|file_permissions_etc_\w+", "low", "Programs running as ordinary users may no longer read these files."),
    (r"\w*var_log\w*|os_(asl_log|newsyslog)\w*", "low", "Tools that read these logs without admin rights may lose access."),
    (r"os_home_folders_secure", "medium", "Other accounts on this Mac can no longer look into each home folder, including web sites served from one."),
    (r"system_settings_smbd_disable", "medium", "Other computers can't open this Mac's shared folders."),
    (r"system_settings_screen_sharing_disable", "medium", "You can't control this Mac's screen from another device."),
    (r"os_httpd_disable", "medium", "Stops the web server built into macOS. Sites served another way aren't affected."),
    (r"os_apple_intelligence_pcc_disable", "high", "Apple Intelligence features that use Apple's servers stop working."),
    (r"(banner_etc_issue|os_policy_banner|sshd_enable_warning_banner)\w*", "low", "People who sign in see the US Government warning text."),
]


def by_hand(pid: str, rid: str, rule: dict) -> Optional[str]:
    """Why Aegida won't apply this rule itself, or None if you can approve it."""
    for rx, why in BY_HAND:
        if re.fullmatch(rx, rid):
            return why
    fix = rule.get("fix")
    if not fix:
        return ("Only a configuration profile can set this, and macOS lets only you (or a device-management service) install one."
                if rule.get("profile") else "The published content has no script for this one.")
    if not (MAC_OK if pid == "macos27" else LINUX_OK).fullmatch(rid) or SCRIPT_NO.search(_no_comments(fix)):
        return "Aegida can't record and undo everything this rule's script changes."
    if rid in ("auth_ssh_password_authentication_disable", "sshd_disable_root_login", "os_sshd_permit_root_login_configure") and \
            not fixes._key_holders()[0]:
        return "No ordinary account here has an SSH key, so this could lock you out of SSH. Add a key (ssh-copy-id), then scan again."
    return None


def _no_comments(script: str) -> str:
    return "\n".join(ln for ln in script.splitlines() if not ln.lstrip().startswith("#"))


def may_break(rid: str) -> tuple[str, str]:
    return next(((risk, why) for rx, risk, why in MAY_BREAK if re.fullmatch(rx, rid)), ("low", "Nothing you use should notice."))


def _steps(rid: str, script: str) -> list[str]:
    code = _no_comments(script)
    keys, units = _sysctl_keys(code), _units(code)
    files = sorted(p for p in {m.rstrip("/.*") for m in re.findall(r"(?<![\w./])/(?:etc|var/log|var/audit)/[\w./@*-]+", code.replace("\\/", "/"))}
                   if p.count("/") > 1)
    out = [f"Kernel setting {k}: {fixes._sysctl_read(k)} -> {v}" for k, v in keys.items()]
    out += [f"Service {u}" for u in units] + [f"System service {x}" for x in _labels(code)]
    if rid == "os_home_folders_secure":
        out.append("Folders directly in /Users")
    if files:
        out.append("Files and folders it may edit: " + ", ".join(files[:12]) + (" …" if len(files) > 12 else ""))
    return out + ["Check the rule again. If it still fails, put everything back"]


# ----------------------------------------------------------------------------------------------- recording and undoing
def _sysctl_keys(script: str) -> dict[str, str]:
    return dict(re.findall(r"sysctl -q -n -w ([\w.]+)=\"?([^\"\n]*)\"?", script))


def _units(script: str) -> list[str]:
    return sorted(set(re.findall(r"['\"]([\w@.-]+\.(?:service|socket|timer))['\"]", script)))


def _labels(script: str) -> list[str]:
    return sorted(set(re.findall(r"launchctl (?:disable|enable) system/([\w.-]+)", script)))


def _mode_roots(rid: str) -> list[tuple[Path, int]]:
    """Places outside /etc where an allowed script changes permissions only: (folder, depth)."""
    if IS_MAC:
        return [(Path("/var/audit"), 2), (Path("/var/log"), 3)] + ([(Path("/Users"), 1)] if rid == "os_home_folders_secure" else [])
    return [(Path("/var/log"), 4)]


def _meta(st: os.stat_result) -> list:
    return [stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid]


def _walk(root: Path, depth: int | None = None):
    base = os.path.realpath(root)
    for d, dirs, names in os.walk(base):
        if depth is not None and d[len(base):].count("/") >= depth - 1:
            todo, dirs[:] = dirs + names, []
        else:
            todo = dirs + names
        for n in todo:
            yield os.path.join(d, n)
    yield base


def _snapshot(save_to: Path | None) -> dict[str, dict]:
    """Every entry in /etc. With save_to, file contents are copied there first (root-only)."""
    out: dict[str, dict] = {}
    for p in _walk(ETC):
        if VOLATILE.search(p):
            continue
        try:
            st = os.lstat(p)
            e = {"m": _meta(st)}
            if stat.S_ISLNK(st.st_mode):
                e["link"] = os.readlink(p)
            elif stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE:
                raw = Path(p).read_bytes()
                e["sha"] = hashlib.sha256(raw).hexdigest()
                if save_to is not None and not (save_to / e["sha"]).exists():
                    fd = os.open(save_to / e["sha"], os.O_WRONLY | os.O_CREAT, 0o600)
                    with os.fdopen(fd, "wb") as f:
                        f.write(raw)
            elif stat.S_ISREG(st.st_mode):
                e["big"] = [st.st_size, st.st_mtime_ns]
            elif stat.S_ISDIR(st.st_mode):
                e["dir"] = 1
            out[p] = e
        except FileNotFoundError:
            continue
    return out


def _modes(rid: str) -> dict[str, list]:
    out = {}
    for root, depth in _mode_roots(rid):
        for p in _walk(root, depth) if root.is_dir() else ():
            try:
                st = os.lstat(p)
                if not stat.S_ISLNK(st.st_mode):
                    out[p] = _meta(st) + [st.st_ino]
            except FileNotFoundError:
                continue
    return out


def _unit_state(u: str) -> Optional[list[str]]:
    en = (sh(["systemctl", "is-enabled", u], check=False).strip().splitlines() or [""])[0]
    if not en or "not-found" in en or "No such file" in en or "Failed" in en:
        return None
    return [en, (sh(["systemctl", "is-active", u], check=False).strip().splitlines() or [""])[0]]


def _label_state(x: str) -> list:
    m = re.search(rf'"{re.escape(x)}" => (\w+)', sh(["launchctl", "print-disabled", "system"], check=False))
    return [m.group(1) if m else None, "state = " in sh(["launchctl", "print", f"system/{x}"], check=False)]


def _write_back(path: str, e: dict, store: Path) -> None:
    p = Path(path)
    if "dir" in e:
        p.mkdir(exist_ok=True)
    elif "link" in e:
        if p.is_symlink() or p.exists():
            p.unlink()
        os.symlink(e["link"], p)
        return
    elif "sha" in e:
        cur = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else None
        if cur != e["sha"]:
            if p.is_symlink():
                p.unlink()
            raw = (store / e["sha"]).read_bytes()
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # in place: keeps the SELinux label
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
    os.chown(p, e["m"][1], e["m"][2])
    os.chmod(p, e["m"][0])


def _sane(paths: list[str]) -> None:
    """A broken sshd or sudo config must never be left behind."""
    if any("/ssh/sshd" in p for p in paths) and which("sshd"):
        sh(["sshd", "-t"])
    if any("/sudoers" in p for p in paths) and which("visudo"):
        sh(["visudo", "-c"])


def _reload(paths: list[str]) -> None:
    if not IS_LINUX or not which("systemctl"):
        return
    if any("/ssh/sshd" in p for p in paths):
        try:
            fixes._reload_sshd()
        except FixError:
            pass                       # sshd isn't running: the new settings apply when it starts
    if any("/systemd/" in p for p in paths):
        sh(["systemctl", "daemon-reload"], check=False)
    if any("/audit/" in p for p in paths) and which("augenrules"):
        sh(["augenrules", "--load"], check=False)


class StigFix(Fix):
    platform = "any"
    reversible = True

    def __init__(self, pid: str, rid: str, rule: dict, state: Path):
        self.pid, self.rid, self.rule, self.state = pid, rid, rule, state
        self.id, self.title = f"stig:{rid}", title_of(rid, rule)
        self.risk = may_break(rid)[0]

    def applicable(self) -> bool:
        p = profile()
        return bool(p and p["id"] == self.pid)

    def describe(self) -> Optional[dict]:
        """What the approval dialog shows. No re-check: used for the findings of a scan that just ran."""
        if by_hand(self.pid, self.rid, self.rule):
            return None
        s = self.rule["fix"]
        return {"params": {"rule": self.rid, "script_sha256": hashlib.sha256(s.encode()).hexdigest()},
                "steps": _steps(self.rid, s),
                "notes": ["May break: " + may_break(self.rid)[1],
                          "To undo: Fixes tab > Revert. It puts back the settings saved just before the change."],
                "script": s}

    def plan(self) -> Optional[dict]:
        why = by_hand(self.pid, self.rid, self.rule)
        if why:
            raise FixError(f"Aegida doesn't apply this rule: {why}")
        return self.describe() if recheck(self.state, self.pid, self.rid) == "fail" else None

    def _store(self, rec: dict) -> Path:
        return self.state / "stig-undo" / rec["rid"]

    def apply(self, params: dict, rec: dict) -> None:
        code = self.rule["fix"]
        plain = _no_comments(code)
        _sane([p for p in ("/etc/ssh/sshd_config", "/etc/sudoers") if p in plain])   # broken already? don't add to it
        store = self._store(rec)
        store.mkdir(parents=True, mode=0o700)
        os.chmod(store.parent, 0o700)
        before, modes = _snapshot(store), _modes(self.rid)
        units = {u: s for u in (_units(plain) if IS_LINUX else []) if (s := _unit_state(u))}
        labels = {x: _label_state(x) for x in (_labels(plain) if IS_MAC else [])}
        keys = {k: fixes._sysctl_read(k) for k in _sysctl_keys(plain)}
        err = None
        try:
            _, _, stderr = _script(code, 300)
        except (FixError, OSError) as e:
            err, stderr = str(e), ""
        # record what really changed, even after a failure, so the caller can put it back
        after, modes2 = _snapshot(None), _modes(self.rid)
        files = {p: {"was": before.get(p), "now": after.get(p)} for p in sorted(set(before) | set(after))
                 if before.get(p) != after.get(p)}
        rec["before"] = {
            "files": files, "units": units, "services": labels, "kernel": {k: v for k, v in keys.items() if v is not None},
            # same file (inode), different permissions: a log that rotated meanwhile isn't ours to change back
            "modes": {p: {"was": m, "now": modes2[p]} for p, m in modes.items() if p in modes2 and p not in files
                      and modes2[p][3] == m[3] and modes2[p] != m}}
        keep = {f["was"]["sha"] for f in files.values() if f["was"] and "sha" in f["was"]}
        for f in store.iterdir():
            if f.name not in keep:
                f.unlink()
        if err:
            raise FixError(err)
        _sane(list(files))
        _reload(list(files))
        got = recheck(self.state, self.pid, self.rid)
        if got != "pass":
            hint = ([ln for ln in stderr.strip().splitlines() if "grep: " not in ln] or [""])[-1][:200]
            raise FixError(f"the rule still doesn't pass after its script ran (result: {got}{'; ' + hint if hint else ''}). "
                           "Often another rule, or a missing package, has to be fixed first")

    def revert(self, rec: dict) -> None:
        b, store = rec.get("before") or {}, self._store(rec)
        now = _snapshot(None)
        moved = [p for p, f in (b.get("files") or {}).items() if now.get(p) != f["now"] and now.get(p) != f["was"]]
        if moved:
            raise FixError("changed again since this fix: " + ", ".join(moved[:5]) +
                           ". Revert newer fixes that touched the same files first, or edit them by hand")
        lost = [p for p, f in (b.get("files") or {}).items() if f["was"] and
                ("big" in f["was"] or ("sha" in f["was"] and not (store / f["was"]["sha"]).exists()))]
        if lost:
            raise FixError("no saved copy of " + ", ".join(lost[:5]))
        files = b.get("files") or {}
        for p in sorted(files):                                  # parents first
            if files[p]["was"]:
                _write_back(p, files[p]["was"], store)
        for p in sorted((p for p in files if not files[p]["was"]), reverse=True):      # children first
            if os.path.isdir(p) and not os.path.islink(p):
                try:
                    os.rmdir(p)
                except OSError:
                    pass                                         # something else put a file in it: leave it
            elif os.path.lexists(p):
                os.unlink(p)
        for p, m in (b.get("modes") or {}).items():
            try:
                if _meta(os.lstat(p)) == m["now"][:3]:
                    os.chown(p, m["was"][1], m["was"][2])
                    os.chmod(p, m["was"][0])
            except FileNotFoundError:
                continue
        for k, v in (b.get("kernel") or {}).items():
            sh(["sysctl", "-q", "-w", f"{k}={v}"], check=False)
        try:
            _sane(list(files))
            _reload(list(files))
        except FixError:
            pass          # the files are back as they were; if sshd disliked them then too, leave it running as it is
        for u, (en, act) in (b.get("units") or {}).items():
            if not en.startswith("masked"):
                sh(["systemctl", "unmask", u], check=False)
            if en in ("enabled", "disabled"):
                sh(["systemctl", "enable" if en == "enabled" else "disable", u], check=False)
            if act in ("active", "inactive"):
                sh(["systemctl", "start" if act == "active" else "stop", u], check=False)
        for x, (flag, loaded) in (b.get("services") or {}).items():
            sh(["launchctl", "disable" if flag == "disabled" else "enable", f"system/{x}"], check=False)
            if not loaded:
                sh(["launchctl", "bootout", f"system/{x}"], check=False)
            elif not _label_state(x)[1]:
                plist = next((d for d in Path("/System/Library/LaunchDaemons").glob("*.plist") if d.stem == x), None)
                if plist:
                    sh(["launchctl", "bootstrap", "system", str(plist)], check=False)
        shutil.rmtree(store, ignore_errors=True)
        with _LOCK:                    # show it as failing again right away
            d = load(self.state)
            if d.get("profile") == self.pid and "results" in d:
                d["results"][self.rid] = "fail"
                _save(self.state, d)


def fix_for(rid: str, state: Path) -> Optional[StigFix]:
    p = profile()
    rule = content(p["id"])["rules"].get(rid) if p else None
    return StigFix(p["id"], rid, rule, state) if rule else None


# ----------------------------------------------------------------------------------------------- reporting
def title_of(rid: str, rule: dict) -> str:
    return f"{rule['ref']}: {rule['title']}" if rule.get("ref") else rule["title"]


def status(state: Path, cfg: dict) -> dict:
    p = profile()
    if not p:
        return {"system": system_name(), "supported": False}
    d = load(state)
    res = d.get("results") or {}
    rules = content(p["id"])["rules"]
    n: dict[str, int] = {}
    for v in res.values():
        n[v] = n.get(v, 0) + 1
    out = {"system": system_name(), "supported": True, "label": p["label"], "official": p["official"], "source": p["source"],
           "every_hours": hours(cfg), "at": d.get("at"), "secs": d.get("secs"), "error": d.get("error"), "counts": n,
           "unchecked": [{"id": r, "title": title_of(r, rules[r]), "result": v} for r, v in sorted(res.items())
                         if v in ("notchecked", "error", "unknown") and r in rules]}
    if p["id"] == "opensuse16" and not which("oscap"):
        out["install"] = "sudo zypper install openscap-utils"
    return out


def collect(state: Path | None) -> list[Finding]:
    """Findings from the last STIG scan (the scan itself runs in the background or from `aegida-agent stig scan`)."""
    p = profile()
    if not p or state is None:
        return []
    d = load(state)
    rules = content(p["id"])["rules"]
    out = []
    for rid, res in (d.get("results") or {}).items():
        rule = rules.get(rid)
        if res != "fail" or not rule:
            continue
        fx = StigFix(p["id"], rid, rule, state)
        why_not, plan = by_hand(p["id"], rid, rule), fx.describe()
        ev = {"rule": rid, "stig_id": rule.get("ref") or None, "profile": p["label"], "official_stig": p["official"],
              "about": rule.get("what") or rule.get("why"), "why": rule.get("why") if rule.get("what") else None,
              "checked_at": d.get("at")}
        if plan:
            ev.update({"fix_id": fx.id, "fix_plan": plan, "reversible": True, "risk": fx.risk})
        else:
            ev["by_hand"] = why_not
        sev = rule["severity"] if rule["severity"] in ("low", "medium", "high") else "low"
        out.append(Finding("stig", rid, fx.title, sev, "confirmed", {k: v for k, v in ev.items() if v is not None},
                           action=SuggestedAction("apply_fix", target=fx.id, extra={
                               "params": plan["params"], "reversible": True, "risk": fx.risk}) if plan else None))
    return out
