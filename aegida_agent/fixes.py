"""Vulnerability fix catalog.

Security model
--------------
* The console can only ask for a fix BY ID from this catalog. It never sends commands.
* Every fix computes its own plan from the live system (`plan()`). The plan is shown to
  you before approval, and recomputed right before applying. If the fresh plan differs
  from what you approved, the agent refuses ("state changed since approval").
* Each apply records what it changed ("before" state) so `revert()` can undo it.
  Fixes that can't be undone (installing updates) say so up front.
* A failed apply triggers revert of whatever was already changed.

Each plan is a dict:
  {"params": {...},          # what will be changed - compared at apply time
   "steps":  ["..."],        # human-readable, shown in the GUI approve dialog
   "notes":  ["..."]}        # cautions (lockout risk, restart needed, ...)
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Optional

from .util import IS_LINUX, IS_MAC, home_dirs


class FixError(Exception):
    pass


# --------------------------------------------------------------------------- runner
def _real_sh(cmd: list[str], timeout: int = 120, check: bool = True, env: dict | None = None) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                           env={**os.environ, **(env or {})})
    except FileNotFoundError:
        raise FixError(f"command not found: {cmd[0]}")
    except subprocess.TimeoutExpired:
        raise FixError(f"timed out after {timeout}s: {' '.join(cmd)}")
    if check and r.returncode != 0:
        raise FixError(f"`{' '.join(cmd)}` failed ({r.returncode}): {(r.stderr or r.stdout).strip()[:400]}")
    return r.stdout + (r.stderr if not check else "")


# tests swap this out for a fake
SH: Callable[..., str] = _real_sh


def sh(cmd: list[str], **kw) -> str:
    return SH(cmd, **kw)


def which(name: str) -> bool:
    return shutil.which(name) is not None


# --------------------------------------------------------------------------- base
class Fix:
    id = ""
    title = ""
    platform = ""          # "mac" | "linux"
    reversible = True
    risk = "low"           # low | medium | high  (chance of breaking something you use)
    severity = "medium"    # severity of the vulnerability it fixes
    mitre: list[str] = []

    def applicable(self) -> bool:
        return (self.platform == "mac" and IS_MAC) or (self.platform == "linux" and IS_LINUX)

    def plan(self) -> Optional[dict]:
        """None = nothing to fix (or not applicable)."""
        raise NotImplementedError

    def params_match(self, approved: dict, fresh: dict) -> bool:
        return approved == fresh

    def apply(self, params: dict, rec: dict) -> None:
        raise NotImplementedError

    def revert(self, rec: dict) -> None:
        raise FixError("this fix can't be reverted automatically")


FIXES: dict[str, Fix] = {}


def get(fix_id: str, state_dir: Path | None = None) -> Optional[Fix]:
    """A fix by id. STIG rules ("stig:<rule>") come from the bundled STIG content instead of this catalog."""
    if str(fix_id).startswith("stig:") and state_dir is not None:
        from . import stig
        return stig.fix_for(fix_id[5:], state_dir)
    return FIXES.get(fix_id)


def register(cls):
    FIXES[cls.id] = cls()
    return cls


# =========================================================================== macOS
SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


@register
class MacFirewall(Fix):
    id, title, platform, severity, risk = ("mac_firewall_on", "Turn on the macOS firewall", "mac", "high", "low")
    mitre = ["T1133"]

    def plan(self):
        if not self.applicable() or "disabled" not in sh([SOCKETFILTERFW, "--getglobalstate"], check=False).lower():
            return None
        return {"params": {"state": "on"},
                "steps": ["Run: socketfilterfw --setglobalstate on"],
                "notes": ["Apps that accept incoming connections will ask once for permission."]}

    def apply(self, params, rec):
        rec["before"] = {"state": "off"}
        sh([SOCKETFILTERFW, "--setglobalstate", "on"])

    def revert(self, rec):
        sh([SOCKETFILTERFW, "--setglobalstate", "off"])


@register
class MacStealth(Fix):
    id, title, platform, severity, risk = ("mac_stealth_on", "Turn on firewall stealth mode", "mac", "low", "low")

    def plan(self):
        if not self.applicable():
            return None
        out = sh([SOCKETFILTERFW, "--getstealthmode"], check=False).lower()
        if "off" not in out and "disabled" not in out:
            return None
        return {"params": {"stealth": "on"},
                "steps": ["Run: socketfilterfw --setstealthmode on"],
                "notes": ["The Mac stops answering pings and probes to closed ports."]}

    def apply(self, params, rec):
        rec["before"] = {"stealth": "off"}
        sh([SOCKETFILTERFW, "--setstealthmode", "on"])

    def revert(self, rec):
        sh([SOCKETFILTERFW, "--setstealthmode", "off"])


@register
class MacGatekeeper(Fix):
    id, title, platform, severity, risk = ("mac_gatekeeper_on", "Re-enable Gatekeeper", "mac", "high", "low")
    mitre = ["T1553.001"]

    def plan(self):
        if not self.applicable() or "disabled" not in sh(["spctl", "--status"], check=False):
            return None
        return {"params": {"gatekeeper": "on"},
                "steps": ["Run: spctl --master-enable"],
                "notes": ["Unsigned apps will need right-click > Open (or approval in Privacy & Security)."]}

    def apply(self, params, rec):
        rec["before"] = {"gatekeeper": "off"}
        sh(["spctl", "--master-enable"])

    def revert(self, rec):
        # [VERIFY] newer macOS may require confirming this in System Settings
        sh(["spctl", "--master-disable"])


SU_PLIST = "/Library/Preferences/com.apple.SoftwareUpdate"
SU_KEYS = ("AutomaticCheckEnabled", "AutomaticDownload", "CriticalUpdateInstall", "ConfigDataInstall")


def _mac_default(domain: str, key: str) -> Optional[str]:
    out = sh(["defaults", "read", domain, key], check=False).strip()
    return None if (not out or "does not exist" in out) else out


@register
class MacAutoUpdates(Fix):
    id, title, platform, severity, risk = ("mac_auto_updates_on", "Turn on automatic security updates",
                                           "mac", "medium", "low")

    def plan(self):
        if not self.applicable():
            return None
        off = [k for k in SU_KEYS if _mac_default(SU_PLIST, k) != "1"]
        if not off:
            return None
        return {"params": {"keys": off},
                "steps": [f"Set {k} = true in {SU_PLIST}" for k in off],
                "notes": ["Turns on checking, downloading, and security responses / system data files. "
                          "Full macOS upgrades still wait for you."]}

    def apply(self, params, rec):
        rec["before"] = {k: _mac_default(SU_PLIST, k) for k in params["keys"]}
        for k in params["keys"]:
            sh(["defaults", "write", SU_PLIST, k, "-bool", "true"])

    def revert(self, rec):
        for k, v in rec.get("before", {}).items():
            if v is None:
                sh(["defaults", "delete", SU_PLIST, k], check=False)
            else:
                sh(["defaults", "write", SU_PLIST, k, "-bool", "true" if v == "1" else "false"])


@register
class MacGuest(Fix):
    id, title, platform, severity, risk = ("mac_guest_off", "Disable the guest account", "mac", "low", "low")
    PL = "/Library/Preferences/com.apple.loginwindow"

    def plan(self):
        if not self.applicable() or _mac_default(self.PL, "GuestEnabled") != "1":
            return None
        return {"params": {"guest": "off"}, "steps": [f"Set GuestEnabled = false in {self.PL}"], "notes": []}

    def apply(self, params, rec):
        rec["before"] = {"guest": "on"}
        sh(["defaults", "write", self.PL, "GuestEnabled", "-bool", "false"])

    def revert(self, rec):
        sh(["defaults", "write", self.PL, "GuestEnabled", "-bool", "true"])


def _mac_remote_login_on() -> bool:
    out = sh(["systemsetup", "-getremotelogin"], check=False)
    if "Remote Login:" in out:
        return "On" in out
    # systemsetup needs Full Disk Access on newer macOS; fall back to launchd state
    return "state = running" in sh(["launchctl", "print", "system/com.openssh.sshd"], check=False)


@register
class MacRemoteLogin(Fix):
    id, title, platform, severity, risk = ("mac_remote_login_off", "Turn off Remote Login (SSH into this Mac)",
                                           "mac", "medium", "medium")
    mitre = ["T1021.004"]

    def plan(self):
        if not self.applicable() or not _mac_remote_login_on():
            return None
        return {"params": {"remote_login": "off"},
                "steps": ["Run: systemsetup -f -setremotelogin off"],
                "notes": ["Only affects SSH *into* this Mac. SSH *from* this Mac to your server keeps working.",
                          "Skip this if you SSH into the MacBook from another machine."]}

    def apply(self, params, rec):
        rec["before"] = {"remote_login": "on"}
        try:
            sh(["systemsetup", "-f", "-setremotelogin", "off"])
        except FixError:
            sh(["launchctl", "disable", "system/com.openssh.sshd"])
            sh(["launchctl", "bootout", "system/com.openssh.sshd"], check=False)

    def revert(self, rec):
        try:
            sh(["systemsetup", "-f", "-setremotelogin", "on"])
        except FixError:
            sh(["launchctl", "enable", "system/com.openssh.sshd"])
            sh(["launchctl", "bootstrap", "system", "/System/Library/LaunchDaemons/ssh.plist"], check=False)


@register
class MacInstallUpdates(Fix):
    id, title, platform, severity, risk = ("mac_install_updates", "Install pending macOS security updates",
                                           "mac", "high", "medium")
    reversible = False

    def plan(self):
        if not self.applicable():
            return None
        out = sh(["softwareupdate", "-l"], timeout=180, check=False)
        labels = re.findall(r"^\s*\* Label:\s*(.+?)\s*$", out, re.M)
        if not labels:
            return None
        restart = "restart" in out.lower()
        return {"params": {"labels": labels},
                "steps": [f"Install: {l}" for l in labels],
                "notes": (["Some of these need a restart. Aegida will NOT restart the Mac; do it when convenient."]
                          if restart else []) + ["Updates can't be uninstalled. This is not reversible."]}

    def params_match(self, approved, fresh):
        return set(approved["labels"]) <= set(fresh["labels"])   # newer extra updates are fine

    def apply(self, params, rec):
        rec["before"] = {}
        out = sh(["softwareupdate", "-i", *params["labels"]], timeout=7200)
        rec["output_tail"] = out[-1500:]


# =========================================================================== Linux
def _pkg_mgr() -> Optional[str]:
    for m in ("zypper", "dnf", "apt-get"):
        if which(m):
            return m
    return None


@register
class LinuxSecurityUpdates(Fix):
    id, title, platform, severity, risk = ("linux_security_updates", "Install pending security updates",
                                           "linux", "high", "medium")
    reversible = False

    def plan(self):
        if not self.applicable():
            return None
        mgr = _pkg_mgr()
        n = 0
        if mgr == "zypper":
            sh(["zypper", "--non-interactive", "--quiet", "refresh"], timeout=300, check=False)
            out = sh(["zypper", "--non-interactive", "list-patches", "--category", "security"], timeout=300,
                     check=False)
            n = len(re.findall(r"\|\s*security\s*\|.*\|\s*needed\s*\|", out))
        elif mgr == "dnf":
            out = sh(["dnf", "-q", "updateinfo", "list", "--security"], timeout=300, check=False)
            n = len([l for l in out.splitlines() if l.strip() and not l.startswith(("Last metadata", "Updating"))])
        elif mgr == "apt-get":
            sh(["apt-get", "update", "-qq"], timeout=300, check=False)
            out = sh(["apt-get", "-s", "upgrade"], timeout=300, check=False)
            n = len([l for l in out.splitlines() if l.startswith("Inst ") and "security" in l.lower()])
        if not n:
            return None
        cmd = {"zypper": "zypper --non-interactive patch --category security",
               "dnf": "dnf -y upgrade --security",
               "apt-get": "apt-get -y upgrade (installs all pending upgrades, not only security)"}[mgr]
        notes = ["Package updates can't be uninstalled by Aegida. This is not reversible."]
        if mgr == "zypper" and which("snapper"):
            notes.append("snapper is installed: zypper normally takes a before/after snapshot you can roll back "
                         "with `snapper rollback` [VERIFY: check `snapper list` after]")
        notes.append("If the kernel or a core library updates, the agent will report that a reboot is needed. "
                     "Aegida never reboots the server.")
        return {"params": {"manager": mgr, "count": n},
                "steps": [f"{n} security update(s) pending", f"Run: {cmd}"], "notes": notes}

    def params_match(self, approved, fresh):
        return approved["manager"] == fresh["manager"]   # the count can grow between approval and apply

    def apply(self, params, rec):
        rec["before"] = {}
        mgr = params["manager"]
        if mgr == "zypper":
            out = sh(["zypper", "--non-interactive", "patch", "--category", "security"], timeout=7200, check=False)
            # zypper exit 102/103 = success but reboot/restart of zypper needed; parse instead of trusting rc
            if re.search(r"(Problem|Error):", out) and "Nothing to do" not in out:
                raise FixError(out[-600:])
        elif mgr == "dnf":
            out = sh(["dnf", "-y", "upgrade", "--security"], timeout=7200)
        else:
            out = sh(["apt-get", "-y", "upgrade"], timeout=7200, env={"DEBIAN_FRONTEND": "noninteractive"})
        rec["output_tail"] = out[-1500:]


SSHD_DROPIN_DIR = Path("/etc/ssh/sshd_config.d")
# These on-host file names keep the pre-rename "sentinel" spelling on purpose: hosts that already have a fix
# applied are recognised (and reverted) by these exact names, and a second, renamed drop-in beside the old one
# would leave two conflicting files. Don't rename them without a migration that moves the existing files.
SSHD_DROPIN_NAME = "01-sentinel-hardening.conf"


# OpenSSH reports some values under older synonyms
_SSHD_ALIASES = {"without-password": "prohibit-password"}


def _sshd_norm(v: str) -> str:
    v = v.strip().lower()
    return _SSHD_ALIASES.get(v, v)


def _sshd_effective() -> dict[str, str]:
    out = sh(["sshd", "-T"], check=False)
    eff = {}
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            eff[parts[0].lower()] = _sshd_norm(parts[1])
    return eff


def _key_holders() -> tuple[list[str], bool]:
    users, root = [], False
    for h in home_dirs() + [Path("/root")]:
        ak = h / ".ssh/authorized_keys"
        try:
            has = ak.exists() and any(l.strip() and not l.startswith("#") for l in ak.read_text().splitlines())
        except OSError:
            has = False
        if has:
            if str(h) == "/root":
                root = True
            else:
                users.append(h.name)
    return users, root


def _reload_sshd():
    for unit in ("sshd", "ssh"):
        try:
            sh(["systemctl", "reload", unit])
            return
        except FixError:
            continue
    raise FixError("could not reload sshd (tried sshd and ssh units)")


@register
class LinuxSshdHarden(Fix):
    id, title, platform, severity, risk = ("linux_sshd_harden", "Harden SSH server settings", "linux", "high", "medium")
    mitre = ["T1110", "T1021.004"]

    def plan(self):
        if not self.applicable() or not which("sshd"):
            return None
        eff = _sshd_effective()
        if not eff:
            return None
        users, root_keys = _key_holders()
        want: dict[str, str] = {"permitemptypasswords": "no", "x11forwarding": "no"}
        notes = []
        want["permitrootlogin"] = "no" if users else "prohibit-password"
        if users or root_keys:
            want["passwordauthentication"] = "no"
            want["kbdinteractiveauthentication"] = "no"
        else:
            notes.append("No SSH keys found for any account, so password login stays ON to avoid locking you "
                         "out. Add a key (ssh-copy-id) and re-scan to get this fix.")
        try:
            if int(eff.get("maxauthtries", "6")) > 4:
                want["maxauthtries"] = "3"
        except ValueError:
            pass
        # kbdinteractive is called challengeresponseauthentication on older OpenSSH
        if "kbdinteractiveauthentication" not in eff:
            want.pop("kbdinteractiveauthentication", None)
        change = {k: v for k, v in want.items() if eff.get(k) != v}
        if not change:
            return None
        names = {"permitemptypasswords": "PermitEmptyPasswords", "x11forwarding": "X11Forwarding",
                 "permitrootlogin": "PermitRootLogin", "passwordauthentication": "PasswordAuthentication",
                 "kbdinteractiveauthentication": "KbdInteractiveAuthentication", "maxauthtries": "MaxAuthTries"}
        steps = [f"{names[k]}: {eff.get(k, '?')} -> {v}" for k, v in change.items()]
        steps += [f"Write {SSHD_DROPIN_DIR / SSHD_DROPIN_NAME}", "Validate with `sshd -t`, then reload sshd",
                  "Confirm with `sshd -T` that the new values are in effect (rolls back if not)"]
        notes.insert(0, "Your current SSH session stays open. Test a NEW ssh login before closing it.")
        if users:
            notes.append(f"Key login found for: {', '.join(users)}.")
        notes.append("Tailscale SSH (if you use `tailscale ssh`) bypasses sshd and isn't affected.")
        return {"params": {"settings": {names[k]: v for k, v in change.items()}}, "steps": steps, "notes": notes}

    def apply(self, params, rec):
        f = SSHD_DROPIN_DIR / SSHD_DROPIN_NAME
        rec["before"] = {"dropin_existed": f.exists(),
                         "dropin_content": f.read_text() if f.exists() else None}
        SSHD_DROPIN_DIR.mkdir(parents=True, exist_ok=True)
        body = "# Managed by Aegida. Revert from the Aegida console (Fixes tab).\n" + \
               "".join(f"{k} {v}\n" for k, v in params["settings"].items())
        f.write_text(body)
        os.chmod(f, 0o600)
        try:
            sh(["sshd", "-t"])
        except FixError as e:
            self.revert(rec)
            raise FixError(f"sshd rejected the config, rolled back: {e}")
        eff = _sshd_effective()
        missing = [k for k, v in params["settings"].items() if eff.get(k.lower()) != _sshd_norm(v)]
        if missing:
            self.revert(rec)
            raise FixError(f"drop-in not honored for {missing} (sshd_config may lack an Include for "
                           f"{SSHD_DROPIN_DIR}/*.conf, or sets these earlier). Rolled back.")
        _reload_sshd()

    def revert(self, rec):
        f = SSHD_DROPIN_DIR / SSHD_DROPIN_NAME
        b = rec.get("before", {})
        if b.get("dropin_existed"):
            f.write_text(b.get("dropin_content") or "")
        elif f.exists():
            f.unlink()
        sh(["sshd", "-t"])
        _reload_sshd()


SYSCTL_FILE = Path("/etc/sysctl.d/90-sentinel-hardening.conf")
PROC_SYS = Path("/proc/sys")
# key -> (wanted, comparator). Forwarding and rp_filter are deliberately untouched (Tailscale/Docker need them).
SYSCTL_WANT = {
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "kernel.kptr_restrict": ">=1",
    "kernel.dmesg_restrict": "1",
    "kernel.randomize_va_space": "2",
    "fs.protected_symlinks": "1",
    "fs.protected_hardlinks": "1",
    "fs.suid_dumpable": "0",
}


def _sysctl_read(key: str) -> Optional[str]:
    p = PROC_SYS / key.replace(".", "/")
    try:
        return p.read_text().strip()
    except OSError:
        return None


@register
class LinuxSysctl(Fix):
    id, title, platform, severity, risk = ("linux_sysctl_harden", "Apply kernel/network hardening settings",
                                           "linux", "low", "low")

    def plan(self):
        if not self.applicable():
            return None
        change = {}
        for k, want in SYSCTL_WANT.items():
            cur = _sysctl_read(k)
            if cur is None:
                continue
            if want.startswith(">="):
                if cur.isdigit() and int(cur) >= int(want[2:]):
                    continue
                change[k] = want[2:]
            elif cur != want:
                change[k] = want
        if not change:
            return None
        return {"params": {"settings": change},
                "steps": [f"{k}: {_sysctl_read(k)} -> {v}" for k, v in change.items()] +
                         [f"Write {SYSCTL_FILE} (applies now and at every boot)"],
                "notes": ["IP forwarding and rp_filter are left alone so Tailscale/containers keep working."]}

    def apply(self, params, rec):
        rec["before"] = {k: _sysctl_read(k) for k in params["settings"]}
        SYSCTL_FILE.parent.mkdir(parents=True, exist_ok=True)
        SYSCTL_FILE.write_text("# Managed by Aegida\n" + "".join(f"{k} = {v}\n" for k, v in params["settings"].items()))
        sh(["sysctl", "-p", str(SYSCTL_FILE)])

    def revert(self, rec):
        if SYSCTL_FILE.exists():
            SYSCTL_FILE.unlink()
        for k, v in rec.get("before", {}).items():
            if v is not None:
                sh(["sysctl", "-w", f"{k}={v}"], check=False)


def _exposed_listeners() -> dict[str, list[int]]:
    import psutil
    out: dict[str, set] = {"tcp": set(), "udp": set()}
    for kind in ("tcp", "udp"):
        try:
            conns = psutil.net_connections(kind=kind)
        except psutil.AccessDenied:
            continue
        for c in conns:
            if not c.laddr:
                continue
            if kind == "tcp" and c.status != psutil.CONN_LISTEN:
                continue
            if kind == "udp" and c.raddr:
                continue
            if c.laddr.ip.startswith(("127.", "::1")) or c.laddr.port == 68:
                continue
            out[kind].add(c.laddr.port)
    return {k: sorted(v) for k, v in out.items()}


def _iface_exists(name: str) -> bool:
    return Path(f"/sys/class/net/{name}").exists()


@register
class LinuxFirewall(Fix):
    id, title, platform, severity, risk = ("linux_firewall_on", "Turn on the host firewall", "linux", "high", "high")
    mitre = ["T1133"]

    def _backend(self) -> Optional[str]:
        if which("firewall-cmd"):
            return "firewalld"
        if which("ufw"):
            return "ufw"
        return None

    def active(self) -> bool:
        if which("firewall-cmd") and sh(["systemctl", "is-active", "firewalld"], check=False).strip() == "active":
            return True
        if which("ufw") and "Status: active" in sh(["ufw", "status"], check=False):
            return True
        if which("nft") and re.search(r"hook input.*policy drop", sh(["nft", "list", "ruleset"], check=False)):
            return True
        return False

    def plan(self):
        if not self.applicable() or self.active():
            return None
        be = self._backend()
        if not be:
            return None   # reported separately as "no firewall installed"
        ports = _exposed_listeners()
        trusted = [i for i in ("tailscale0",) if _iface_exists(i)]
        allow = [f"{p}/tcp" for p in ports["tcp"]] + [f"{p}/udp" for p in ports["udp"]]
        steps = [f"Use {be}"]
        steps += [f"Allow (currently in use): {', '.join(allow)}" if allow else "No open ports to keep"]
        if trusted:
            steps.append(f"Trust interface {', '.join(trusted)} (everything over Tailscale keeps working)")
        steps.append("Configure first, then enable, so nothing in use is cut off")
        return {"params": {"backend": be, "allow": allow, "trusted": trusted},
                "steps": steps,
                "notes": ["This keeps every service that is listening right now reachable, and blocks anything "
                          "NEW from being exposed by accident. Review the allow list and close what you don't need.",
                          "Risk: if a service you use is stopped right now, its port isn't in the list. "
                          "Start your apps before approving."]}

    def apply(self, params, rec):
        be = params["backend"]
        rec["before"] = {"backend": be, "allow": params["allow"], "trusted": params["trusted"]}
        if be == "firewalld":
            off = "firewall-offline-cmd"
            for a in params["allow"]:
                sh([off, f"--add-port={a}"])
            for i in params["trusted"]:
                sh([off, "--zone=trusted", f"--add-interface={i}"], check=False)
            sh(["systemctl", "enable", "--now", "firewalld"])
        else:
            for a in params["allow"]:
                sh(["ufw", "allow", a])
            for i in params["trusted"]:
                sh(["ufw", "allow", "in", "on", i])
            sh(["ufw", "--force", "enable"])

    def revert(self, rec):
        b = rec.get("before", {})
        if b.get("backend") == "firewalld":
            sh(["systemctl", "disable", "--now", "firewalld"])
            for a in b.get("allow", []):
                sh(["firewall-offline-cmd", f"--remove-port={a}"], check=False)
            for i in b.get("trusted", []):
                sh(["firewall-offline-cmd", "--zone=trusted", f"--remove-interface={i}"], check=False)
        else:
            sh(["ufw", "--force", "disable"])
            for a in b.get("allow", []):
                sh(["ufw", "delete", "allow", a], check=False)
            for i in b.get("trusted", []):
                sh(["ufw", "delete", "allow", "in", "on", i], check=False)


OLLAMA_DROPIN = Path("/etc/systemd/system/ollama.service.d/50-sentinel-bind.conf")


def _tailscale_ip() -> Optional[str]:
    out = sh(["tailscale", "ip", "-4"], check=False).strip() if which("tailscale") else ""
    return out.splitlines()[0] if out and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", out.splitlines()[0]) else None


@register
class LinuxOllamaBind(Fix):
    id, title, platform, severity, risk = ("linux_ollama_bind", "Stop exposing Ollama to the whole network",
                                           "linux", "critical", "medium")
    mitre = ["T1133"]

    def plan(self):
        if not self.applicable() or not Path("/etc/systemd/system/ollama.service").exists() and \
                not Path("/usr/lib/systemd/system/ollama.service").exists():
            return None
        exposed = any(p == 11434 for p in _exposed_listeners()["tcp"])
        if not exposed:
            return None
        ts = _tailscale_ip()
        addr = ts or "127.0.0.1"
        return {"params": {"address": f"{addr}:11434"},
                "steps": [f"Set OLLAMA_HOST={addr}:11434 via systemd drop-in {OLLAMA_DROPIN}",
                          "systemctl daemon-reload && systemctl restart ollama"],
                "notes": [("Bound to the Tailscale address: your Mac and other tailnet devices keep access; "
                           "the LAN and anything else lose it." if ts else
                           "Bound to localhost: only programs on the server itself can use Ollama.") +
                          " [VERIFY] that nothing else on your network needs to reach Ollama directly."]}

    def apply(self, params, rec):
        rec["before"] = {"existed": OLLAMA_DROPIN.exists(),
                         "content": OLLAMA_DROPIN.read_text() if OLLAMA_DROPIN.exists() else None}
        OLLAMA_DROPIN.parent.mkdir(parents=True, exist_ok=True)
        after = "After=tailscaled.service\nWants=tailscaled.service\n" if not params["address"].startswith("127.") else ""
        OLLAMA_DROPIN.write_text(f"# Managed by Aegida\n[Unit]\n{after}[Service]\n"
                                 f"Environment=\"OLLAMA_HOST={params['address']}\"\n")
        sh(["systemctl", "daemon-reload"])
        sh(["systemctl", "restart", "ollama"])

    def revert(self, rec):
        b = rec.get("before", {})
        if b.get("existed"):
            OLLAMA_DROPIN.write_text(b.get("content") or "")
        elif OLLAMA_DROPIN.exists():
            OLLAMA_DROPIN.unlink()
        sh(["systemctl", "daemon-reload"])
        sh(["systemctl", "restart", "ollama"])


SENSITIVE_FILES = {"/etc/shadow": 0o640, "/etc/gshadow": 0o640}


@register
class LinuxFilePerms(Fix):
    id, title, platform, severity, risk = ("linux_file_perms", "Fix permissions on password/key files",
                                           "linux", "high", "low")
    mitre = ["T1003.008"]

    def plan(self):
        if not self.applicable():
            return None
        targets = dict(SENSITIVE_FILES)
        for k in Path("/etc/ssh").glob("ssh_host_*_key") if Path("/etc/ssh").is_dir() else []:
            targets[str(k)] = 0o600
        change = {}
        for f, want in targets.items():
            try:
                mode = Path(f).stat().st_mode & 0o777
            except OSError:
                continue
            if mode & 0o007:   # anything for "other" is wrong
                change[f] = oct(want)
        if not change:
            return None
        return {"params": {"files": change},
                "steps": [f"chmod {m[2:]} {f}" for f, m in change.items()], "notes": []}

    def apply(self, params, rec):
        rec["before"] = {f: oct(Path(f).stat().st_mode & 0o777) for f in params["files"]}
        for f, m in params["files"].items():
            os.chmod(f, int(m, 8))

    def revert(self, rec):
        for f, m in rec.get("before", {}).items():
            os.chmod(f, int(m, 8))


def plans() -> dict[str, dict]:
    """Run every applicable fix's plan. Errors are isolated per fix."""
    out = {}
    for fid, fx in FIXES.items():
        if not fx.applicable():
            continue
        try:
            p = fx.plan()
        except FixError:
            p = None
        if p:
            out[fid] = p
    return out


# =========================================================================== AI agents (macOS + Linux)
def _agent_private_targets() -> dict[str, str]:
    """User-owned AI agent files that other accounts can read or write: MCP configs and memory/instruction/
    history stores in home folders. System, model and container stores are left alone (services may
    legitimately read them through group permissions)."""
    from .agent_inventory import MCP_CLIENT_CONFIGS, memory_stores
    homes = home_dirs()
    targets: dict[str, str] = {}
    paths = [str(h / rel) for h in homes for rel, _ in MCP_CLIENT_CONFIGS]
    for st in memory_stores(homes=homes):
        if st["kind"] == "models":
            continue
        if st["other_readable"] or st["other_writable"] or st["group_writable"]:
            paths.append(st["path"])
    for p in dict.fromkeys(paths):
        try:
            if not any(p.startswith(str(h) + "/") for h in homes):
                continue
            P = Path(p)
            if P.is_symlink() or not P.exists():
                continue
            mode = P.stat().st_mode & 0o7777
        except OSError:
            continue
        if mode & 0o077 and (mode & 0o007 or mode & 0o020):
            targets[p] = oct(mode & ~0o077)
        if P.is_dir():   # files inside keep their own bits; the folder itself is what blocks other accounts
            continue
    return targets


@register
class AgentFilesPrivate(Fix):
    id, title, platform, severity, risk = ("agent_files_private", "Make AI agent files private (configs, memory, history)",
                                           "any", "medium", "low")
    mitre = ["T1552.001"]

    def applicable(self):
        return IS_MAC or IS_LINUX

    def plan(self):
        t = _agent_private_targets()
        if not t:
            return None
        return {"params": {"files": t},
                "steps": [f"chmod {m[2:]} {f}" for f, m in sorted(t.items())],
                "notes": ["Removes group/other access only; you keep full access. Folders block other accounts "
                          "from everything inside them.",
                          "Protects agent memory from planted instructions (OWASP ASI06) and conversations/keys "
                          "from other accounts on this machine (LLM02)."]}

    def apply(self, params, rec):
        rec["before"] = {}
        for f, m in params["files"].items():
            rec["before"][f] = oct(Path(f).stat().st_mode & 0o7777)
            os.chmod(f, int(m, 8))

    def revert(self, rec):
        for f, m in rec.get("before", {}).items():
            if Path(f).exists():
                os.chmod(f, int(m, 8))


def _npx_cached_version(home: Path, pkg: str) -> Optional[str]:
    """Newest version of `pkg` already in the npx cache (what npx has been running). No network."""
    best = None
    for pj in (home / ".npm" / "_npx").glob(f"*/node_modules/{pkg}/package.json"):
        try:
            v = json_load(pj).get("version")
            mt = pj.stat().st_mtime
        except (OSError, ValueError, AttributeError):
            continue
        if v and (best is None or mt > best[1]):
            best = (v, mt)
    return best[0] if best else None


def json_load(p: Path):
    import json as _j
    return _j.loads(p.read_text())


def _unpinned_mcp() -> dict[str, dict[str, str]]:
    """{config path: {server name: "pkg@version"}} for npx-launched MCP servers with a cached version."""
    from .agent_inventory import MCP_CLIENT_CONFIGS, _mcp_tools
    out: dict[str, dict[str, str]] = {}
    for h in home_dirs():
        for rel, client in MCP_CLIENT_CONFIGS:
            p = h / rel
            if not p.is_file():
                continue
            try:
                data = json_load(p)
            except (OSError, ValueError):
                continue
            for t in _mcp_tools({"path": str(p), "client": client, "data": data}):
                if t["pinned"] is False and t["package"] and t["command"].split(" ")[0].endswith(("npx", "pnpx", "bunx")):
                    v = _npx_cached_version(h, t["package"])
                    if v:
                        out.setdefault(str(p), {})[t["name"]] = f"{t['package']}@{v}"
    return out


def _pin_in(obj, server: str, pinned: str, pkg: str) -> int:
    n = 0
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("mcpServers", "mcp_servers", "servers", "context_servers") and isinstance(v, dict) and \
                    isinstance(v.get(server), dict):
                args = v[server].get("args") or []
                for i, a in enumerate(args):
                    if a == pkg:
                        args[i] = pinned
                        n += 1
            else:
                n += _pin_in(v, server, pinned, pkg)
    elif isinstance(obj, list):
        for v in obj:
            n += _pin_in(v, server, pinned, pkg)
    return n


@register
class McpPinPackages(Fix):
    id, title, platform, severity, risk = ("mcp_pin_packages", "Pin MCP tool packages to the version you already run",
                                           "any", "medium", "low")
    mitre = ["T1195.002"]

    def applicable(self):
        return IS_MAC or IS_LINUX

    def plan(self):
        t = _unpinned_mcp()
        if not t:
            return None
        return {"params": {"pins": t},
                "steps": [f"{Path(c).name}: {srv} -> {pin}" for c, m in sorted(t.items()) for srv, pin in sorted(m.items())],
                "notes": ["Uses the version already in your npx cache, so nothing new is downloaded and the tool "
                          "behaves exactly as it does today; a malicious future release can't slip in (OWASP ASI04).",
                          "A private backup of each config is kept next to it (mode 600). Restart the AI app to pick "
                          "up the change. Update pins deliberately later."]}

    def apply(self, params, rec):
        import hashlib
        import json as _j
        rec["files"] = {}
        for cfg, pins in params["pins"].items():
            p = Path(cfg)
            raw = p.read_text()
            st = p.stat()
            data = _j.loads(raw)
            for srv, pin in pins.items():
                pkg = pin.rsplit("@", 1)[0]
                if not _pin_in(data, srv, pin, pkg):
                    raise FixError(f"{p.name}: {srv} no longer launches {pkg}")
            bak = p.with_name(p.name + ".sentinel-bak")
            bak.write_text(raw)
            os.chmod(bak, 0o600)
            os.chown(bak, st.st_uid, st.st_gid)
            new = _j.dumps(data, indent=2) + "\n"
            tmp = p.with_name(p.name + ".sentinel-tmp")
            tmp.write_text(new)
            os.chmod(tmp, st.st_mode & 0o7777)
            os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, p)
            # the record goes to the console: hashes and paths only, never config content (it can hold secrets)
            rec["files"][cfg] = {"backup": str(bak), "after_sha256": hashlib.sha256(new.encode()).hexdigest()}

    def revert(self, rec):
        import hashlib
        for cfg, info in rec.get("files", {}).items():
            p, bak = Path(cfg), Path(info["backup"])
            if not bak.exists():
                raise FixError(f"backup missing: {bak}")
            cur = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
            if cur != info["after_sha256"]:
                raise FixError(f"{p.name} changed since the fix (the app or you edited it); restore by hand from {bak}")
            st = p.stat()
            os.replace(bak, p)
            os.chown(p, st.st_uid, st.st_gid)


# router fixes register themselves into FIXES (they need Fix/register from above)
from . import router_fixes  # noqa: E402,F401
