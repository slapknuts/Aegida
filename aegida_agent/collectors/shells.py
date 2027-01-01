"""Shell detection: the ways an attacker gets, or keeps, a shell on a machine.

  1. socket-bound shells   a shell or interpreter whose stdin/stdout/stderr is a TCP socket
                           (a reverse or bind shell, however it was launched)
  2. one-liners            running command lines that wire a shell to the network: bash /dev/tcp,
                           nc -e, socat exec:, mkfifo | nc, python/perl/php/ruby socket + exec,
                           awk /inet/tcp, PowerShell TCPClient and download cradles
  3. bind shells           nc/ncat/socat or a shell holding a listening socket
  4. spawned by services   a shell whose parent is a web server, PHP, a database (web shell / RCE /
                           SQL "COPY ... PROGRAM"), or an app server running as a service account
  5. disguised shells      a shell binary running from a temp/hidden location, or a copy of a system
                           shell renamed to look like something else
  6. web shell files       scripts in web roots and upload folders that run commands from a request
  7. service accounts      system accounts (www-data, postgres...) with an interactive login shell,
                           worse if they also have a password

Everything here only reads. Suggested actions are the usual gated ones (kill / quarantine).
"""
from __future__ import annotations

import os
import re
import socket
import struct
from pathlib import Path

import psutil

from ..model import Finding, SuggestedAction
from ..util import IS_LINUX, IS_MAC, read_text, run, sha256_file, walk_files

SHELL_NAMES = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "tcsh", "csh", "fish", "ash", "busybox",
               "pwsh", "powershell", "cmd.exe", "powershell.exe", "pwsh.exe"}
INTERP_RE = re.compile(r"^(python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*(-cgi)?|node|lua[0-9.]*|"
                       r"awk|gawk|mawk|tclsh[0-9.]*|nc|ncat|netcat|nc\.openbsd|nc\.traditional|socat|"
                       r"telnet|openssl|java)$", re.I)
NET_TOOLS = {"nc", "ncat", "netcat", "nc.openbsd", "nc.traditional", "socat"}
# processes that merely *mention* these strings (searching, editing, paging) are not shells
READERS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "less", "more", "cat", "bat", "vi", "vim", "nvim",
           "nano", "emacs", "code", "mdfind", "find", "aegida-agent", "head", "tail", "strings"}
SYSTEM_DIRS = ("/bin/", "/usr/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/", "/usr/libexec/",
               "/opt/homebrew/", "/usr/local/Cellar/", "/nix/store/", "/snap/", "/usr/lib/",
               "/System/", "/Applications/", "/Library/Developer/", "/run/current-system/")
WEB_PARENTS = {"nginx", "apache2", "httpd", "lighttpd", "php-fpm", "php-cgi", "caddy", "w3wp.exe", "iisexpress.exe"}
DB_PARENTS = {"postgres", "postmaster", "mysqld", "mariadbd", "mongod", "redis-server", "sqlservr.exe"}
APP_PARENTS = {"java", "gunicorn", "uwsgi", "uvicorn", "node", "tomcat", "catalina", "jetty"}
SERVICE_USERS = {"www-data", "nginx", "apache", "http", "httpd", "wwwrun", "tomcat", "jetty", "nobody",
                 "postgres", "mysql", "redis", "mongodb", "_www"}

ONE_LINERS: list[tuple[str, re.Pattern]] = [
    ("bash /dev/tcp redirection", re.compile(r"/dev/(tcp|udp)/[^/\s]+/\d+")),
    ("netcat with -e/-c (executes a program for the connection)",
     re.compile(r"\b(nc|ncat|netcat|nc\.traditional)\b[^|;&]*\s(-[a-z]*[ec]\s|--(sh-|lua-)?exec\b)")),
    ("socat bound to exec/system", re.compile(r"\bsocat\b.*\b(exec|system):", re.I)),
    ("named pipe wired to a network tool",
     re.compile(r"\b(mkfifo|mknod)\b.*\|\s*(nc|ncat|netcat|telnet|openssl|socat)\b")),
    ("python socket + shell", re.compile(r"socket\.socket\(.*(subprocess|pty\.spawn|os\.dup2|os\.system)", re.S)),
    ("python pty.spawn of a shell", re.compile(r"pty\.spawn\(\s*['\"](/bin/)?(ba|z|da)?sh")),
    ("perl socket + exec", re.compile(r"\bperl\b.*\bsocket\s*\(.*(exec|open\s*\(\s*STDIN|system)", re.S | re.I)),
    ("php socket + exec", re.compile(r"fsockopen\s*\(.*(exec|shell_exec|proc_open|system|passthru|popen)", re.S)),
    ("ruby socket + exec", re.compile(r"TCPSocket\.(new|open)\s*\(.*(exec|spawn|IO\.popen|`|system)", re.S)),
    ("awk /inet/tcp", re.compile(r"\b[gm]?awk\b.*/inet/tcp/", re.I)),
    ("openssl s_client piped to a shell", re.compile(r"openssl\s+s_client\b.*\|\s*(/bin/)?(ba|z|da)?sh\b")),
    ("telnet piped to a shell", re.compile(r"\btelnet\s+\S+\s+\d+\s*\|\s*(/bin/)?(ba|z|da)?sh\b")),
    ("interactive shell redirected to a descriptor", re.compile(r"\b(ba|z|da)?sh\s+-i\b.*[0-9]?>&\s*[0-9/]")),
    ("PowerShell TCP client", re.compile(r"Net\.Sockets\.TCPClient", re.I)),
    ("PowerShell download-and-run", re.compile(r"\b(iex|Invoke-Expression)\b.*\b(DownloadString|Net\.WebClient|Invoke-WebRequest|iwr)\b", re.I | re.S)),
    ("encoded PowerShell command", re.compile(r"\b(pwsh|powershell)(\.exe)?\b.*\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", re.I)),
]

WEB_ROOTS = ("/var/www", "/srv", "/usr/share/nginx/html", "/var/lib/tomcat", "/var/lib/tomcat9", "/var/lib/tomcat10",
             "/opt/tomcat/webapps", "/Library/WebServer/Documents", "/usr/local/var/www", "/opt/homebrew/var/www",
             "/inetpub/wwwroot")
SCRIPT_EXT = {".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phar", ".inc", ".jsp", ".jspx",
              ".asp", ".aspx", ".ashx", ".asmx", ".cfm", ".cgi", ".pl"}
REQ = r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)"
WEBSHELL_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("PHP runs a command from the request",
     re.compile(r"\b(system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*(@?\s*)" + REQ, re.I), "critical"),
    ("PHP evaluates code from the request",
     re.compile(r"\b(eval|assert|create_function)\s*\(\s*(@?\s*)((base64_decode|gzinflate|gzuncompress|str_rot13|"
                r"strrev|urldecode)\s*\(\s*)*" + REQ, re.I), "critical"),
    ("PHP backtick command from the request", re.compile(r"`[^`]*" + REQ, re.I), "critical"),
    ("PHP preg_replace /e code execution", re.compile(r"preg_replace\s*\(\s*['\"][^'\"]*/e['\"]", re.I), "high"),
    ("JSP runs a command from the request",
     re.compile(r"(Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\([^;]*request\.getParameter", re.S), "critical"),
    ("ASP.NET starts a process from the request",
     re.compile(r"Process\.Start\s*\([^;]*Request(\.Form|\.QueryString|\.Params|\[)", re.S | re.I), "critical"),
    ("ASP evaluates code from the request", re.compile(r"\b(eval|execute)\s*\(?\s*Request(\.Item)?\s*[\[(]", re.I), "critical"),
    ("known web shell kit marker",
     re.compile(r"(c99shell|r57shell|b374k|FilesMan|p0wny|WSO\s*[0-9.]+|weevely|Antak|China\s*Chopper|AlfaShell|IndoXploit)", re.I), "critical"),
    ("obfuscated eval of a large encoded blob",
     re.compile(r"\beval\s*\(\s*(gzinflate|gzuncompress|base64_decode|str_rot13)\s*\(.{0,40}['\"][A-Za-z0-9+/=]{400,}", re.S), "high"),
]


# ------------------------------------------------------------------ pure helpers (unit-tested)
def match_one_liner(cmdline: str) -> list[str]:
    return [label for label, rx in ONE_LINERS if rx.search(cmdline or "")]


def scan_webshell_text(text: str) -> list[tuple[str, str]]:
    """Returns [(reason, severity)] for script content."""
    return [(label, sev) for label, rx, sev in WEBSHELL_PATTERNS if rx.search(text or "")]


def _hex_addr(h: str) -> tuple[str, int]:
    ip_hex, port_hex = h.split(":")
    port = int(port_hex, 16)
    raw = bytes.fromhex(ip_hex)
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, struct.pack("<I", int(ip_hex, 16))), port
    words = struct.unpack("<4I", raw)                     # /proc/net/tcp6: four little-endian words
    return socket.inet_ntop(socket.AF_INET6, struct.pack(">4I", *words)), port


TCP_STATES = {"01": "ESTABLISHED", "0A": "LISTEN", "06": "TIME_WAIT", "08": "CLOSE_WAIT", "02": "SYN_SENT"}


def parse_proc_net(text: str) -> dict[int, dict]:
    """inode -> {local, remote, state} from /proc/net/tcp or tcp6."""
    out = {}
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        try:
            (lip, lport), (rip, rport) = _hex_addr(f[1]), _hex_addr(f[2])
            out[int(f[9])] = {"local": f"{lip}:{lport}", "remote": f"{rip}:{rport}", "remote_ip": rip,
                              "state": TCP_STATES.get(f[3], f[3])}
        except (ValueError, OSError):
            continue
    return out


def is_loopback(ip: str) -> bool:
    """Loopback only. 0.0.0.0 / :: mean every interface, i.e. exposed."""
    ip = ip.replace("::ffff:", "")
    return ip.startswith("127.") or ip == "::1" or ip == "localhost"


def analyze_passwd(passwd: str, shadow: str = "") -> list[Finding]:
    """System accounts (uid 1-999, or a known service name) with an interactive shell."""
    has_pw = {}
    for line in shadow.splitlines():
        f = line.split(":")
        if len(f) > 1:
            has_pw[f[0]] = bool(f[1]) and not f[1].startswith(("!", "*"))
    out = []
    for line in passwd.splitlines():
        f = line.split(":")
        if len(f) < 7 or line.startswith("#"):
            continue
        name, uid, shell = f[0], f[2], f[6].strip()
        try:
            uid_n = int(uid)
        except ValueError:
            continue
        if uid_n == 0 or not (1 <= uid_n < 1000 or name in SERVICE_USERS):
            continue
        base = os.path.basename(shell)
        if base not in SHELL_NAMES or base in ("busybox",):
            continue
        pw = has_pw.get(name, False)
        out.append(Finding(
            "shell", f"login_shell:{name}",
            f"Service account '{name}' has a login shell ({shell})" + (" and a password" if pw else ""),
            "medium" if pw else "low", "likely" if pw else "heuristic",
            {"user": name, "uid": uid_n, "shell": shell, "password_set": pw,
             "why_it_matters": "if this service is compromised (e.g. a web shell), the attacker gets an interactive "
                               "shell as this account; with a password it can also be logged into directly",
             "fix": f"usermod -s /usr/sbin/nologin {name}   (check the service doesn't need a shell first) [VERIFY]"},
            mitre=["T1078.003", "T1059.004"]))
    return out


# ------------------------------------------------------------------ live checks
def _procs() -> dict[int, dict]:
    out = {}
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
        info = dict(p.info)
        info["cmd"] = " ".join(info.get("cmdline") or [])[:2000]
        out[p.pid] = info
    return out


def _chain(procs: dict, pid: int, depth: int = 4) -> list[dict]:
    """Parents of pid, nearest first."""
    out, seen = [], {pid}
    cur = procs.get(pid, {}).get("ppid")
    while cur and cur not in seen and len(out) < depth:
        seen.add(cur)
        p = procs.get(cur)
        if not p:
            break
        out.append(p)
        cur = p.get("ppid")
    return out


def _chain_ev(chain: list[dict]) -> list[str]:
    return [f"{p.get('name')}[{p.get('pid')}] {p.get('cmd', '')[:160]}" for p in chain]


def _name(p: dict) -> str:
    return (p.get("name") or "").lower()


def _is_shellish(p: dict) -> bool:
    n = _name(p)
    return n in SHELL_NAMES or bool(INTERP_RE.match(n))


def _stdio_sockets_linux(procs: dict) -> dict[int, list[dict]]:
    conns = {}
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        conns.update(parse_proc_net(read_text(Path(f))))
    out: dict[int, list[dict]] = {}
    for pid, p in procs.items():
        if not _is_shellish(p):
            continue
        for fd in (0, 1, 2):
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            m = re.fullmatch(r"socket:\[(\d+)\]", link)
            if m and int(m.group(1)) in conns:
                out.setdefault(pid, []).append({"fd": fd, **conns[int(m.group(1))]})
    return out


def _stdio_sockets_mac() -> dict[int, list[dict]]:
    """lsof: internet sockets on descriptors 0-2, every process (root sees all)."""
    out: dict[int, list[dict]] = {}
    pid, fd = None, None
    for line in run(["lsof", "-b", "-w", "-nP", "-a", "-d", "0,1,2", "-i", "-F", "pfnT"], timeout=30).splitlines():
        tag, val = line[:1], line[1:]
        if tag == "p":
            pid = int(val)
        elif tag == "f":
            fd = int(val) if val.isdigit() else None
        elif tag == "n" and pid is not None and fd is not None:
            local, _, remote = val.partition("->")
            rip = remote.rsplit(":", 1)[0].strip("[]") if remote else ""
            out.setdefault(pid, []).append({"fd": fd, "local": local, "remote": remote or "", "remote_ip": rip,
                                            "state": "LISTEN" if not remote else "ESTABLISHED"})
        elif tag == "T" and val.startswith("ST=") and pid in out:
            out[pid][-1]["state"] = val[3:]
    return out


def _socket_bound(procs: dict) -> list[Finding]:
    found = _stdio_sockets_linux(procs) if IS_LINUX else _stdio_sockets_mac() if IS_MAC else {}
    out = []
    for pid, socks in found.items():
        p = procs.get(pid)
        if not p or not _is_shellish(p):
            continue
        shell = _name(p) in SHELL_NAMES
        remote_ok = [s for s in socks if s.get("remote_ip") and not is_loopback(s["remote_ip"])]
        s = (remote_ok or socks)[0]
        if remote_ok:
            sev, conf = ("critical", "confirmed") if shell else ("high", "likely")
            what = f"connected to {s['remote']}"
        elif s.get("state") == "LISTEN":
            sev, conf, what = ("critical" if shell else "high"), "likely", f"listening on {s['local']} (bind shell)"
        else:
            sev, conf, what = "medium", "heuristic", f"tunnelled over loopback {s['remote'] or s['local']}"
        out.append(Finding(
            "shell", f"stdio_socket:{p.get('name')}:{p.get('exe')}:{s.get('remote') or s.get('local')}",
            f"{'Shell' if shell else 'Interpreter'} {p.get('name')} (pid {pid}) has its input/output on a network "
            f"socket, {what}",
            sev, conf,
            {"pid": pid, "name": p.get("name"), "exe": p.get("exe"), "user": p.get("username"),
             "cmdline": p.get("cmd", "")[:500], "sockets": socks[:6], "parents": _chain_ev(_chain(procs, pid)),
             "reasons": [f"fd {x['fd']} is a TCP socket ({x.get('state')}) {x.get('local')} -> {x.get('remote') or '-'}"
                         for x in socks[:6]],
             "why_it_matters": "a shell reading commands from a TCP connection is how reverse and bind shells work; "
                               "normal logins use a terminal (pty), never a raw socket"},
            mitre=["T1059.004", "T1071", "T1571"] if shell else ["T1059.006", "T1071"],
            action=SuggestedAction("kill_process", str(pid), expect_name=p.get("name"))))
    return out


def _one_liners(procs: dict) -> list[Finding]:
    out = []
    for pid, p in procs.items():
        if _name(p) in READERS or not p.get("cmd"):
            continue
        hits = match_one_liner(p["cmd"])
        if not hits:
            continue
        out.append(Finding(
            "shell", f"oneliner:{p.get('name')}:{'|'.join(hits)}:{p.get('username')}",
            f"Reverse-shell command running: {hits[0]} ({p.get('name')}, pid {pid})",
            "critical", "likely",
            {"pid": pid, "name": p.get("name"), "user": p.get("username"), "reasons": hits,
             "cmdline": p["cmd"][:600], "parents": _chain_ev(_chain(procs, pid))},
            mitre=["T1059", "T1059.004", "T1105"] if "download" in hits[0] else ["T1059", "T1059.004"],
            action=SuggestedAction("kill_process", str(pid), expect_name=p.get("name"))))
    return out


def _bind_listeners(procs: dict) -> list[Finding]:
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return []
    out = []
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.pid or not c.laddr:
            continue
        p = procs.get(c.pid)
        if not p:
            continue
        n = _name(p)
        if n not in SHELL_NAMES and n not in NET_TOOLS:
            continue
        exposed = not is_loopback(c.laddr.ip)
        out.append(Finding(
            "shell", f"listener:{n}:{c.laddr.port}",
            f"{p.get('name')} (pid {c.pid}) is listening on {c.laddr.ip}:{c.laddr.port}"
            + (" — possible bind shell" if n in SHELL_NAMES or " -e" in p.get("cmd", "") else ""),
            ("critical" if n in SHELL_NAMES else "high") if exposed else "medium",
            "likely" if n in SHELL_NAMES or exposed else "heuristic",
            {"pid": c.pid, "name": p.get("name"), "user": p.get("username"), "listen": f"{c.laddr.ip}:{c.laddr.port}",
             "exposed_beyond_localhost": exposed, "cmdline": p.get("cmd", "")[:500],
             "parents": _chain_ev(_chain(procs, c.pid)),
             "note": "netcat/socat listeners are sometimes used for quick file transfers [VERIFY]"},
            mitre=["T1059", "T1571"],
            action=SuggestedAction("kill_process", str(c.pid), expect_name=p.get("name"))))
    return out


def _service_spawned(procs: dict) -> list[Finding]:
    out = []
    for pid, p in procs.items():
        if _name(p) not in SHELL_NAMES:
            continue
        chain = _chain(procs, pid, depth=3)
        for depth, parent in enumerate(chain, 1):
            pn = _name(parent)
            if pn.startswith("php-fpm"):
                pn = "php-fpm"
            pcmd = parent.get("cmd", "").lower()
            if pn in WEB_PARENTS:
                sev, conf, kind = "critical" if depth == 1 else "high", "likely", "web server"
            elif pn in DB_PARENTS:
                sev, conf, kind = "high", "heuristic", "database"
            elif (pn in APP_PARENTS or "gunicorn" in pcmd or "uwsgi" in pcmd) and \
                    ((p.get("username") or "") in SERVICE_USERS or (p.get("username") or "").startswith(("svc_", "_"))):
                sev, conf, kind = "medium", "heuristic", "app server (service account)"
            else:
                continue
            out.append(Finding(
                "shell", f"spawned:{pn}:{p.get('name')}:{p.get('username')}",
                f"{kind.capitalize()} {parent.get('name')} started a shell ({p.get('name')}, pid {pid}"
                f", user {p.get('username')})",
                sev, conf,
                {"pid": pid, "shell": p.get("name"), "user": p.get("username"), "cmdline": p.get("cmd", "")[:500],
                 "parent": f"{parent.get('name')}[{parent.get('pid')}]", "hops": depth,
                 "parents": _chain_ev(chain),
                 "why_it_matters": {"web server": "web servers don't start shells; this is what a web shell or a "
                                                  "remote-code-execution bug looks like while it's being used",
                                    "database": "databases can run shell commands (COPY ... PROGRAM, UDFs); "
                                                "legit for archive_command/backup hooks [VERIFY]",
                                    }.get(kind, "app servers rarely need a shell; check the command [VERIFY]")},
                mitre=["T1505.003", "T1059.004"] if kind == "web server" else ["T1059.004"],
                action=SuggestedAction("kill_process", str(pid), expect_name=p.get("name"))))
            break
    return out


def _system_shell_hashes() -> dict[str, str]:
    out = {}
    for path in ("/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/bin/ksh", "/usr/bin/bash", "/usr/bin/zsh",
                 "/bin/busybox", "/usr/bin/busybox", "/opt/homebrew/bin/bash"):
        try:
            real = os.path.realpath(path)
        except OSError:
            continue
        d = sha256_file(Path(real))
        if d:
            out[d] = path
    return out


def _disguised(procs: dict) -> list[Finding]:
    out = []
    shell_hashes = None
    cache: dict[str, str | None] = {}
    for pid, p in procs.items():
        exe = p.get("exe") or ""
        if not exe or exe.startswith(SYSTEM_DIRS):
            continue
        risky = bool(re.match(r"^(/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|/private/var/folders/|/run/user/)", exe)) \
            or "/." in exe
        base = os.path.basename(exe).lower()
        if base in SHELL_NAMES:
            out.append(Finding(
                "shell", f"shell_outside_system:{exe}",
                f"Shell running from an unusual location: {exe} (pid {pid})",
                "high" if risky else "medium", "likely" if risky else "heuristic",
                {"pid": pid, "exe": exe, "user": p.get("username"), "cmdline": p.get("cmd", "")[:500],
                 "parents": _chain_ev(_chain(procs, pid)),
                 "note": "shells are installed in system folders; a copy elsewhere is a common way to hide one "
                         "or keep a SUID root shell"},
                mitre=["T1036.005", "T1059.004"],
                action=SuggestedAction("kill_process", str(pid), expect_name=p.get("name"))))
            continue
        if not risky:
            continue
        if shell_hashes is None:
            shell_hashes = _system_shell_hashes()
        if exe not in cache:
            cache[exe] = sha256_file(Path(exe))
        d = cache[exe]
        if d and d in shell_hashes:
            out.append(Finding(
                "shell", f"renamed_shell:{exe}",
                f"Renamed shell: {exe} is a copy of {shell_hashes[d]} running as '{p.get('name')}' (pid {pid})",
                "critical", "confirmed",
                {"pid": pid, "exe": exe, "sha256": d, "copy_of": shell_hashes[d], "user": p.get("username"),
                 "cmdline": p.get("cmd", "")[:500], "parents": _chain_ev(_chain(procs, pid))},
                mitre=["T1036.003", "T1059.004"],
                action=SuggestedAction("kill_process", str(pid), expect_name=p.get("name"))))
    return out


def _webshell_files(max_files: int = 20000) -> list[Finding]:
    roots = [Path(r) for r in WEB_ROOTS if Path(r).exists()]
    out = []
    for path in walk_files(roots, max_depth=7, max_files=max_files,
                           skip_dirs=("node_modules", ".git", "__pycache__", ".venv", "venv", "site-packages")):
        ext = path.suffix.lower()
        if ext not in SCRIPT_EXT:
            continue
        try:
            st = path.stat()
        except OSError:
            continue
        reasons = []
        if st.st_size <= 512 * 1024:
            reasons = scan_webshell_text(read_text(path, limit=512 * 1024))
        in_upload = bool(re.search(r"/(uploads?|media|files|images|img|static|tmp|cache)/", str(path), re.I))
        if not reasons and in_upload and ext in (".php", ".phtml", ".php5", ".phar", ".jsp", ".jspx", ".aspx", ".asp"):
            reasons = [("server-side script inside an upload/static folder", "high")]
        if not reasons:
            continue
        sev = max((s for _, s in reasons), key=["info", "low", "medium", "high", "critical"].index)
        digest = sha256_file(path)
        out.append(Finding(
            "shell", f"webshell:{path}",
            f"Possible web shell: {path}",
            sev, "likely" if sev == "critical" else "heuristic",
            {"path": str(path), "reasons": [r for r, _ in reasons], "size": st.st_size, "sha256": digest,
             "in_upload_folder": in_upload, "modified": st.st_mtime},
            mitre=["T1505.003"],
            action=SuggestedAction("quarantine_file", str(path), expect_sha256=digest) if digest else None))
    return out


def _service_accounts() -> list[Finding]:
    if IS_LINUX:
        return analyze_passwd(read_text(Path("/etc/passwd")), read_text(Path("/etc/shadow")))
    if IS_MAC:
        out = []
        for line in run(["dscl", ".", "-list", "/Users", "UserShell"], timeout=20).splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0].startswith("_") and os.path.basename(parts[1]) in SHELL_NAMES:
                out.append(Finding("shell", f"login_shell:{parts[0]}",
                                   f"System account '{parts[0]}' has a login shell ({parts[1]})", "low", "heuristic",
                                   {"user": parts[0], "shell": parts[1],
                                    "fix": f"sudo dscl . -create /Users/{parts[0]} UserShell /usr/bin/false [VERIFY]"},
                                   mitre=["T1078.003"]))
        return out
    return []


def collect(deep: bool = False) -> list[Finding]:
    procs = _procs()
    me = os.getpid()
    procs.pop(me, None)
    out: list[Finding] = []
    for check in (_socket_bound, _one_liners, _bind_listeners, _service_spawned, _disguised):
        try:
            out += check(procs)
        except Exception:      # one check failing must not hide the others
            continue
    for check in (lambda: _webshell_files(60000 if deep else 20000), _service_accounts):
        try:
            out += check()
        except Exception:
            continue
    return out
