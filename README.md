# Aegida: threat detection for your own computers

For a Mac, Linux servers, Windows computers and Android phones, with one console you run yourself.

A small, self-hosted detection system with a local web GUI. It **finds and explains** problems,
and it only **acts** (quarantine, disable, kill) after you approve each action in the GUI and
type a confirmation word. Every action except killing a process can be undone.

```
 MacBook                                         Server
 ┌──────────────────────────────┐   pinned TLS   ┌──────────────────────┐
 │ Console + web GUI            │◄───────────────│ aegida-agent (root)│
 │  http://127.0.0.1:8765 (GUI) │   :8766        │  scans every 6h      │
 │  SQLite in ~/.aegida-console│ agent API only │  polls every 15s     │
 │ aegida-agent (root)        │                │  saves reports offline│
 └──────────────────────────────┘                └──────────────────────┘
```

## Download

Ready-to-install files are on the [latest release](https://github.com/slapknuts/aegida/releases/latest). Start with the Mac:
it runs the console that the others report to.

| For | File | How to install |
|---|---|---|
| Mac (console and agent) | `aegida-mac.zip` | [Install: MacBook](#install-macbook-console--agent) |
| Windows 10 or 11, 64-bit | `aegida-setup.exe` | [windows/README.md](windows/README.md) |
| Android 12 or newer | `aegida-phone.apk` | [android/README.md](android/README.md) |
| Linux server | use the source code | [Install: server](#install-server-agent-only) |

The Windows file isn't signed, so Windows warns about it. Compare a file with `SHA256SUMS.txt` on the release before opening it.

## What it detects

| Category | macOS | Linux |
|---|---|---|
| **Persistence** | LaunchAgents/Daemons, login items (BTM), cron, shell rc files, emond | systemd units/timers, cron, rc.local, udev RUN, `/etc/ld.so.preload`, SSH authorized_keys, shell rc files |
| **Keyloggers** | Input Monitoring / Accessibility / Post Event / Screen Recording grants (TCC), known tools | processes holding `/dev/input/event*` or `/dev/uinput`, `LD_PRELOAD` injection, `xinput test` sniffers, known tools |
| **Suspicious files** | disguised extensions, unsigned/ad-hoc Mach-O in Downloads, stripped quarantine attribute, packed binaries | ELF in temp/shm, SUID outside system paths, packed binaries, disguised extensions |
| **Intrusion** | dangerous listeners exposed to the LAN, shells/interpreters with outbound connections, processes running from temp | same, plus deleted-on-disk executables (fileless) |
| **Shells** | shells/interpreters whose stdin/stdout is a TCP socket (reverse & bind shells, via lsof), reverse-shell one-liners in running command lines, nc/socat/shell listeners, shells started by web servers/databases, renamed or relocated copies of system shells, web shells in web roots, system accounts with login shells | same, via `/proc` (socket inodes mapped to `/proc/net/tcp*`), plus `/etc/passwd` + `/etc/shadow` (password *presence* only, hashes are never copied) |
| **Attacker behavior** | SSH brute force from unified log | SSH: machine-speed bursts, spraying, *targeting real local usernames* (sign of recon), **success after failures**; web logs: secret-path probing, injection payloads, prompt-injection strings sent to web endpoints |
| **Vulnerabilities** | firewall, stealth, Gatekeeper, SIP, FileVault, auto-updates, pending updates, guest, Remote Login, Homebrew, Flask debugger | pending security updates, sshd config, sysctl, firewall, exposed Ollama, file permissions, reboot pending, Flask debugger |
| **Internet exposure** | every Tailscale Serve/Funnel endpoint (host app, extra `tailscaled` sockets, Docker sidecars): public URLs, public URLs pointing at nothing, the same app public twice | same |
| **Docker** | — | privileged containers, mounted Docker socket, ports published on all addresses, risky capabilities, host network, floating image tags |
| **AI guard** | prompt injection in files your AI agents read (incl. invisible Unicode tag smuggling, hidden HTML), MCP config audit (unpinned `npx`, shell servers, plaintext keys), Ollama/Open WebUI/LM Studio reachable on the LAN | same |

Known-bad hashes: add one SHA-256 per line to `rules/bad_hashes.txt`.
YARA: `pip install yara-python` in the venv and drop `.yar` files in `rules/`.

**Confidence labels.** `confirmed` means direct evidence. `likely` means strong indicators. `heuristic` means a
pattern match; these are tagged **[VERIFY]** in the CLI and GUI. Don't act on a [VERIFY] finding until you
know what the item is.

## Accounts and sign-in

* **Users tab** (admins): permanent admin/view-only accounts, and **temporary** view-only accounts
  (1 h / 24 h / 7 d) that expire on their own. Revoke, extend, unlock, reset (`RESET`) and delete (`DELETE`).
* **Two-factor is mandatory** for every account (TOTP authenticator app, QR enrollment on first sign-in,
  each code usable once). 3 failures in 15 minutes lock the account for 15 minutes.
* View-only is enforced by the server: every change is refused with 403 and logged.
* Upgrading from the single-password console: the old password becomes user **`admin`**, who is asked to
  set up two-factor at the next sign-in.
* To reach the GUI through Tailscale Serve/Funnel, name the public host: `--public-host <name>.ts.net --trust-proxy`.
* Demo console for showing Aegida to people off your tailnet: see `demo/DEMO.md`.

## AI agents tab (agentic security)

Every AI agent, model server and MCP tool on each machine, in one view:

* **Connection map:** what can reach each agent (internet, tailnet, LAN) and what it uses (models across hosts, tools, the internet).
* **Memory & context:** RAM, loaded models with their context windows and GPU memory, and what each agent remembers on disk. Memory is scanned for planted instructions.
* **Posture grade A–F:** 18 built-in rules mapped to OWASP Agentic Top 10 (ASI) and LLM Top 10. Add your own rules in the GUI.
* **Fixes:** one-click, or automatic for fix types you allow (low-risk and reversible only).

From a terminal: `sudo /usr/local/bin/aegida-agent agents`. Design and threat mapping: `docs/AGENTIC_SECURITY.md`.

### Models on disk

Each full scan lists model files in model caches and server folders (Hugging Face, LM Studio, Ollama, ComfyUI, `~/models`,
`/opt`, `/srv`, plus any `model_roots` in `agent.json`). GGUF, safetensors, PyTorch/pickle, ONNX and Keras are recognised
by their bytes, not their names; only headers are read.

Pickle-based files (`.pt`, `.bin`, `.ckpt`, `.pkl`) run the imports they name when loaded. Aegida lists those imports with
`pickletools` and **never unpickles anything**. A file that would run `os`/`subprocess`/`eval`-style code becomes a high
finding with a quarantine action. World-writable model files are flagged too. macOS privacy-protected folders (Desktop,
Documents, Downloads) are skipped so a scan never triggers a permission prompt.

```bash
aegida-agent models                 # what's on disk, unsafe ones first
aegida-agent models --root ~/models --json
```

### Network AI services (off by default)

With network discovery on, each full scan looks for AI services on the host's **own** networks: its private LAN
(clipped to a /24) and online Tailscale peers. It never scans public addresses, the whole tailnet range, or the host itself.
It tries 10 AI ports (Ollama, LM Studio, vLLM, Open WebUI, AnythingLLM, LiteLLM, n8n, Gradio, ComfyUI…). An open port
gets at most a few plain GETs (`/api/tags`, `/v1/models`, `/`, MCP headers): no POSTs, no prompts, no logins. The scan is
rate-limited and stops after 2 minutes. A model API anyone on the LAN can use without a login is a high finding.

```bash
aegida-agent netscan --dry-run      # targets and ports only; probes nothing
sudo aegida-agent netscan --enable  # turn it on for this host (--disable to undo)
aegida-agent netscan                # one scan now
```

The console can't turn this on; it's a per-host choice made on that host.

### Controls (AI Risk Repository)

Posture checks and AI findings carry control IDs (e.g. `AGT-01`, `SUP-03`) from the
[AI Risk Repository](https://airiskrepo.com): 93 controls mapped to OWASP LLM Top 10 (2025 and 2026), OWASP Agentic
Top 10, MITRE ATLAS, NIST AI RMF, ISO 42001 and the EU AI Act. Click a control chip for its objective, framework
references, suggested tools, and where it fails in your fleet. The AI agents tab's **Control coverage** shows which
controls Aegida checks and which are left for policy and review.

The catalog is bundled and pinned (`rules/airisk/catalog.json`); nothing is fetched at runtime. Refresh it by hand with
`python3 tools/sync_airisk.py` (`--check` to compare without writing). Only the repository's curated files are used; its
model-generated risk text is left out. Attribution: AI Risk Repository / MIT AI Risk Repository (CC BY 4.0) and
MITRE ATLAS (Apache 2.0).

## Help from local AI models (off by default)

If you run models on your own computers, the Overview asks whether Aegida may use one. Nothing is contacted until an admin
says yes, picks a model and chooses what it may do:

| Permission | What happens |
|---|---|
| Explain a finding | **Explain with local AI** in a finding: what it is, why it can matter, what you can check |
| Status briefing | a short summary on the Overview every 6 hours, or when you click **New briefing** |
| Help with new alerts | when new medium or higher findings arrive, a sentence on why each matters and an order to look at them |

Aegida looks for Ollama, LM Studio, llama.cpp, LocalAI, vLLM, Docker Model Runner, Jan, GPT4All, KoboldCpp and Text Generation
WebUI on their usual ports on the console's computer. You can also enter the address of one on your Tailscale network.
**Turn off** on the Overview stops it at once and deletes what the model wrote. Turning it on or off is recorded in Activity.

- **The model only writes text.** It gets no tools, and its code path can't queue commands or change findings, severities, rules
  or baselines. Aegida's own detection works the same with or without it. In the alert list Aegida's severity comes first,
  and a finding the model skips is still listed.
- **Attackers can write what it reads** (log lines, file names). Text that Aegida recognises as prompt injection is not sent at
  all. Answers that contain commands, instructions to an AI or advice to ignore an alert are held back, and links are
  removed. A cleverly worded text can still make an answer misleading, so go by the finding itself.
- **Data stays with you.** Only this computer and Tailscale addresses are allowed, with no proxies or redirects. Ollama's cloud
  models are refused and checked again before every request. With other servers Aegida can't always tell a model that runs
  elsewhere, so pick one you know is local. Known forms of passwords and keys are removed before sending.
- Not available in the demo console. Code: `aegida_console/local_ai.py`.

## Search

The box at the top of the console (shortcut `/`) searches every host: AI agents, model files, network AI services, open
findings and controls. Words must all match. Filters:

| Filter | Example | Matches |
|---|---|---|
| `host:` | `host:gpu` | host name (part) |
| `kind:` | `kind:model_server` | agent kind, or finding category |
| `model:` | `model:llama` | models an agent serves or uses, model files, models a network service lists |
| `format:` | `format:pickle` | model file format |
| `unsafe:` | `unsafe:true` | model files that would run code when loaded |
| `control:` | `control:AGT-01` | agents failing it, findings tagged with it, the control itself |
| `ref:` | `ref:LLM06` | OWASP/ATLAS refs; follows the LLM Top 10 2025 ↔ 2026 renumbering |
| `atlas:` | `atlas:AML.T0051` | MITRE ATLAS technique |
| `grade:` `severity:` `scope:` `auth:` `type:` | `scope:lan auth:none` | as named |

View-only accounts can search. Queries are capped at 200 characters.

## Network tab (routers, watch-only)

Off by default. Turn it on for **one** always-on host per network (your server at home):

```
sudo aegida-agent routers                 # look now; changes nothing
sudo aegida-agent routers --enable        # check at every full scan
sudo aegida-agent routers --add 192.168.1.250   # a router in access-point mode that doesn't show up on its own
```

It finds the default gateway, routers that answer UPnP discovery, and LAN devices with a router maker's hardware
prefix. It reads only what a router shows without signing in: model, firmware and internet status from Netgear's
`/currentsetting.htm`, OpenWrt from its admin page redirect, and whether UPnP answers. **No router passwords, no
logins, no changes.** Findings (category `router`): UPnP on, admin page only on plain HTTP, internet reported down,
a new router since the last scan, firmware changed, firmware unchanged for 180+ days. Search with `kind:router`.

### Signing in to routers

Give the checking host a router's admin login and Aegida reads much more and can fix things:

```
sudo aegida-agent routers --login 192.168.1.1      # asks for username + password (hidden), checks them, stores them
sudo aegida-agent routers --logins               # which routers have a login (never shows the password)
sudo aegida-agent routers --logout 192.168.1.1
```

- **Where the login lives:** only on that host, encrypted with `systemd-creds` bound to the machine and its TPM chip
  (`/var/lib/aegida/router-creds/`). Never sent to the console, never in findings, logs or fix records. Each
  router's certificate is pinned at login; a different certificate later is refused.
- **Netgear (stock firmware)**, via the API the Nighthawk app uses: connected devices, Wi-Fi and guest Wi-Fi security
  mode (never the Wi-Fi password), firmware update availability. Fixes: guest Wi-Fi off, firmware update. Its API has
  no switch for UPnP, WPS or remote management: Aegida lists the admin-page steps. Signing in through the API may
  sign you out of the router's web page.
- **OpenWrt**, via ubus: Wi-Fi security, WPS, UPnP, SSH, admin page and firewall settings, Wi-Fi clients, release.
  Fixes: UPnP off, WPS off, HTTPS admin, SSH keys only (only offered if a key is installed), WPA2 (AES). Changes use
  OpenWrt's apply-with-rollback: if Aegida can't reach the router afterwards, the router undoes the change itself.
- **Firmware updates** are never automatic and can't be undone: you type the router's model to approve. Refused if
  the internet is down, another router was updated in the last 24 hours, or one is running. Netgear downloads and
  checks its own image; for OpenWrt, Aegida picks the image for the exact board and checks its sha256 against the
  official list before uploading. OpenWrt updates stay within the release series (24.10.x); a new series is reported
  for you to do by hand.
- **New devices** on the network are reported once; "Mark known" in the Network tab quiets them.

Switches and config backups are planned: see `docs/NETWORK_ROADMAP.md`.

## Shells tab (live shell monitoring)

Every shell on every agent, updated every few seconds, kept for 30 days:

* **When it started and ended**: start time from the process itself; end time accurate to one sample (5 s by default).
* **Where it came from**: SSH (with the client address, also for shells inside tmux/screen started over SSH), mosh,
  local terminal, app/IDE, cron or a service manager, and the suspicious ones: web server, database, network socket
  (reverse/bind shell).
* **Whether it's persistent**: *Persistent* (inside tmux/screen/zellij/dtach/abduco, survives a dropped connection),
  *Detached* (re-parented to init/launchd with no terminal: nohup, setsid, disown), *Service* (cron/systemd/launchd),
  or *Session* (ends with its terminal/SSH connection).
* SSH connections with no shell under them (port forwards, sftp, `ssh host cmd`) are listed too.
* Flags: shell binary outside system folders, connection from a public address, detached root shell, socket on stdin/stdout.

The agent queues start/end events on disk while the console is unreachable and sends them later. Shells that
live less than one sample can be missed. Settings in `agent.json`: `"shell_interval": 5`, `"shell_monitor": false` to turn it off.
From a terminal: `sudo /usr/local/bin/aegida-agent shells`.

## Front door tab (IDS/IPS)

The console's **Front door** tab shows the WAF and rate limiting on your server, updated about once a minute
by the agent running there:
- **Status:** the service, WAF mode (detection-only or blocking), which apps are behind it, and whether
  automatic bans (CrowdSec) are installed.
- **24-hour numbers:** requests, visitors, WAF-flagged requests, would-block hits, rate-limited (429)
  and server errors (5xx).
- **Hourly charts** of requests by app and WAF hits; hover for the exact numbers.
- **Tables:** per-app figures, top WAF rules, top flagged IPs, and the latest WAF events.

- **Bait pages (optional):** made-up secrets at paths like `/.env`, served by Chicane. Shows who took them and whether a
  fake secret came back. Off until you run `frontdoor.sh decoys on <app>`; see `frontdoor/README.md`.

The agent reads only the new lines in `/var/log/caddy/*.log` each minute and copes with log rotation.

## Web attack visibility

Aegida reads nginx/Apache logs and **Caddy JSON logs** (`/var/log/caddy/*.log`), including the
**Coraza WAF audit log**. A Flask debugger behind a public Funnel URL is rated critical, even though the
app itself listens on 127.0.0.1. For putting a WAF in front of the public apps on your server, see `frontdoor/README.md`.

## STIG tab (compliance)

Once a day, each agent checks its machine against the matching STIG (security settings guide) and lists what fails.
**Scanning changes nothing. Applying is one rule at a time, each with its own approval**; there is no "apply all", and
STIG rules can't be put on automatic.

| Machine | Checked against | Needs |
|---|---|---|
| macOS 27 | DISA's macOS 27 STIG, 162 rules, from the macOS Security Compliance Project | nothing |
| openSUSE Leap 16 | SCAP Security Guide's general-purpose profile, 517 rules. **Not a DISA STIG**: DISA has none for Leap | `sudo zypper install openscap-utils` |
| anything else, phones, Windows | not covered | |

The approval window shows what will change, what it may break, how to undo it and the exact script. Then the agent:
1. checks the rule again, and refuses if the script isn't the one you saw;
2. saves `/etc` and the kernel settings, services and permissions the rule touches, in a root-only folder on that machine;
3. runs the rule's published script and checks the rule again. If it still fails, or `sshd -t` / `visudo -c` reject the
   result, everything is put back.

**Revert** on the Fixes tab restores what that one rule changed. It refuses if the same files changed again since.

Many rules stay **by hand**, with the reason shown: they could lock you out (smart cards, PAM), cut off Docker or Tailscale
(IP forwarding, strict reverse-path filtering), change disks, boot or encryption, or can't be put back exactly. On a Mac,
about half the STIG can only be set by a configuration profile. A STIG is written for government offices, so expect many
failures you'll want to leave alone: **Dismiss** records a rule as an accepted exception.

From a terminal: `sudo aegida-agent stig scan`, `aegida-agent stig`, `sudo aegida-agent stig off`. To scan more or less often,
set `"stig_hours"` in `agent.json`. Content and licenses: `rules/stig/NOTICE.md`.

## Fixing vulnerabilities

Findings in the **Vulnerabilities** category come with a fix plan: the exact settings that will change,
the commands, and warnings. Open one, click **Review & approve…**, read the plan, and type `APPLY_FIX`.
Applied fixes appear on the **Fixes** tab; reversible ones have a **Revert** button (type `REVERT`).

How each fix is kept safe:
1. The console can only name a fix from the built-in catalog below. It can't send commands, so a stolen
   console session can't run code on your machines.
2. Right before applying, the agent re-checks the system. If the plan differs from what you approved, it refuses.
3. It records the "before" state, applies the fix, and re-checks. If any step fails, it rolls back what it already changed.
4. SSH changes are validated with `sshd -t` and confirmed with `sshd -T`. If the new values aren't in effect,
   it rolls back. If no SSH keys exist, password login is left on so you can't be locked out.
5. The firewall fix allows every port that's currently in use (plus Tailscale) *before* it turns the firewall on.

| Fix | Machine | Undo | Notes |
|---|---|---|---|
| Turn on firewall / stealth mode | Mac | yes | |
| Re-enable Gatekeeper | Mac | yes `[VERIFY]` | newer macOS may ask in System Settings to disable again |
| Automatic security updates | Mac | yes | restores the exact previous values |
| Disable guest account | Mac | yes | |
| Turn off Remote Login (SSH *into* the Mac) | Mac | yes | SSH from the Mac to your server isn't affected |
| Install pending macOS updates | Mac | **no** | never restarts the Mac for you |
| Install security updates (zypper/dnf/apt) | your server | **no** | openSUSE snapper snapshots can roll back `[VERIFY]`; never reboots |
| Harden sshd | your server | yes | drop-in file, so your main config is untouched |
| Kernel/network sysctl hardening | your server | yes | leaves forwarding/rp_filter alone for Tailscale |
| Turn on firewall (firewalld/ufw) | your server | yes | keeps in-use ports + trusts tailscale0 |
| Bind Ollama to Tailscale/localhost | your server | yes | `[VERIFY]` nothing on your LAN needs Ollama directly |
| Fix shadow / SSH host key permissions | your server | yes | |

Report-only (no safe automatic fix, instructions shown instead): SIP disabled, FileVault off, outdated
Homebrew packages, no firewall installed, reboot pending, **Flask debugger reachable** (remote code
execution; critical if reachable from the network), and the Flask dev server exposed to the network.

CLI: `sudo aegida-agent act <finding-id>` applies, `aegida-agent fix list` and `sudo aegida-agent fix revert <id>`.

## Install: MacBook (console + agent)

```bash
cd aegida
sudo ./install/install-macos.sh --remote-agents   # drop --remote-agents if it's only this Mac
```
1. Open <http://127.0.0.1:8765/> and set the admin password (12+ characters).
2. **+ Add agent**, then run the local command it shows (ends in `--start`).
3. Optional: give `/usr/local/aegida/venv/bin/python` **Full Disk Access** (System Settings → Privacy &
   Security) so the keylogger collector can read the TCC permission database. Without it, that check is
   reported as skipped and nothing breaks.
4. When macOS asks whether Python may accept incoming connections, allow it. That's port 8766, used by the server's agent.

## Install: server (agent only)

```bash
scp -r aegida you@server:/tmp/ && ssh you@server
cd /tmp/aegida && sudo ./install/install-linux.sh
sudo aegida-agent scan                      # report only; changes nothing
```
Then in the GUI, click **+ Add agent** and run the *server* command it shows on the server. The command
includes `--fingerprint` (which pins the console's certificate) and `--start`.

Use the Mac's `.local` name (`scutil --get LocalHostName`) or give the Mac a DHCP reservation.
Because the agent pins the certificate fingerprint, an IP change doesn't break trust.
When your Mac is asleep, the server keeps scanning and saves its reports locally. They upload once the console is reachable again.

## Install: Android phone

A small app reports a phone's security state (updates, screen lock, risky apps and settings) over Tailscale. It reads
no messages, calls, location or browsing, and whoever holds the phone can pause it. See `android/README.md`.

## Install: Windows computers

One file, `windows/aegida-setup.exe` (Windows 10 or 11, 64-bit), adds a read-only background service and a window that
shows whoever uses the computer what is reported. Paste a setup link from **+ Add agent** into it. See `windows/README.md`.

## Updating

Unzip the new version anywhere and re-run the same installer. It detects the existing install, keeps your
enrollment, baseline, quarantine and console database, and restarts the running agent.

```bash
sudo bash install/install-macos.sh --remote-agents   # Mac
sudo bash install/install-linux.sh                   # server
```

### Upgrading from Sentinel

Aegida was called Sentinel. Running the new installer over a Sentinel install migrates it in place:

| | Sentinel | Aegida |
|---|---|---|
| Mac install / command | `/usr/local/sentinel`, `sentinel-agent` | `/usr/local/aegida`, `aegida-agent` |
| Mac services | `com.sentinel.agent`, `com.sentinel.console` | `com.aegida.agent`, `com.aegida.console` |
| Mac data | `/Library/Application Support/Sentinel`, `~/.sentinel-console` | `.../Aegida`, `~/.aegida-console` |
| Linux | `/opt/sentinel`, `/var/lib/sentinel`, `sentinel-agent.service` | `/opt/aegida`, `/var/lib/aegida`, `aegida-agent.service` |

The data folders are **moved**, not copied, so enrollment, baseline, quarantine, fix records and the console database
(with its TLS certificate) carry over. Agents keep their pinned fingerprint; nothing needs re-enrolling. The old files
are removed only after the new services pass a health check. If one fails, the installer prints the rollback commands
and leaves a `MIGRATED-TO-AEGIDA` note.

Kept on purpose: hardening drop-ins that fixes already wrote (`*-sentinel-hardening.conf`, `50-sentinel-bind.conf`) keep
their names so their revert records still work. `SENTINEL_*` environment variables are still read for one release.
Everyone signs in to the console once more (the session cookie was renamed).

## Daily use

1. **First scan → review → Rebaseline.** The first scan lists everything, including normal OS items.
   Look through the HIGH and MEDIUM findings. Then press **Rebaseline** (you type `BASELINE` to confirm).
   From then on, *New since baseline only* shows just what changed. A new LaunchAgent or systemd unit
   showing up there is exactly what you're watching for.
2. **Acting.** Open a finding, click **Review & approve…**, and type the action word (`QUARANTINE_FILE`, etc.).
   The console signs the command with a key that's never sent over the network after enrollment.
   Before acting, the agent checks the signature, rejects replays, and re-checks that the
   file hash or process name still matches what it detected.
3. **Undo.** The Quarantine tab has a **Restore** button (type `RESTORE`), which puts the file back with its original permissions.
4. **Dismiss** findings you've confirmed are benign. The Activity tab shows every command and an audit log.

CLI equivalents (no GUI needed):
```bash
sudo aegida-agent scan [--deep] [--min medium] [--all] [--json]
sudo aegida-agent baseline          # typed BASELINE gate
sudo aegida-agent act <finding-id>  # typed action-word gate
sudo aegida-agent quarantine list | restore <qid>
```

## Injection defences (SQL and prompt injection)

**Aegida's own console**
- Every API request is checked before it runs (`aegida_console/validate.py`): each route has a fixed list of fields,
  types, lengths and allowed values; unknown fields are refused.
- Free-text fields (login username, notes, rule titles) are screened for SQL injection and prompt injection. A hit is
  refused (HTTP 400), recorded in Activity as `attack_blocked` (route, field, reason, a short excerpt, never a
  password), counted on the Overview, and the sender is locked out for 10 minutes after 3 attempts. Your own Mac
  (loopback) is recorded but never locked out.
- Not screened on purpose: passwords and codes (a password may contain `' OR 1=1 --`; secrets are never scanned or
  logged), search (searching your findings for attack text is normal, and search never reaches SQL or a model), and
  custom-rule conditions (a rule that detects "ignore previous instructions" has to contain it).
- The SQL itself binds every value with `?`; `tests/test_sql_safety.py` fails the build if any query is ever built
  from values. SQLite runs with `trusted_schema=OFF`, `cell_size_check=ON` and the defensive flag.
- Aegida only sends text to an AI model if you turn on a local one (see "Help from local AI models"), and that model has
  no way to act, so prompt injection can't take Aegida over. The other risk is people or AI agents reading its findings, which quote attacker-written text: such findings are tagged (`evidence._injection`,
  `evidence._hidden_chars`) and shown with a warning, and the API sends `X-Aegida-Untrusted-Content` telling AI
  readers that finding text is data, not instructions.

**Your hosts and sites**
- One detector (`aegida_agent/injection.py`) covers web logs (SQL injection now gets its own label), AI agents'
  memory and instruction files, and MCP server configs (new check: "Tool config carries instructions to the AI").
  It decodes URL-encoded and base64-wrapped payloads and finds zero-width, bidirectional and tag characters.
- Front door: the Front door tab shows attacks by type (SQL injection, XSS, command injection, …) and by site, and
  Aegida raises findings when the firewall is switched to detect-only, when a site gets 20+ SQL-injection attempts in
  an hour, and when a SQL-injection request was flagged but not blocked and the site answered with success.
- `frontdoor.sh` adds rule 100100, which logs prompt-injection phrases (never blocks on its own: chat apps' visitors
  may type them), and optional stricter checks (OWASP paranoia level 2) on login pages of the sites you list in
  `FRONTDOOR_STRICT_LOGIN` in `local.conf`. Both apply the next time you run `sudo bash frontdoor/frontdoor.sh install`.

## Security design (what an auditor would ask)

- The **GUI binds to loopback only** and rejects non-loopback `Host` headers (a DNS-rebinding defense). Remote agents
  get a *separate* TLS listener that serves only `/api/agent/*`.
- **Admin password**: scrypt (PBKDF2 fallback); 8 failed logins → 10-minute lockout; HttpOnly SameSite=Strict
  session cookie + CSRF token on every POST; strict CSP; all finding text is rendered as text, never HTML
  (findings contain attacker-controlled strings).
- **Enrollment** codes are one-time, expire in 15 minutes, and are stored hashed.
- **Two secrets per agent**: a bearer token for transport and an HMAC key for signing commands. Stealing the token
  doesn't let anyone forge a quarantine or kill command. Commands expire after 1 hour and can't be replayed.
- **Actions re-validate** before running. They refuse if the file hash changed or the PID was reused, and they never
  kill pid 1, launchd, systemd, or sshd. Quarantine moves the file and sets mode 000; it never deletes.
- **The console never receives secret values**: the MCP audit reports env variable *names* only.

## Limits (read these)

- This is **detection plus manual response**, not an EDR. It doesn't block anything in real time, and it doesn't see
  kernel-level rootkits. A root-level attacker can tamper with the agent itself. Use it alongside FileVault, the macOS
  firewall, SSH key-only auth, `fail2ban` or `sshd` `MaxAuthTries`, and patching.
- Scans are periodic (every 6h by default, or on demand). Fast in-and-out activity between scans shows up only if
  it leaves persistence, files, log entries, or listeners behind.
- **Windows** computers use the separate read-only client in `windows/`; it has been tested under Wine, not on real Windows
  yet. The Windows collectors inside `aegida_agent/` are untested and not used by it.
- The macOS collectors were written against Apple's documented tools (`codesign`, `sfltool`, `log`, the TCC schema)
  but the automated tests run on Linux. **[VERIFY]** the first Mac scan: check the collector status on the agent card
  and any warnings it shows.
- STIG fixes were tested on an openSUSE Leap 16 container, without real systemd, auditd or SELinux. **The Mac rules have
  not been run on a Mac yet**: start with a low-risk one and check that Revert works.
- Keylogger detection on macOS means *auditing who has the permission*. A legitimate app with Input Monitoring
  looks the same as a malicious one, so review the list once, then rebaseline.

## Tests

```bash
python3 -m unittest tests.test_core tests.test_fixes tests.test_exposure tests.test_frontdoor_stats   # detectors, signing, actions, fixes, exposure/docker/logs
python3 tests/rehearse_frontdoor.py   # front-door runbook against stand-ins
CADDY_SRC=... CHICANE_SRC=... python3 tests/live_decoys.py   # bait pages with real Caddy and Chicane
python3 -m unittest tests.test_stig       # STIG tab: what may be applied, one approval per rule, exact undo
python3 -m unittest tests.test_local_ai   # local AI models: permission, staying local, hostile answers
python3 tests/e2e.py                  # console + pinned TLS + enrollment + approve/quarantine/restore + negative cases
python3 -m unittest tests.test_catalog tests.test_model_discovery tests.test_ai_netscan tests.test_search tests.test_migration
python3 tests/phone_e2e.py            # the Android app's code against a real console (needs a JDK, see android/README.md)
python3 tests/windows_e2e.py          # the Windows client's code against a real console (needs Go)
python3 tests/agents_e2e.py           # AI inventory, rules, auto-fix, search and catalog routes (--serve keeps it up)
```

## Files

```
aegida_agent/   collectors/{persistence,keylogger,files,network,auth,ai_guard}.py, actions.py, cli.py
aegida_agent/   model_discovery.py, ai_netscan.py, controls_map.py (check -> control IDs)
aegida_console/ server.py (stdlib HTTP), db.py (SQLite), static/ (GUI), catalog.py, search.py, local_ai.py
android/          phone app: src/, build.sh, README.md
windows/          Windows client: *.go, checks.ps1 (the PowerShell checks), build.sh, README.md
install/          install-macos.sh, install-linux.sh  (both support --uninstall), lib-migrate.sh
rules/            bad_hashes.txt, *.yar, airisk/catalog.json (pinned AI Risk Repository catalog)
tools/            sync_airisk.py (refresh the catalog by hand)
                  sync_stig.py (refresh rules/stig/ by hand)
```

## License

Copyright (C) 2026-2027 the Aegida authors.

Aegida is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as
published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. It comes
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. The full text
is in [LICENSE](LICENSE). `SPDX-License-Identifier: GPL-3.0-or-later`

Bundled data and the other software Aegida uses keep their own licenses: see [THIRD_PARTY.md](THIRD_PARTY.md).
