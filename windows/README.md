# Aegida for Windows

A small program that checks a Windows computer's security settings every 6 hours and reports problems to the console, over
Tailscale or home Wi-Fi. It runs as a background service and has a window (Start menu > **Aegida**) that shows what it found
and exactly what it sent. Whoever is signed in can pause it. It only reads: it has no code to change, lock or control the
computer, and the console can only ask it to scan or rebaseline.

Needs 64-bit Windows 10 or 11.

## What it checks

| Check | Severity |
|---|---|
| Malware that Defender found and that is still active | critical |
| Windows version without security updates, no antivirus running, firewall off, UAC off, updates turned off | high |
| Lock-screen, sign-in or WMI hooks, a trusted root certificate with its key on the computer **[VERIFY]**, files like `invoice.pdf.exe` | high |
| No Windows update for 60 / 120 days | medium / high |
| Remote-control programs (AnyDesk, TeamViewer, RustDesk…), Remote Desktop, SMB 1, Guest account, saved sign-in password, out-of-date antivirus | medium |
| Folders the antivirus ignores, changed hosts file, web proxy, many failed sign-ins, risky open ports | medium to high |
| Known keyloggers and spying programs | high |
| Unsigned programs running from folders any program can write to **[VERIFY]** | medium to high |
| Programs, services and tasks that start by themselves | info (signed), low, or higher if something looks wrong |
| Drive not encrypted, Secure Boot off, Tamper Protection off, restart pending, Tailscale off | low |
| Administrator accounts | info, so a new one stands out |

**Never read:** messages, email, passwords, web history, keystrokes, the screen, or what's inside files. In Downloads and on
the Desktop it looks at file names only. Installed programs are compared with lists on the computer; only matches and
programs that start by themselves are named in a report. A program's command line is included, as Windows stores it.

Settings of people who aren't signed in aren't loaded by Windows, so their start-up programs are checked the next time they are.

## Install

1. Update the console first: `sudo bash install/install-macos.sh --remote-agents`.
2. Install Tailscale on the computer and sign in. In its tray menu, turn on **Preferences > Run unattended** so it stays
   connected when nobody is signed in.
3. Copy `aegida-setup.exe` (from the [latest release](https://github.com/slapknuts/aegida/releases/latest)) to the computer (USB stick, or Tailscale's file sending) and open it.
   - **"Windows protected your PC"**: the file isn't signed with a paid certificate. Choose **More info > Run anyway**.
   - **Smart App Control blocked it**: there is no exception for one program. It has to be turned off under Windows
     Security > App & browser control > Smart App Control settings, which lowers protection for every program, and Aegida
     won't start if it's turned back on.
   - An antivirus may flag it for the same reason. Compare the file's SHA-256 with the one `build.sh` printed before allowing it.
4. In the console, click **+ Add agent**, copy the link under **④ On a Windows computer**, and paste it into the window.
   Each computer needs its own link; a link works once, for 15 minutes.
5. Give the computer a name you'll recognize and press **Agree and install**. An administrator has to approve.

After the first scan, look through the findings in the console, then press **Rebaseline** so only changes stand out.

From an administrator Terminal: `aegida-setup.exe install --link "LINK" --name "Kitchen laptop"`.

**Update:** open the newer `aegida-setup.exe` and press Update. **Remove:** Settings > Apps > Aegida > Uninstall.

## Security

- The setup link pins the console's certificate, and links to addresses outside home and Tailscale networks are refused.
- Commands are signed. Only `scan` and `rebaseline` are accepted, whoever signs the command.
- Everything is in `C:\Program Files\Aegida`, which only administrators can write to. The token and signing key are in its
  `state` folder, readable by administrators and the system only; the client reports it if that protection is missing.
- The service runs as the system account, because several checks need it. `checks.ps1` in the same folder is every
  PowerShell command it runs.
- If the console is off, the newest report is kept and sent later.

## Build and test

```bash
windows/build.sh                     # on any computer with Go 1.24+; makes aegida-setup.exe
(cd windows && go test ./...)        # the rules
python3 tests/windows_e2e.py         # the client's own code against a real console
```

Tested so far: the above, plus install, service, window, pause, update and uninstall under Wine 9, and `checks.ps1` in
PowerShell 7 with stand-ins for Windows' commands. Not yet run on real Windows.
