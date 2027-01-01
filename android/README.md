# Aegida for Android

A small app that checks a phone's security settings and reports problems to the console, over Tailscale or home Wi-Fi.
It is visible on the phone, shows what it found and exactly what it sent, and whoever holds the phone can pause or
disconnect it. It only reads: it can't change, lock, wipe or locate the phone.

## What it checks

| Check | Severity |
|---|---|
| Security update older than 180 days / a year | medium / high |
| No screen lock, storage not encrypted, Play Protect off **[VERIFY]**, wireless debugging, signs of root **[VERIFY]**, user-added certificate | high |
| USB debugging, remote-control app installed (AnyDesk, TeamViewer, RustDesk…), app from outside an app store | medium |
| App with accessibility or device-admin access | medium; high if it isn't from a store |
| App that reads notifications, or is the keyboard or messaging app | low; high if it isn't from a store |
| Tailscale off, developer options on | low |

Apps that came with the phone are skipped. **Never read:** messages, calls, contacts, photos, location, browsing; the app
doesn't ask for those permissions (`AndroidManifest.xml`). Only apps with a finding are named in a report.

## Install (Samsung, One UI)

1. Update the console first: `sudo bash install/install-macos.sh --remote-agents`.
2. Copy `aegida-phone.apk` (from the [latest release](https://github.com/slapknuts/aegida/releases/latest)) to the phone (Tailscale's share menu, or a USB cable).
3. On the phone, turn off **Settings > Security and privacy > Auto Blocker**; it blocks apps from outside the stores.
4. Open the file from **My Files**, allow My Files to install apps, tap **Install**.
5. Turn Tailscale on. In the console, click **+ Add agent**; under **③ On an Android phone**, scan the QR code with the
   phone, or copy the link into the app. Links work once, for 15 minutes.
6. In the app, tap **Agree and connect**, then **Let it run in the background** and **Keep it on when unused**.
7. Turn **Auto Blocker** back on, and take back My Files' permission to install apps.

It checks in about every 15 minutes and scans every 6 hours; Android stretches this while the phone sleeps. If the
console is off, the newest report is kept and sent later. "Scan now" is dropped if the phone doesn't check in within an hour.

## Security

- The setup link pins the console's certificate, and the app refuses links to addresses outside home and Tailscale networks.
- Commands are signed. The phone accepts only `scan` and `rebaseline`, whoever signs the command.
- The token and signing key stay in the app's private storage and are left out of backups.

## Build and test

`build.sh` lists what it needs (Ubuntu packages; no Android Studio). The signing key is in `android/signing/`, which Git
ignores. **Back it up:** without it, an update means uninstalling the app and connecting again. For a new version, raise
`VERSION` in `Agent.java`.

```bash
AEGIDA_KEY_PASS=$(cat android/signing/aegida-phone.keystore.pass) android/build.sh android/signing/aegida-phone.keystore android/aegida-phone.apk
python3 tests/phone_e2e.py          # the app's own Java against a real console
```
