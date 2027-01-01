# Aegida demo: show it to someone who isn't on your tailnet

## What it is
A second, separate Aegida console with a made-up fleet of 18 machines (Linux, Windows, macOS, a Raspberry Pi)
and ~90 findings, published with Tailscale Funnel so anyone with the link can reach the sign-in page.

| | Real console | Demo console |
|---|---|---|
| Port | 127.0.0.1:8765 | 127.0.0.1:8775 |
| Data | `~/.aegida-console` | `~/.aegida-demo` |
| Agent listener (talks to real machines) | yes | **none**: refused at startup with `--demo` |
| Commands (scan, fix, quarantine) | sent to agents | simulated: marked done after a few seconds, nothing runs |
| Reachable from | your tailnet | the internet (Funnel, port 8443) |

The demo has nothing about your real machines in it. Attacker IPs come from the documentation ranges
(192.0.2.x, 198.51.100.x, 203.0.113.x). The CVEs are real; which fake host "has" them is invented.

## Sign-in security
- Every account must set up an authenticator app (TOTP) before it can sign in. There is no way to skip it.
- A code works once (replay is refused). 3 wrong passwords/codes in 15 minutes lock the account for 15 minutes.
- Per-address throttle: 8 failures in 10 minutes blocks that address for 10 minutes.
- Unknown usernames and wrong passwords get the same answer after the same amount of work.
- Sessions: HttpOnly + SameSite=Strict + Secure (over Funnel), CSRF token on every change,
  30 min idle timeout, 8 h maximum, ended immediately when the account is revoked, reset or expires.
- First-run admin setup only works from a browser on the machine itself, never over Funnel.
- Host-header allow-list (DNS-rebinding defense), HSTS over Funnel, strict CSP, no `innerHTML`.
- Everything is in the audit log (Activity tab), including refused view-only actions.

## Users tab (admins only)
- Create **temporary** accounts for 1 hour, 24 hours or 7 days. They're always **view-only** (the server
  refuses every change, not just the page) and stop working on their own.
- The one-time password is shown once, with a "Copy sign-in details" button.
- Per account: Revoke access (ends their sessions now), Enable, Extend, Unlock, Reset (new password +
  2FA cleared, type `RESET`), Delete (type `DELETE`). You can't lock out the last admin.

## Runbook (on the Mac)
```bash
cd aegida
./demo/run-demo.sh setup          # once: venv + demo fleet
./demo/run-demo.sh start
open http://127.0.0.1:8775/       # create YOUR admin account + scan the QR with your authenticator
#   Users tab -> username "guest", Temporary: 24 hours -> Create user -> Copy sign-in details
./demo/run-demo.sh funnel-on      # type PUBLIC; prints https://<mac>.<tailnet>.ts.net:8443/
# ... afterwards:
./demo/run-demo.sh funnel-off
./demo/run-demo.sh stop
```
Send your guest the link and the username, and the one-time password by a different channel if you can (text vs email).
They need an authenticator app on their phone. The Mac has to stay awake while the link is in use.
To host it somewhere that's always on, run the same commands on your server (it works on Linux too).

## Good things to click during the walk-through
- **Findings -> category Shells**: the new shell detection. `build-runner-01` tells a whole story:
  a typosquatted npm package's postinstall dropped a renamed copy of bash (`kworkerd`) in `/tmp/.cache/.x`
  and wired it to a TCP connection; three findings (reverse-shell one-liner, socket-bound shell, renamed
  shell) each catch it by a different method.
- `web-prod-01`: web scanner -> upload -> PHP web shell -> php-fpm spawning `sh` running recon.
- `jump-01`: SSH brute force that *succeeded*. `dc-01`: Zerologon, PrintNightmare, encoded PowerShell via WMI.
- Open any finding: severity + confidence ([VERIFY] for heuristics), MITRE ATT&CK IDs, evidence, and the
  gated action (typed confirmation; in the demo the "agent" completes it after a few seconds).
- Sign in as the guest in a private window to show that a view-only account is refused server-side.
