# Front door for your server's public apps (Phase 3)

```
internet -> Funnel (sidecar, TLS) --PROXY v2--> Caddy 127.0.0.1:94xx -> Coraza WAF + rate limit -> app 127.0.0.1:PORT
```

| App | Sidecar | App port | Front door | Rate limit (per visitor) |
|---|---|---|---|---|
| app-one | app-one-ts | 8001 | 9443 | 300 req/min, 30 writes/min |
| app-two | app-two-ts | 8002 | 9444 | 300 req/min, 30 writes/min |
| app-three | app-three-ts | 8003 | 9445 | 60 req/min, 10 writes/min |
| app-four | app-four-ts | 8004 | 9446 | 60 req/min, 10 writes/min |

Why PROXY protocol: through Funnel every visitor arrives from your server itself, so per-IP rate limits and
bans can't tell visitors apart. With `--tls-terminated-tcp --proxy-protocol=2`, Funnel hands Caddy the real
visitor IP.

## Runbook (on your server)

Copy the `frontdoor` folder to your server (it's in the Aegida zip), then:

```bash
sudo bash frontdoor/frontdoor.sh check
```
Read-only. Shows each sidecar's Funnel, where its `serve.json` lives on the host, and that each app answers.

```bash
sudo bash frontdoor/frontdoor.sh install
```
Downloads Caddy with the WAF and rate-limit modules and checks the modules are present. Writes the config,
validates it with `caddy validate` before starting anything, runs Caddy as a sandboxed service on
127.0.0.1 only, and tests every app through its front door. **Nothing public changes in this step.**
The WAF starts in **detection-only** mode: it logs, it doesn't block.

```bash
sudo bash frontdoor/frontdoor.sh cutover app-four
```
One app at a time; start with the least important one. It backs up the live config and `serve.json`,
switches the Funnel to the front door, then requires that every public relay answers the same as before
**and** that the front-door log shows a real visitor IP. If either check fails, it switches back by
itself. On success it saves the new config into the sidecar's `serve.json`, so a container restart
keeps it.

After each cutover, check from your phone with Tailscale **off**, and sign in to make sure logins still work.

```bash
sudo bash frontdoor/frontdoor.sh rollback app-four
```
Restores the direct Funnel and the original `serve.json`.

After about a week of detection-only, check what the WAF flagged:
```bash
sudo aegida-agent scan --only auth
```
WAF hits from **your own** normal use are false positives. Tune the rules for them
before blocking. Then:
```bash
sudo bash frontdoor/frontdoor.sh enforce
```
`detect` switches back.

## Bait pages (Chicane)

Scanners and AI attack agents ask every site for `/.env`, `/.git/config`, `/.aws/credentials` and the like. With bait
on, those paths answer with made-up secrets from [Chicane](https://github.com/manifold-security/chicane) (Apache-2.0)
instead of a 403, and Aegida shows who took them and whether a fake secret comes back.

```bash
sudo bash frontdoor/frontdoor.sh install              # once after updating: Aegida starts counting requests for bait paths
sudo bash frontdoor/frontdoor.sh decoys check         # read-only: does any app really serve one of these paths?
sudo bash frontdoor/frontdoor.sh decoys on app-four   # one site at a time
sudo bash frontdoor/frontdoor.sh decoys off app-four  # back to the firewall's 403
```

- **Only the paths in `decoys.yaml` go to Chicane.** Every other request takes the same route as before. `decoys on`
  refuses a site that really serves one of the paths, and switches back by itself if the bait or the home page
  doesn't answer as expected.
- **Off means watching:** the paths go to the app and firewall as usual, and the Front door tab counts who asks.
- **Chicane is boxed in:** pinned release checked against its SHA-256, its own throwaway user, 127.0.0.1 only, and
  systemd blocks it from every other address. Visitors' cookies are not passed to it. If it stops, bait paths answer 404.
- **The firewall logs but doesn't block bait paths** on sites with bait on (a 403 would give the bait away). Those
  requests can't reach the app. All other paths are blocked as before.
- **Not used:** Chicane's "shadow writes" (fake replies to form posts). They need all traffic to go through it and can
  swallow a real visitor's form post.
- "Fake secret used" only sees secrets tried on bait paths, not on your real login pages. The address is matched from
  the access log by time, page and browser string.
- Changing `decoys.yaml`: keep the `# bait-paths:` line in step, then run `decoys on` again.

## What's verified and what isn't

- `tests/live_decoys.py` runs the generated config with real Caddy, Coraza, rate limiting and the real Chicane release.
- `tests/rehearse_frontdoor.py` runs the whole runbook against stand-ins for Docker, Tailscale, Caddy and the public relays:
  the gates, backups, `serve.json` persistence, real-IP check, automatic rollback on failure, enforce/detect, and that
  `install` changes nothing public.
- It has run on one real Linux server with systemd and SELinux. Other distributions are untested `[VERIFY]`.
- `install` validates the config before using it, and `cutover` checks through the public relays and rolls back if a
  check fails, so a difference on your machine should stop the step instead of taking a site down.
