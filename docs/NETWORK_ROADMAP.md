# Network roadmap: switches, router maintenance and hardening

Status (Dec 19, 2026): **Phase 3 (sign in, read) and Phase 4 (fixes, firmware updates) are built** for Netgear
stock firmware and OpenWrt; see the README's "Signing in to routers". Phases 1–2 below are still planned.

Original status: **planned, not built.** What exists today (Dec 2026) is the watch-only routers area: the Network tab and
`aegida-agent routers`. This document is the plan for when Aegida grows past one home network.

## Where we are

| Built | How |
|---|---|
| Find routers on the LAN | default gateway, SSDP gateway answers, router-maker hardware prefixes, `routers --add IP` |
| Identify them | Netgear stock firmware: `/currentsetting.htm` (model, firmware, internet status). OpenWrt: LuCI redirect |
| Flag risky settings | UPnP on; admin page on plain HTTP only; internet reported down |
| Track change | new router on the network; firmware changed; same firmware for 180+ days |
| Show | Network tab, router findings (category `router`), search `kind:router` |

The rules so far: **no router passwords, no logins, no changes.** It runs from one always-on host per network (your server).

Supported so far: Netgear stock firmware and OpenWrt.

## Phase 1: read more, still no passwords

Small, low risk; worth doing before anything that signs in.

1. **Firmware currency.** Compare the firmware with the vendor's latest release instead of "unchanged for 180 days".
   Netgear publishes release notes per model; OpenWrt publishes release versions. Needs a pinned, hand-refreshed list
   like `rules/airisk/catalog.json` (no runtime lookups), plus an EOL list (models no longer getting updates).
2. **Exposure from outside.** Is the router's admin page, or anything UPnP opened, reachable from the internet?
   Answerable only from outside: a check that runs from a cloud host or the demo's public node, never port-scanning
   from inside the LAN.
3. **UPnP port mappings.** List what UPnP has opened (IGD `GetGenericPortMappingEntry` is readable without a login
   on most routers). A mapping nobody expected is a finding by itself.
4. **New devices on the LAN.** Diff the neighbour table between scans; label by hardware prefix and reverse DNS.
   Allow-list known devices in the console.
5. **DNS sanity.** Does the router hand out the DNS servers you expect (DHCP option 6)? A changed DNS server is a
   classic router compromise sign.

## Phase 2: switches

Most managed switches speak SNMP; that's the common ground.

1. **Discovery:** LLDP/CDP neighbours from the host, plus SNMP `sysDescr` on candidates.
2. **SNMPv3 only**, read-only user, credentials stored encrypted on the agent that polls (not the console). Refuse
   v1/v2c except as a finding ("switch answers SNMP with community `public`").
3. **What to read:** model, firmware, uptime, port up/down and speed, MAC table (which device is on which port), VLANs.
4. **Findings:** default/weak SNMP community, unused ports enabled, management VLAN shared with user traffic,
   firmware out of date, a port flapping, an unknown MAC on a port that had a fixed device.
5. **View:** a port map per switch in the Network tab: what's plugged where, links to the host when Aegida knows it.

Netgear smart switches (GS3xx/GS7xx) mostly have SNMP; the cheapest "Plus" ones only have a web UI and a UDP
discovery protocol, so they'd get identification only.

## Phase 3: sign in to routers (read)

Only when Phase 1 isn't enough. Each step here adds a stored credential, so each needs its own threat model.

1. **Credentials:** per device, stored encrypted on the polling agent, entered there (`aegida-agent routers --login`),
   never sent to or shown by the console. A read-only account where the router supports one (OpenWrt: a user limited
   by rpcd ACLs; most Netgear stock firmware has a single admin account, so the console must say so).
2. **Netgear stock firmware:** the SOAP API the Nighthawk app uses (attached devices, settings, logs).
   Fragile across firmware versions: pin parsers to tested versions and degrade to watch-only otherwise.
3. **OpenWrt:** ubus over HTTPS (`/ubus`) with a session: board info, packages with known CVEs, firewall rules,
   wireless security, `dropbear` settings, uptime and logs.
4. **Config backup:** pull the config on each change, keep a short encrypted history, diff it in the console.
   "Someone changed the DNS servers / opened a port / added an admin" becomes a finding with the exact diff.

## Phase 4: change things (hardening and maintenance)

Same model as host fixes today: dry-run plan, typed confirmation, signed command, before-state recorded, one-click
revert, auto-fix only for low-risk reversible items. Network changes add one hard rule: **a change must never cut
off the path the agent uses to reach the router**; every apply has a timed auto-revert (like `commit confirmed`)
unless the agent can still reach the router and the internet afterwards.

Candidate fixes, roughly by risk:

| Fix | Risk |
|---|---|
| Turn off UPnP (then list mappings you need as forwards) | low; may break game consoles |
| Turn off WPS, remote management, legacy Wi-Fi security (WPA/TKIP) | low |
| Admin page HTTPS-only | low |
| Firmware update (download, verify, flash) | **high**: a failed flash bricks the router; approval only, never automatic, never during the hours you use the network |
| Firewall rule changes, VLANs, switch port shutdown | high: approval only, timed auto-revert required |

## Open questions

- More than one site? Then "one watching host per network" needs a network ID in the
  console.
- Other router systems: OpenWrt is far easier to support in Phases 3–4 than vendor stock firmware.
- Alerting: router findings go into the same findings list today; would push or email alerts be useful for
  "new device on the network" and "router DNS changed"?
