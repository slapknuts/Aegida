# Third-party data and software

Aegida itself is GPL-3.0-or-later. Everything below keeps its own license; all of them may be combined with GPLv3.

## Included in this repository

`rules/airisk/catalog.json`, trimmed and rearranged by `tools/sync_airisk.py` (changes: fields shortened or left out):

| Part | From | License |
|---|---|---|
| Controls, tools and mappings | [AI Risk Repository](https://airiskrepo.com) by Frederic Rohrer ([source](https://github.com/Frohrer/ai-risk-repo)) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| The risks those controls map to | [MIT AI Risk Repository](https://airisk.mit.edu/) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| ATLAS tactics, techniques and mitigations | [MITRE ATLAS](https://atlas.mitre.org/), copyright 2021-2026 MITRE ([source](https://github.com/mitre-atlas/atlas-data)) | Apache 2.0 (`rules/airisk/LICENSE-ATLAS`) |
| Names and numbers of the OWASP risks | [OWASP GenAI Security Project](https://genai.owasp.org/): Top 10 for LLM Applications (2025, 2026) and Top 10 for Agentic Applications (2026) | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |

`rules/stig/`, prepared by `tools/sync_stig.py` (changes are listed in `rules/stig/NOTICE.md`):

| Part | From | License |
|---|---|---|
| `macos27.json` | [macOS Security Compliance Project](https://github.com/usnistgov/macos_security) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); US Government parts are public domain |
| `opensuse16.json`, `ssg-opensuse16-ds.xml.xz` | [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | BSD-3-Clause (`rules/stig/LICENSE-ComplianceAsCode`) |

The posture rules in `aegida_agent/agent_inventory.py` were written for Aegida and use the same OWASP names and numbers.

## Ideas and methods from others (no code copied)

| What | From | License |
|---|---|---|
| Bait pages: `frontdoor/decoys.yaml` is written for [Chicane](https://github.com/manifold-security/chicane) and uses its format | Manifold Security, Inc. | Apache 2.0 |
| The fixed session ID that Netgear's router API expects (`aegida_agent/netgear_soap.py`) is also documented by [pynetgear](https://github.com/MatMaul/pynetgear) | Paulus Schoutsen and contributors | MIT |

## Downloaded when you install or build (not in this repository)

| Software | Used for | License |
|---|---|---|
| [psutil](https://github.com/giampaolo/psutil), [qrcode](https://github.com/lincolnloop/python-qrcode) | agent and console | BSD-3-Clause |
| [Caddy](https://github.com/caddyserver/caddy), [coraza-caddy](https://github.com/corazawaf/coraza-caddy) with the [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset), [caddy-ratelimit](https://github.com/mholt/caddy-ratelimit) | front door | Apache 2.0 |
| [OpenSCAP](https://github.com/OpenSCAP/openscap) (you install it from your distribution; Aegida runs it as a separate program) | STIG scans on Linux | LGPL-2.1-or-later |
| [Chicane](https://github.com/manifold-security/chicane) | bait pages | Apache 2.0 |
| [walk](https://github.com/lxn/walk), [win](https://github.com/lxn/win), [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) | Windows client | BSD-3-Clause |
| [go-winres](https://github.com/tc-hib/go-winres) (build tool) | icon and version details of the Windows client | 0BSD |
| [android-all](https://github.com/robolectric/robolectric) from Robolectric (build tool, not in the app) | compiling the phone app | Apache 2.0 (Android), MIT (Robolectric) |
| [yara-python](https://github.com/VirusTotal/yara-python) (optional, you install it) | scanning files with your own YARA rules | Apache 2.0 |
| [go-ole](https://github.com/go-ole/go-ole), [govaluate](https://github.com/Knetic/govaluate) | Windows client | MIT |

If you pass on a built `aegida-setup.exe`, it contains the Windows client libraries above: include their license texts and
offer Aegida's source, as the GPL asks.

## Programs Aegida works with

Ollama, LM Studio, llama.cpp, Open WebUI, Docker, Tailscale, CrowdSec, OpenWrt and the other programs Aegida looks for or talks to
are separate projects with their own licenses. Aegida includes none of their code. Their names belong to their owners, and
none of the projects on this page endorses Aegida.
