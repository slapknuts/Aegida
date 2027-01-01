"""Docker container risks.

  privileged container            high     (root on the host if the container is compromised)
  Docker socket mounted           high     (the container can start a privileged container = root on host)
  port published on all addresses medium   (Docker writes its own firewall rules; on many setups these
                                            sit in front of firewalld/ufw zone rules [VERIFY for your distro])
  powerful capabilities           medium   (SYS_ADMIN, SYS_PTRACE, ALL ...; NET_ADMIN on a Tailscale
                                            sidecar using kernel networking is expected -> low)
  host network                    low      (container sees and binds the host's interfaces directly)
  floating image tag              low      (:latest / :main / no tag change under you on the next pull)
"""
from __future__ import annotations

import json
import shutil

from ..model import Finding
from ..util import run

RISKY_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "ALL", "BPF", "PERFMON"}
FLOATING = {"latest", "main", "master", "stable", "edge", "nightly"}


def analyze(containers: list[dict]) -> list[Finding]:
    """Pure function over `docker inspect` output. Unit-tested."""
    out: list[Finding] = []
    for c in containers:
        name = (c.get("Name") or "").lstrip("/") or c.get("Id", "?")[:12]
        image = (c.get("Config") or {}).get("Image") or ""
        hc = c.get("HostConfig") or {}
        is_ts = "tailscale" in image.lower()
        env = (c.get("Config") or {}).get("Env") or []
        ts_userspace = any(e.strip().lower() in ("ts_userspace=true", "ts_userspace=1") for e in env)
        base = {"container": name, "image": image}

        if hc.get("Privileged"):
            out.append(Finding("docker", f"privileged:{name}", f"Container {name} runs privileged", "high",
                               "confirmed", {**base, "fix": "Remove `privileged: true`; grant only the specific "
                                                            "capabilities or devices it needs."},
                               mitre=["T1611"]))
        for m in c.get("Mounts") or []:
            src = m.get("Source") or ""
            if src.endswith("docker.sock") or src.endswith("podman.sock"):
                out.append(Finding("docker", f"docker_sock:{name}", f"Container {name} has the Docker socket mounted",
                                   "high", "confirmed",
                                   {**base, "mount": src, "rw": m.get("RW"),
                                    "fix": "Whoever controls this container controls Docker, i.e. root on the host. "
                                           "Remove the mount, or use a filtering socket proxy."},
                                   mitre=["T1611"]))
        for cport, binds in (hc.get("PortBindings") or {}).items():
            for b in binds or []:
                hip = (b or {}).get("HostIp") or ""
                if hip in ("", "0.0.0.0", "::"):
                    out.append(Finding("docker", f"published:{name}:{cport}:{b.get('HostPort')}",
                                       f"Container {name} publishes {cport} on all addresses (host port "
                                       f"{b.get('HostPort')})", "medium", "confirmed",
                                       {**base, "container_port": cport, "host_port": b.get("HostPort"),
                                        "why": "Docker's own firewall rules may admit this port even where "
                                               "firewalld/ufw would block it [VERIFY on this host].",
                                        "fix": f"Publish on 127.0.0.1 only (\"127.0.0.1:{b.get('HostPort')}:"
                                               f"{cport.split('/')[0]}\") and put a proxy or Tailscale Serve "
                                               "in front."},
                                       mitre=["T1133"]))
        caps = {x.upper().replace("CAP_", "") for x in (hc.get("CapAdd") or [])}
        bad = sorted(caps & RISKY_CAPS)
        if bad:
            out.append(Finding("docker", f"caps:{name}", f"Container {name} adds powerful capabilities: "
                               f"{', '.join(bad)}", "medium", "confirmed", {**base, "cap_add": sorted(caps)},
                               mitre=["T1611"]))
        if "NET_ADMIN" in caps and not (is_ts and not ts_userspace):
            out.append(Finding("docker", f"net_admin:{name}", f"Container {name} has NET_ADMIN", "low",
                               "confirmed", {**base, "note": "Expected for a Tailscale sidecar using kernel "
                                                            "networking; otherwise rarely needed."}))
        if hc.get("NetworkMode") == "host":
            out.append(Finding("docker", f"hostnet:{name}", f"Container {name} uses the host network", "low",
                               "confirmed", {**base, "note": "Anything it listens on is a host port; check it "
                                                            "binds 127.0.0.1 or is covered by the firewall."}))
        tag = image.rsplit(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
        if "@sha256:" not in image and (not tag or tag in FLOATING):
            out.append(Finding("docker", f"floating_tag:{name}", f"Container {name} uses a floating image tag "
                               f"({tag or 'none'})", "low", "confirmed",
                               {**base, "fix": "Pin a version tag (or digest) so updates happen when you choose."}))
    return out


def collect() -> list[Finding]:
    if not shutil.which("docker"):
        return []
    ids = run(["docker", "ps", "-q"], timeout=20).split()
    if not ids:
        return []
    raw = run(["docker", "inspect", *ids], timeout=60)
    try:
        data = json.loads(raw) if raw.strip() else []
    except json.JSONDecodeError:
        return []
    return analyze(data)
