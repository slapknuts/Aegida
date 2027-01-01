"use strict";
// Network tab: routers. Without a login: watch-only. With a login stored on the checking agent
// (sudo aegida-agent routers --login IP): devices, Wi-Fi security, firmware status and fixes. Switches come later.

async function renderNetwork() {
  const body = $("net-body");
  const d = await api("/api/ui/network");
  clear(body);
  const anySigned = d.routers.some((r) => r.signed_in);
  body.append(el("div", { class: "fd-head" }, el("h2", { text: "Routers" }),
    el("span", { class: "muted small", text: d.watching.length
      ? `checked by ${d.watching.join(", ")} at each full scan · ${anySigned ? "signed in with logins stored encrypted on that host" : "watch-only"}` : "" })));
  if (!d.routers.length) {
    body.append(el("div", { class: "empty" },
      el("p", { text: d.watching.length ? "No routers found yet."
        : "No router results yet. If you've already turned router checks on, results appear within a few minutes of that host's next full scan. Otherwise, turn them on for one always-on host on the LAN:" }),
      d.watching.length ? null : el("pre", { text: "sudo aegida-agent routers            # look now, changes nothing\nsudo aegida-agent routers --enable   # check at every full scan" }),
      el("p", { class: "muted small", text: "A router in access-point mode may not show up on its own: add it with  sudo aegida-agent routers --add 192.168.1.x" })));
    return;
  }
  const issues = d.routers.reduce((n, r) => n + (r.issues || []).filter((i) => i.severity !== "info").length, 0);
  const devices = d.routers.reduce((n, r) => n + ((r.details || {}).devices || []).length, 0);
  const updates = d.routers.filter((r) => ((r.details || {}).firmware || {}).update).length;
  const kpi = (n, l, sub) => el("div", { class: "fd-kpi" }, el("div", { class: "n", text: n }), el("div", { class: "l", text: l }), sub ? el("div", { class: "d muted small", text: sub }) : null);
  body.append(el("div", { class: "fd-kpis" },
    kpi(String(d.routers.length), "Routers", d.routers.map((r) => r.role).join(" · ")),
    kpi(String(issues), "Issues", issues ? "see below" : "none"),
    anySigned ? kpi(String(devices), "Connected devices", "as the routers report them") : null,
    anySigned ? kpi(String(updates), "Firmware updates", updates ? "available" : "all current") : null));
  d.routers.forEach((r) => body.append(routerCard(r)));
  body.append(el("p", { class: "muted small", text: "Switches and config backups are planned for later (docs/NETWORK_ROADMAP.md)." }));
}

function routerCard(r) {
  const dt = r.details || {};
  const name = [r.vendor, r.model || dt.model].filter(Boolean).join(" ") || r.os || "Router";
  const admin = [r.https_admin ? "HTTPS" : null, r.http_admin ? "plain HTTP" : null].filter(Boolean).join(" + ") || "–";
  const fw = dt.firmware || {};
  const login = r.signed_in ? el("span", { class: "tag ag-t-gated", text: "signed in" })
    : el("span", { class: "tag", title: r.login_error || "No login stored on the checking host", text: r.login_error ? "login failed" : "not signed in" });
  const card = el("div", { class: "card net-router" },
    el("div", { class: "net-head" }, el("h3", { text: name }), el("span", { class: "tag", text: r.role }), login,
      r.upnp === true || (dt.upnp || {}).on ? el("span", { class: "tag ag-t-warn", text: "UPnP on" })
        : r.upnp === false || (dt.upnp && dt.upnp.installed) ? el("span", { class: "tag ag-t-gated", text: "UPnP off" })
        : el("span", { class: "tag", title: dt.kind === "netgear" ? "Netgear's API can't read UPnP; check it in the admin page" : "The checking host's firewall drops UPnP replies, so this couldn't be checked", text: "UPnP unknown" })),
    el("div", { class: "kv" },
      el("div", { class: "k", text: "Address" }), el("div", { class: "mono", text: `${r.ip}${r.name ? "  (" + r.name + ")" : ""}` }),
      el("div", { class: "k", text: "Software" }), el("div", { text: [r.os, r.firmware || (dt.release || {}).version].filter(Boolean).join(" · ") || "–" }),
      fw.current ? el("div", { class: "k", text: "Firmware" }) : null,
      fw.current ? el("div", { class: fw.update ? "st-bad" : "st-good", text: fw.update ? `${fw.current} → ${fw.latest} available` : `${fw.current} (latest)` }) : null,
      r.internet ? el("div", { class: "k", text: "Internet" }) : null, r.internet ? el("div", { class: r.internet.toLowerCase() === "up" ? "st-good" : "st-bad", text: r.internet }) : null,
      el("div", { class: "k", text: "Admin page" }), el("div", { text: admin }),
      el("div", { class: "k", text: "Hardware" }), el("div", { class: "mono small", text: [r.mac, r.maker_hint].filter(Boolean).join(" · ") || "–" }),
      el("div", { class: "k", text: "Seen by" }), el("div", { class: "small", text: `${r.seen_by} · ${ago(r.seen_at)}` })));
  if (!r.signed_in) {
    card.append(el("p", { class: "muted small", text: r.login_error ? `Sign-in problem: ${r.login_error}` : "Sign in to see devices, Wi-Fi security and firmware status, and to fix things. On the checking host run:" }),
      el("pre", { text: `sudo aegida-agent routers --login ${r.ip}` }));
  }
  const wifi = Object.entries(dt.wifi || {});
  if (wifi.length) {
    card.append(el("h4", { text: "Wi-Fi" }), el("div", { class: "kv" }, ...wifi.flatMap(([band, w]) => [
      el("div", { class: "k", text: band }),
      el("div", { class: w.weak && w.enabled !== false ? "st-bad" : "", text: `${w.ssid ? w.ssid + " · " : ""}${w.mode}${w.weak ? " (weak)" : ""}${w.enabled === false ? " · off" : ""}` })])));
  }
  const fixes = r.fixes || [];
  if (fixes.length) {
    card.append(el("h4", { text: "Fixes" }), el("div", { class: "net-fixes" }, fixes.map((f) => {
      const ev = f.evidence || {};
      return el("div", { class: "net-fix" },
        el("span", { class: `pill ${ev.risk === "high" ? "high" : ev.risk === "medium" ? "medium" : "low"}`, text: `${ev.risk || "low"} risk` }),
        el("b", { text: f.title }), el("span", { class: "muted small", text: ev.reversible ? "can be undone" : "can't be undone" }),
        el("button", { text: "Review…", onclick: () => openFinding(f) }));
    })));
  }
  const iss = r.issues || [];
  card.append(iss.length ? el("div", { class: "net-issues" }, iss.map((i) => el("div", { class: "ag-check" },
    el("div", { class: "ag-chead" }, el("span", { class: `pill ${i.severity}`, text: i.severity }), el("b", { text: i.title })),
    i.fix ? el("div", { class: "small", text: `Fix: ${i.fix}` }) : null,
    i.notes ? el("div", { class: "small muted", text: i.notes }) : null)))
    : el("div", { class: "st-good small", text: "✓ nothing to flag" }));
  const devs = dt.devices || [];
  if (devs.length) {
    const sorted = devs.slice().sort((a, b) => (a.known - b.known) || (b.first_seen || 0) - (a.first_seen || 0));
    card.append(el("h4", { text: `Connected devices (${devs.length})` }),
      el("table", { class: "grid net-devs" },
        el("thead", {}, el("tr", {}, ...["Name", "Address", "Hardware", "Link", "First seen", ""].map((h) => el("th", { text: h })))),
        el("tbody", {}, sorted.map((v) => el("tr", { class: v.known ? "" : "net-unknown" },
          el("td", { text: v.name || v.model || "—" }), el("td", { class: "mono small", text: v.ip || "—" }),
          el("td", { class: "mono small", text: v.mac }), el("td", { class: "small", text: [v.link, v.ssid].filter(Boolean).join(" · ") || "—" }),
          el("td", { class: "small", text: v.first_seen ? ago(v.first_seen) : "—" }),
          el("td", {}, r.agent_id ? el("button", { class: "ghost", text: v.known ? "Known ✓" : "Mark known",
            onclick: () => markKnown(r, v) }) : null))))));
  }
  return card;
}

async function markKnown(r, v) {
  try {
    await api("/api/ui/router-known", { method: "POST", body: { agent_id: r.agent_id, router_ip: r.ip, mac: v.mac, known: !v.known } });
    toast(v.known ? "Marked unknown; takes effect at the next scan" : "Marked known; it won't be reported as new again");
    setTimeout(() => { if (VIEW === "network") renderNetwork(); }, 1500);
  } catch (e) { toast(e.message); }
}
