"use strict";
// Shells page: every shell on every agent, live, with where it came from and whether it outlives its session.
// Process names, command lines, users and addresses come from the agents and may be attacker-controlled:
// rendered with textContent via el()/svg(), never innerHTML.

const SH_ORIGIN_COLOR = {
  ssh: "var(--s1)", mosh: "var(--s1)", "local terminal": "var(--s3)", "app / IDE": "var(--ram)",
  multiplexer: "var(--s4)", detached: "var(--waf)", cron: "var(--s2)", "service manager": "var(--s2)", "app server": "var(--s2)",
  "web server": "var(--crit)", database: "var(--crit)", "network socket": "var(--crit)", unknown: "var(--info)",
};
const SH_PERSIST = {
  multiplexer: ["Persistent", "st-warn", "Inside a terminal multiplexer: keeps running after the connection drops and can be reattached"],
  detached: ["Detached", "st-warn", "Re-parented to init/launchd with no terminal (nohup, setsid, disown): survives logout"],
  service: ["Service", "muted", "Started by cron, systemd or launchd: runs with nobody logged in"],
  session: ["Session", "muted", "Ends when its terminal or SSH connection closes"],
};
const SH_FAST_MS = 3000;
let SH = null, SH_TIMER = null;

const shDur = (s) => {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
};
const shTime = (ts) => {
  if (!ts) return "–";
  const d = new Date(ts * 1000), today = new Date().toDateString() === d.toDateString();
  return today ? d.toLocaleTimeString() : d.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
};
const shLive = (s) => s.ended === null || s.ended === undefined;
function shHostStale(h, now) { return !h.at || now - h.at > Math.max(30, (h.interval || 5) * 6); }

// ------------------------------------------------------------------ filters (static controls in index.html)
["sh-host", "sh-origin", "sh-window", "sh-show", "sh-persist", "sh-inter", "sh-nested"].forEach((id) =>
  $(id).addEventListener("change", () => (id === "sh-window" ? renderShells() : drawShells())));
$("sh-q").addEventListener("input", () => drawShells());

function shFiltered() {
  const host = $("sh-host").value, origin = $("sh-origin").value, show = $("sh-show").value, q = $("sh-q").value.toLowerCase();
  return SH.sessions.filter((s) =>
    (!host || s.agent_id === host) &&
    (!origin || (origin === "ssh" ? ["ssh", "mosh"].includes(s.origin) : origin === "flagged" ? (s.risk || []).length : s.origin === origin)) &&
    (show === "all" || (show === "live" ? shLive(s) : !shLive(s))) &&
    (!$("sh-persist").checked || ["multiplexer", "detached"].includes(s.persistence)) &&
    (!$("sh-inter").checked || s.interactive) &&
    ($("sh-nested").checked || !s.nested) &&
    (!q || [s.user, s.shell, s.cmdline, s.remote, s.tty, s.via, s.origin, String(s.pid), shHostName(s.agent_id)].join(" ").toLowerCase().includes(q)));
}
function shHostName(id) { const h = (SH && SH.hosts.find((x) => x.agent_id === id)); return h ? h.hostname : id; }

// ------------------------------------------------------------------ load + live loop
async function renderShells() {
  SH = await api(`/api/ui/shells?hours=${encodeURIComponent($("sh-window").value)}`);
  SH.skew = Date.now() / 1000 - SH.now;       // console clock vs this browser
  const sel = $("sh-host"), cur = sel.value;
  clear(sel).append(el("option", { value: "", text: "All hosts" }), ...SH.hosts.map((h) => el("option", { value: h.agent_id, text: h.hostname })));
  sel.value = SH.hosts.some((h) => h.agent_id === cur) ? cur : "";
  drawShells();
  shStartFast();
}
function shStartFast() {
  clearInterval(SH_TIMER);
  SH_TIMER = setInterval(() => {
    if (VIEW !== "shells") { clearInterval(SH_TIMER); SH_TIMER = null; return; }
    if (signedIn() && document.visibilityState === "visible" && $("modal").classList.contains("hidden")) renderShells().catch(() => {});
  }, SH_FAST_MS);
}
const shNow = () => Date.now() / 1000 - ((SH && SH.skew) || 0);

// ------------------------------------------------------------------ draw
function drawShells() {
  if (!SH) return;
  // rebuilding empties the page for a moment; hold its height and the reader's place so a 3 s refresh doesn't jump
  const host = $("sh-body"), sc = document.scrollingElement, y = sc.scrollTop;
  host.style.minHeight = `${host.offsetHeight}px`;
  try { shDraw(); } finally { host.style.minHeight = ""; if (sc.scrollTop !== y) sc.scrollTop = y; }
}
function shDraw() {
  const now = shNow(), rows = shFiltered(), live = rows.filter(shLive);
  const body = clear($("sh-body"));

  // freshness per host: is each machine's monitor actually reporting?
  const status = el("div", { class: "sh-hosts" });
  SH.hosts.forEach((h) => {
    const stale = shHostStale(h, now);
    const n = SH.sessions.filter((s) => s.agent_id === h.agent_id && shLive(s)).length;
    status.append(el("span", { class: `sh-host ${stale ? "stale" : "on"}`, title: h.at ? `last report ${when(h.at)}` : "no shell reports yet" },
      el("i", { class: stale ? "" : "pulse" }), h.hostname,
      el("span", { class: "muted", text: !h.at ? " · waiting for agent update" : stale ? ` · last report ${ago(h.at)}` : ` · ${n} live` })));
  });
  body.append(el("div", { class: "fd-head" }, el("h2", { text: "Live shells" }),
    el("span", { class: "muted small", text: `refreshing every ${SH_FAST_MS / 1000}s · agents sample every ${(SH.hosts.find((h) => h.interval) || {}).interval || 5}s` })), status);
  if (!SH.hosts.some((h) => h.at)) {
    body.append(el("div", { class: "empty" }, "No shell data yet. Shell monitoring starts once each agent runs the version with the shell monitor (restart the agent after updating)."));
    return;
  }

  const kpi = (n, l, cls, onclick) => el("div", { class: `fd-kpi ${onclick ? "click" : ""}`, onclick },
    el("div", { class: `n ${cls || ""}`, text: fmtN(n) }), el("div", { class: "l", text: l }));
  const winLabel = $("sh-window").selectedOptions[0].textContent;
  body.append(el("div", { class: "fd-kpis" },
    kpi(live.length, "Live now"),
    kpi(live.filter((s) => ["ssh", "mosh"].includes(s.origin)).length, "Live over SSH", "", () => { $("sh-origin").value = "ssh"; drawShells(); }),
    kpi(live.filter((s) => ["multiplexer", "detached"].includes(s.persistence)).length, "Persistent", "st-warn", () => { $("sh-persist").checked = true; drawShells(); }),
    kpi(live.filter((s) => s.interactive).length, "Interactive"),
    kpi(rows.filter((s) => (s.risk || []).length).length, "Flagged", rows.some((s) => (s.risk || []).length) ? "st-bad" : "", () => { $("sh-origin").value = "flagged"; $("sh-show").value = "all"; drawShells(); }),
    kpi(rows.filter((s) => s.started >= now - SH.hours * 3600).length, `Started · ${winLabel}`)));

  body.append(shTimeline(rows, now));

  const tb = el("tbody");
  const sorted = rows.slice().sort((a, b) => (shLive(b) - shLive(a)) || ((b.risk || []).length - (a.risk || []).length) || (b.started - a.started));
  sorted.slice(0, 1000).forEach((s) => {
    const isLive = shLive(s), p = SH_PERSIST[s.persistence] || SH_PERSIST.session;
    const who = el("td", {}, el("span", { class: "sh-origin" }, el("i", { style: `background:${SH_ORIGIN_COLOR[s.origin] || "var(--info)"}` }), s.origin),
      s.remote ? el("div", { class: "mono muted", text: s.remote }) : s.via ? el("div", { class: "muted small", text: s.via }) : null);
    const shell = el("td", {}, el("span", { class: "mono", text: `${s.shell} ` }), el("span", { class: "muted small", text: `pid ${s.pid}` }));
    if (s.kind === "ssh") shell.append(el("span", { class: "tag", text: "no shell" }));
    if (!s.interactive && s.kind !== "ssh") shell.append(el("span", { class: "tag", text: "script" }));
    if (s.nested) shell.append(el("span", { class: "tag", text: "nested" }));
    (s.risk || []).length && shell.append(el("span", { class: "tag sh-risk", title: s.risk.join("\n"), text: `⚠ ${s.risk.length}` }));
    tb.append(el("tr", { class: `click ${isLive ? "" : "sh-ended"}`, onclick: () => openShell(s) },
      el("td", {}, isLive ? el("span", { class: "sh-state live" }, el("i", { class: "pulse" }), "live")
                          : el("span", { class: "sh-state", title: `ended ${when(s.ended)}`, text: "ended" })),
      el("td", { text: shHostName(s.agent_id) }), el("td", { text: s.user || "?" }), shell, who,
      el("td", {}, el("span", { class: `ustat ${p[1]}`, title: p[2], text: p[0] + (s.multiplexer ? ` · ${s.multiplexer}` : "") })),
      el("td", { class: "mono muted", text: (s.tty || "–").replace("/dev/", "") }),
      el("td", { class: "small", title: when(s.started), text: shTime(s.started) }),
      el("td", { class: "small sh-num", text: shDur((isLive ? now : s.ended) - s.started) + (isLive ? "" : "") }),
      el("td", { class: "small muted", text: isLive ? "" : shTime(s.ended) })));
  });
  body.append(el("h2", { text: `Sessions (${fmtN(rows.length)})` }),
    el("table", { class: "grid sh-table" },
      el("thead", {}, el("tr", {}, ["State", "Host", "User", "Shell", "Origin", "Persistence", "TTY", "Started", "Running for", "Ended"].map((h) => el("th", { text: h })))),
      tb));
  if (!rows.length) body.append(el("div", { class: "empty", text: "No shells match these filters." }));
}

// Swimlane: one bar per session from start to end (or now). Live bars end in a pulse; flagged bars have a red edge.
function shTimeline(rows, now) {
  const W = Math.max(520, ($("sh-body").clientWidth || 900) - 30), L = 120, R = 14, T = 8, lane = 9, gap = 3;
  const t0 = now - SH.hours * 3600, x = (t) => L + Math.max(0, Math.min(1, (t - t0) / (now - t0))) * (W - L - R);
  const box = el("div", { class: "fd-chart viz-root" }, el("h3", { text: "When shells ran" }));
  const legend = el("div", { class: "fd-legend" });
  [["ssh", "SSH / mosh"], ["local terminal", "Terminal"], ["app / IDE", "App / IDE"], ["multiplexer", "Multiplexer"], ["detached", "Detached"], ["service manager", "Cron / service"], ["network socket", "Web/DB/socket (suspicious)"]]
    .forEach(([k, l]) => legend.append(el("span", {}, el("i", { style: `background:${SH_ORIGIN_COLOR[k]}` }), l)));
  box.append(legend);
  // pack bars into lanes per host, newest sessions first, so overlapping shells stack instead of hiding each other
  const pick = rows.filter((s) => (s.ended || now) >= t0).sort((a, b) => a.started - b.started).slice(-160);
  const hosts = [...new Set(pick.map((s) => s.agent_id))];
  const bars = [], labels = [];
  let y = T;
  hosts.forEach((hid) => {
    const lanes = [];
    pick.filter((s) => s.agent_id === hid).forEach((s) => {
      const a = x(s.started), b = Math.max(a + 3, x(shLive(s) ? now : s.ended));
      let i = lanes.findIndex((end) => end + 2 < a);
      if (i < 0) { i = lanes.length; lanes.push(0); }
      lanes[i] = b;
      bars.push({ s, a, b, y: y + i * (lane + gap) });
    });
    labels.push({ y, h: Math.max(1, lanes.length) * (lane + gap), name: shHostName(hid) });
    y += Math.max(1, lanes.length) * (lane + gap) + 10;
  });
  const H = Math.max(y, 40) + 22;
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": `Shell sessions over the last ${SH.hours} hours, one bar per session` });
  const ticks = 6;
  for (let i = 0; i <= ticks; i++) {
    const t = t0 + ((now - t0) * i) / ticks, xx = x(t);
    g.append(svg("line", { x1: xx, x2: xx, y1: T - 4, y2: H - 20, stroke: "var(--grid)", "stroke-width": 1 }));
    const d = new Date(t * 1000);
    g.append(svg("text", { x: xx, y: H - 6, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle",
      text: i === ticks ? "now" : SH.hours > 48 ? d.toLocaleDateString([], { month: "short", day: "numeric" }) : d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) }));
  }
  labels.forEach((l) => g.append(svg("text", { class: "lbl", x: 0, y: l.y + Math.min(l.h, 24) / 2 + 3, text: l.name.length > 16 ? l.name.slice(0, 15) + "…" : l.name })));
  const tip = tooltip(box);
  bars.forEach(({ s, a, b, y: yy }) => {
    const r = svg("rect", { x: a, y: yy, width: b - a, height: lane, rx: 2, fill: SH_ORIGIN_COLOR[s.origin] || "var(--info)",
      opacity: shLive(s) ? 1 : 0.55, stroke: (s.risk || []).length ? "var(--crit)" : "none", "stroke-width": 1.5, class: "sh-bar" });
    r.addEventListener("mousemove", (ev) => {
      clear(tip).append(el("div", {}, el("b", { text: `${s.shell} · pid ${s.pid} · ${s.user || "?"}` })),
        el("div", { class: "muted", text: `${shHostName(s.agent_id)} · ${s.origin}${s.remote ? " from " + s.remote : ""}` }),
        el("div", { text: `${shTime(s.started)} → ${shLive(s) ? "running" : shTime(s.ended)} (${shDur((shLive(s) ? now : s.ended) - s.started)})` }),
        el("div", { class: "muted", text: (SH_PERSIST[s.persistence] || SH_PERSIST.session)[0] + (s.multiplexer ? ` · ${s.multiplexer}` : "") }));
      const br = box.getBoundingClientRect(); placeTip(tip, box, ev.clientX - br.left, ev.clientY - br.top);
    });
    r.addEventListener("mouseleave", () => tip.classList.add("hidden"));
    r.addEventListener("click", () => openShell(s));
    g.append(r);
    if (shLive(s)) g.append(svg("circle", { cx: b, cy: yy + lane / 2, r: 3, fill: "var(--ok)", class: "sh-pulse" }));
  });
  if (!bars.length) g.append(svg("text", { x: L, y: T + 14, text: "No shells in this window" }));
  box.append(g);
  if (rows.filter((s) => (s.ended || now) >= t0).length > pick.length) box.append(el("div", { class: "muted small", text: `Showing the ${pick.length} most recent sessions; narrow the filters to see others.` }));
  return box;
}

// ------------------------------------------------------------------ detail drawer
function openShell(s) {
  const now = shNow(), isLive = shLive(s), p = SH_PERSIST[s.persistence] || SH_PERSIST.session;
  $("d-title").textContent = `${s.shell} (pid ${s.pid}) on ${shHostName(s.agent_id)}`;
  const b = clear($("d-body"));
  const kv = (k, v, cls) => [el("div", { class: "k", text: k }), v instanceof Node ? el("div", {}, v) : el("div", { class: cls || "", text: v ?? "–" })];
  b.append(el("div", { class: "kv" },
    ...kv("State", isLive ? `live · running for ${shDur(now - s.started)}` : `ended after ${shDur(s.ended - s.started)}`),
    ...kv("Started", when(s.started)), ...(isLive ? [] : kv("Ended", `${when(s.ended)} (±${SH.hosts.find((h) => h.agent_id === s.agent_id)?.interval || 5}s)`)),
    ...kv("User", s.user), ...kv("Origin", s.origin + (s.via ? ` (${s.via})` : "")),
    ...kv("From", s.remote, "mono"), ...kv("Terminal", s.tty || "none", "mono"),
    ...kv("Persistence", `${p[0]}${s.multiplexer ? " · " + s.multiplexer : ""}: ${p[2]}`),
    ...kv("Interactive", s.interactive ? "yes" : "no (run by a program)"),
    ...kv("Binary", s.exe, "mono"), ...kv("Session id", s.sid, "mono")));
  if ((s.risk || []).length) b.append(el("h2", { text: "Why it stands out" }), el("ul", { class: "reasons" }, s.risk.map((r) => el("li", { text: r }))));
  b.append(el("h2", { text: "Command line" }), el("pre", { text: s.cmdline || "–" }));
  if ((s.chain || []).length) b.append(el("h2", { text: s.kind === "ssh" ? "Processes under this connection" : "Started by (nearest first)" }), el("pre", { text: s.chain.join("\n") }));
  b.append(el("p", { class: "muted small", text: "This page only watches. To stop a suspicious shell, use the Kill action on its finding (Findings → Shells), which runs after the next scan or a Scan now." }));
  $("drawer").classList.remove("hidden");
}
