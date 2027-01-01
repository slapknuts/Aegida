"use strict";
// AI agents page: inventory, connection map, memory & context, posture rules, automatic fixing.
// Everything shown here came from the agents and may contain attacker-influenced text
// (process names, file names, tool names): rendered with textContent only, never innerHTML.

const KIND_LABEL = { model_server: "Model server", chat_ui: "Chat app", ai_app: "AI app", coding_agent: "Coding agent",
  desktop_agent: "Desktop agent", orchestrator: "Orchestrator", mcp_server: "MCP server", memory_system: "Memory system" };
const STORE_KINDS = ["instructions", "memory", "history", "database", "models"];
const STORE_COLOR = { instructions: "var(--s1)", memory: "var(--s2)", history: "var(--s3)", database: "var(--s4)", models: "var(--waf)" };
const STORE_LABEL = { instructions: "Standing instructions", memory: "Saved memory", history: "Conversation history", database: "Chat / RAG database", models: "Model weights" };
const GRADE_CLS = { A: "st-good", B: "st-good", C: "st-warn", D: "st-bad", F: "st-bad" };
const GRADE_VAR = { A: "var(--ok)", B: "var(--ok)", C: "var(--med)", D: "var(--high)", F: "var(--crit)" };
const STATUS_ICON = { pass: "✓", warn: "!", fail: "✕", info: "i" };
const STATUS_CLS = { pass: "st-good", warn: "st-warn", fail: "st-bad", info: "muted" };
let AG = null, AG_SIG = { rules: "", auto: "" };

const bytes = (n) => {
  if (n === null || n === undefined) return "–";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; let v = Number(n);
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
};
const dur = (s) => !s ? "–" : s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${Math.round(s / 86400)} d`;
const tokens = (n) => !n ? "–" : n >= 1000 ? `${Math.round(n / 1024)}K tokens` : `${n} tokens`;
function gradeBadge(g, score) {
  return el("span", { class: `ag-grade ${GRADE_CLS[g] || ""}`, title: score !== undefined ? `${score}/100` : "" }, g || "?");
}
function statusChip(st) { return el("span", { class: `ag-st ${STATUS_CLS[st]}` }, `${STATUS_ICON[st]} ${st}`); }

// ------------------------------------------------------------------ data + cross-host resolution
function flatten(data) {
  const all = [], ipHost = {};
  data.hosts.forEach((h) => {
    (h.inventory.host_ips || []).forEach((ip) => { ipHost[ip] = h.hostname; });
    (h.inventory.agents || []).forEach((a) => all.push(Object.assign(a, { _host: h.hostname, _hostId: h.agent_id })));
  });
  const byId = Object.fromEntries(all.map((a) => [a.id, a]));
  // an edge to ip:port resolves to the agent on that host that listens on (or publishes) that port
  function resolve(a, e) {
    if (e.agent && byId[e.agent]) return { agent: byId[e.agent] };
    const host = ipHost[e.ip];
    if (host) {
      const t = all.find((x) => x._host === host && ((x.listens || []).some((l) => l.port === e.port) ||
        (x.published || []).some((p) => (p.url || "").endsWith(`:${e.port}`))));
      if (t) return { agent: t };
      return { ext: `${host}:${e.port}`, scope: e.scope };
    }
    if (e.scope === "internet") return { ext: "Internet / cloud APIs", scope: "internet" };
    if (typeof e.agent === "string" && e.agent.startsWith("process:")) return { ext: `${e.agent.slice(8)} (:${e.port})`, scope: e.scope };
    return { ext: `${e.ip}:${e.port}${e.label ? " " + e.label : ""}`, scope: e.scope };
  }
  return { all, byId, resolve };
}

// ------------------------------------------------------------------ render
async function renderAgents() {
  const body = $("ag-body");
  const data = await api("/api/ui/ai-agents");
  AG = Object.assign(data, flatten(data));
  if (!body.firstChild) {
    body.append(el("div", { id: "ag-data" }), el("div", { id: "ag-rules" }), el("div", { id: "ag-ruleform" }), el("div", { id: "ag-auto" }));
    renderRuleForm();
  }
  renderData();
  const rsig = JSON.stringify([data.rules.disabled, data.rules.custom]);
  if (rsig !== AG_SIG.rules) { AG_SIG.rules = rsig; renderRules(); }
  const asig = JSON.stringify([data.autofix.enabled, data.autofix.candidates, (data.autofix.log || []).length && data.autofix.log[0].ts]);
  if (asig !== AG_SIG.auto) { AG_SIG.auto = asig; renderAuto(); }
}

function renderData() {
  const d = clear($("ag-data"));
  if (!AG.hosts.length) {
    d.append(el("div", { class: "empty" }, "No AI agent inventory yet. Agents send it every 5 minutes after they're updated to this version."));
    return;
  }
  const all = AG.all;
  d.append(el("div", { class: "fd-head" }, el("h2", { text: "AI agents" }),
    ...AG.hosts.map((h) => el("span", { class: "muted small", text: `${h.hostname}: ${ago(h.at)}` })),
    ...AG.hosts.filter((h) => Date.now() / 1000 - h.at > 900).map((h) => el("span", { class: "fd-stale", text: `⚠ ${h.hostname} inventory is stale` }))));

  const tools = all.flatMap((a) => a.tools || []);
  const fails = all.reduce((n, a) => n + (a.posture.fails || 0), 0);
  const ram = all.reduce((n, a) => n + (((a.memory || {}).runtime || {}).rss_bytes || 0), 0);
  const kpi = (n, l, sub) => el("div", { class: "fd-kpi" }, el("div", { class: "n", text: n }), el("div", { class: "l", text: l }), sub ? el("div", { class: "d muted small", text: sub }) : null);
  d.append(el("div", { class: "fd-kpis" },
    kpi(String(all.length), "AI agents", `${all.filter((a) => a.running).length} running · ${AG.hosts.length} hosts`),
    kpi(String(all.filter((a) => a.kind === "model_server").length), "Model servers"),
    kpi(String(tools.length), "Agent tools (MCP)", `${tools.filter((t) => (t.capabilities || []).some((c) => ["shell", "filesystem", "browser"].includes(c))).length} high-power`),
    kpi(String(all.filter((a) => (a.published || []).some((p) => p.public) || (a.inbound || []).some((i) => i.scope === "internet")).length), "Internet-facing"),
    kpi(String(fails), "Failing checks", `${all.reduce((n, a) => n + (a.posture.warns || 0), 0)} warnings`),
    kpi(bytes(ram), "RAM used by agents")));

  const grades = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  all.forEach((a) => { grades[a.posture.grade]++; });
  d.append(el("div", { class: "ag-grades" }, el("span", { class: "muted small", text: "Posture grades" }),
    ...Object.entries(grades).map(([g, n]) => el("span", { class: "ag-gchip" }, gradeBadge(g), ` ${n}`)),
    el("span", { class: "muted small", text: "A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F below. Each fail costs 25 points, each warning 10." })));

  d.append(connectionMap());
  d.append(teamsSection());
  d.append(memorySphere());
  d.append(memoryOverview());
  d.append(modelsSection());
  d.append(networkSection());
  d.append(coverageSection());

  d.append(el("h2", { text: "Inventory" }));
  const rows = all.slice().sort((a, b) => a.posture.score - b.posture.score || a.name.localeCompare(b.name));
  d.append(el("table", { class: "grid ag-table" },
    el("thead", {}, el("tr", {}, ["Grade", "Agent", "Host", "Kind", "Reachable from", "Connects to", "Tools", "Memory", "Runs as", "Issues"].map((h) => el("th", { text: h })))),
    el("tbody", {}, rows.map((a) => {
      const reach = reachOf(a);
      const to = (a.connects_to || []).map((e) => AG.resolve(a, e)).map((r) => r.agent ? r.agent.name : r.ext);
      const mem = ((a.memory || {}).stores || []).filter((s) => s.kind !== "models").reduce((n, s) => n + s.bytes, 0);
      const poisoned = ((a.memory || {}).stores || []).some((s) => (s.poisoned || []).length);
      return el("tr", { class: "click", onclick: () => openAgent(a) },
        el("td", {}, gradeBadge(a.posture.grade, a.posture.score)),
        el("td", {}, el("div", { class: "ag-name", text: a.name }), el("div", { class: "muted small", text: a.running ? (a.confidence === "heuristic" ? "running · identified by name [VERIFY]" : "running") : "installed, not running" })),
        el("td", { text: a._host }),
        el("td", { text: KIND_LABEL[a.kind] || a.kind }),
        el("td", {}, reach.length ? reach.map((r) => el("div", { class: r.cls, text: r.text })) : el("span", { class: "muted", text: "nothing (no listener)" })),
        el("td", { class: "small", text: [...new Set(to)].join(", ") || "–" }),
        el("td", { text: (a.tools || []).length ? `${a.tools.length}: ${a.tools.map((t) => t.name).join(", ")}` : "–" }),
        el("td", {}, mem ? bytes(mem) : "–", poisoned ? el("div", { class: "st-bad small", text: "✕ planted instructions" }) : null),
        el("td", { class: "small", text: a.user || (a.container ? `container ${a.container.user}` : "–") }),
        el("td", {}, a.posture.fails ? el("span", { class: "st-bad", text: `✕ ${a.posture.fails} fail ` }) : null,
          a.posture.warns ? el("span", { class: "st-warn", text: `! ${a.posture.warns} warn` }) : null,
          !a.posture.fails && !a.posture.warns ? el("span", { class: "st-good", text: "✓ clean" }) : null));
    }))));
}

// ------------------------------------------------------------------ models on disk, network AI, control coverage
function modelsSection() {
  const wrap = el("div", { class: "ag-sec" });
  const rows = AG.hosts.flatMap((h) => (h.inventory.models || []).map((m) => Object.assign({ _host: h.hostname }, m)));
  const unsafe = rows.filter((m) => (m.unsafe || []).length);
  const total = rows.reduce((n, m) => n + (m.size || 0), 0);
  wrap.append(el("h2", { text: "Models" }), el("p", { class: "muted small",
    text: rows.length ? `${rows.length} model files · ${bytes(total)} · ${unsafe.length} unsafe. Found in model caches and server folders; pickle files are checked for code without being loaded.`
      : "No model files reported yet. Agents list them after their next full scan." }));
  if (!rows.length) return wrap;
  rows.sort((a, b) => (b.unsafe ? 1 : 0) - (a.unsafe ? 1 : 0) || (b.size || 0) - (a.size || 0));
  wrap.append(el("table", { class: "grid" },
    el("thead", {}, el("tr", {}, ["Model", "Host", "Format", "Size", "Params / quant", "Where", "Status"].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows.slice(0, 300).map((m) => el("tr", { class: "click", onclick: () => openModel({ title: m.name || (m.path || "").split("/").pop(), host: m._host, path: m.path, unsafe: m.unsafe,
        sub: [m.format, m.params, m.quant, m.arch, m.context ? `${m.context} ctx` : null].filter(Boolean).join(" · ") }) },
      el("td", {}, el("div", { text: m.name || (m.path || "").split("/").pop() }), m.repo ? el("div", { class: "muted small", text: m.repo }) : null),
      el("td", { text: m._host }),
      el("td", { class: "mono small", text: m.format || "–" }),
      el("td", { text: m.size ? bytes(m.size) : "–" }),
      el("td", { class: "small", text: [m.params, m.quant].filter(Boolean).join(" · ") || "–" }),
      el("td", { class: "small", text: m.owner || "–" }),
      el("td", {}, (m.unsafe || []).length ? el("span", { class: "st-bad small", text: "✕ runs code when loaded" })
        : m.other_writable ? el("span", { class: "st-warn small", text: "! anyone can replace it" })
        : el("span", { class: m.loaded ? "st-good small" : "muted small", text: m.loaded ? "loaded" : (m.installed_in ? "installed" : "on disk") })))))));
  if (rows.length > 300) wrap.append(el("p", { class: "muted small", text: `Showing 300 of ${rows.length}. Use search (format:, unsafe:true, host:) for the rest.` }));
  return wrap;
}

function networkSection() {
  const wrap = el("div", { class: "ag-sec" });
  const rows = AG.hosts.flatMap((h) => (h.inventory.network_ai || []).map((s) => Object.assign({ _from: h.hostname }, s)));
  const on = AG.hosts.filter((h) => (h.inventory.network_stats || {}).hosts);
  wrap.append(el("h2", { text: "Network AI services" }), el("p", { class: "muted small",
    text: on.length ? `${rows.length} found by ${on.map((h) => h.hostname).join(", ")} on their own networks (harmless GETs on AI ports; no logins or prompts).`
      : "Network discovery is off on every host. Turn it on per host with: sudo aegida-agent netscan --enable (try --dry-run first)." }));
  if (!rows.length) return wrap;
  wrap.append(el("table", { class: "grid" },
    el("thead", {}, el("tr", {}, ["Service", "Address", "Scope", "Login", "Models", "Seen from"].map((x) => el("th", { text: x })))),
    el("tbody", {}, rows.map((s) => el("tr", {},
      el("td", { text: s.product }),
      el("td", {}, el("div", { class: "mono small", text: `${s.ip}:${s.port}` }), s.name ? el("div", { class: "muted small", text: s.name }) : null),
      el("td", { text: s.scope }),
      el("td", {}, s.auth === "none" ? el("span", { class: "st-bad small", text: "✕ none" }) : el("span", { class: "small", text: s.auth })),
      el("td", { class: "small", text: (s.models || []).slice(0, 5).join(", ") || "–" }),
      el("td", { text: s._from }))))));
  return wrap;
}

function coverageSection() {
  const wrap = el("div", { class: "ag-sec" }, el("h2", { text: "Control coverage" }));
  const body = el("div", { class: "muted small", text: "Loading the control catalog…" });
  wrap.append(body);
  loadCatalog().then((cat) => {
    clear(body);
    if (!(cat.controls || []).length) { body.append("Control catalog not available."); return; }
    const checked = new Set(cat.checked || []);
    const failing = new Set(AG.all.flatMap((a) => (a.posture.checks || []).filter((c) => !c.disabled && (c.status === "fail" || c.status === "warn")).flatMap((c) => c.controls || [])));
    body.className = "";
    body.append(el("p", { class: "muted small", text: `Aegida checks ${checked.size} of ${cat.controls.length} controls from the AI Risk Repository (${cat.version}). The rest are process or design controls a scanner can't see; the gaps list is your to-do for policy and review.` }));
    const fams = {};
    cat.controls.forEach((c) => { (fams[c.family] = fams[c.family] || []).push(c); });
    Object.entries(fams).forEach(([f, cs]) => {
      const n = cs.filter((c) => checked.has(c.id)).length;
      const gaps = cs.filter((c) => !checked.has(c.id));
      const det = el("details", {}, el("summary", { class: "cov-fam" },
        el("span", {}, `${f} · ${(cat.families || {})[f] || ""}`),
        el("span", { class: "cov-bar" }, el("i", { style: `width:${Math.round(100 * n / cs.length)}%` })),
        el("span", { class: "small muted", text: `${n} / ${cs.length}` })),
        el("div", { class: "small" },
          el("div", { class: "muted", text: "Checked:" }), el("div", { class: "ag-refs" }, cs.filter((c) => checked.has(c.id)).map((c) => {
            const chip = controlChip(c.id); if (failing.has(c.id)) chip.classList.add("st-bad"); return chip; })),
          gaps.length ? el("div", { class: "muted", text: "Not checked:" }) : null,
          gaps.length ? el("div", { class: "ag-refs" }, gaps.map((c) => controlChip(c.id))) : null));
      body.append(det);
    });
  });
  return wrap;
}

function reachOf(a) {
  const out = [];
  (a.published || []).forEach((p) => out.push({ text: `${p.public ? "Internet" : "Tailnet"}: ${p.url}${p.via ? " via " + p.via : ""}`, cls: p.public ? "st-warn small" : "small" }));
  const wide = (a.listens || []).filter((l) => ["all", "lan", "container", "internet"].includes(l.scope));
  wide.forEach((l) => out.push({ text: `${l.scope === "all" ? "Every network" : l.scope}: ${l.ip}:${l.port}`, cls: "st-bad small" }));
  (a.listens || []).filter((l) => l.scope === "tailnet").forEach((l) => out.push({ text: `Tailnet: ${l.ip}:${l.port}`, cls: "small" }));
  if (!out.length && (a.listens || []).length) out.push({ text: "This machine only", cls: "st-good small" });
  return out;
}

// ------------------------------------------------------------------ connection map
function connectionMap() {
  const box = el("div", { class: "fd-chart ag-map" });
  box.append(el("h3", { text: "Connection map" }),
    el("div", { class: "fd-legend" },
      el("span", {}, el("i", { style: "background:var(--crit)" }), "from the internet"),
      el("span", {}, el("i", { style: "background:var(--low)" }), "from your tailnet"),
      el("span", {}, el("i", { style: "background:var(--muted)" }), "uses"),
      el("span", { class: "muted", text: "Box edge colour = posture grade. Hover to trace, click for details." })));
  const all = AG.all;
  const left = [], mid = [], right = [], edges = [];
  const node = (col, key, label, sub, extra = {}) => {
    let n = col.find((x) => x.key === key);
    if (!n) { n = Object.assign({ key, label, sub }, extra); col.push(n); }
    return n;
  };
  const anyPublic = all.some((a) => (a.published || []).some((p) => p.public) || (a.inbound || []).some((i) => i.scope === "internet"));
  const anyTail = all.some((a) => (a.published || []).some((p) => !p.public) || (a.listens || []).some((l) => l.scope === "tailnet"));
  const anyWide = all.some((a) => (a.listens || []).some((l) => ["all", "lan", "container"].includes(l.scope)));
  if (anyPublic) node(left, "in:internet", "Internet", "via Tailscale Funnel", { risk: "internet" });
  if (anyTail) node(left, "in:tailnet", "Tailnet devices", "limited by Tailscale policy", { risk: "tailnet" });
  if (anyWide) node(left, "in:lan", "Local network", "LAN / containers", { risk: "lan" });
  all.forEach((a) => {
    const col = a.kind === "model_server" ? right : mid;
    node(col, a.id, a.name, `${a._host} · ${KIND_LABEL[a.kind] || a.kind}${a.running ? "" : " · not running"}`, { agent: a });
  });
  all.forEach((a) => {
    if ((a.published || []).some((p) => p.public) || (a.inbound || []).some((i) => i.scope === "internet")) edges.push(["in:internet", a.id, "internet"]);
    if ((a.published || []).some((p) => !p.public) || (a.listens || []).some((l) => l.scope === "tailnet")) edges.push(["in:tailnet", a.id, "tailnet"]);
    if ((a.listens || []).some((l) => ["all", "lan", "container"].includes(l.scope))) edges.push(["in:lan", a.id, "lan"]);
    const seen = new Set();
    (a.connects_to || []).forEach((e) => {
      const r = AG.resolve(a, e);
      let k;
      if (r.agent) k = r.agent.id;
      else { k = `ext:${r.ext}`; node(right, k, r.ext, r.scope === "internet" ? "egress" : "not in inventory", { ext: true }); }
      if (k !== a.id && !seen.has(k)) { seen.add(k); edges.push([a.id, k, "uses"]); }
    });
    (a.tools || []).forEach((t) => {
      const k = `tool:${a.id}:${t.name}`;
      node(right, k, `tool: ${t.name}`, (t.capabilities || []).join(", "), { tool: t });
      edges.push([a.id, k, "uses"]);
    });
  });
  // order the right column so tools sit near their agent
  const W = Math.max(760, ($("ag-body").clientWidth || 1000) - 30), NH = 38, GAP = 10, TOP = 26;
  const cols = [left, mid, right], CW = [170, 230, 230];
  const X = [8, Math.round(W * 0.36 - CW[1] / 2), W - CW[2] - 8];
  cols.forEach((c, i) => c.forEach((n, j) => { n.x = X[i]; n.y = TOP + j * (NH + GAP); n.w = CW[i]; }));
  const H = TOP + Math.max(...cols.map((c) => c.length), 1) * (NH + GAP) + 6;
  const s = svg("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "AI agent connection map" });
  ["Inputs", "Apps & agents", "Models, tools & destinations"].forEach((t, i) =>
    s.append(svg("text", { x: X[i], y: 14, class: "lbl", text: t })));
  const pos = {};
  cols.flat().forEach((n) => { pos[n.key] = n; });
  const COLORS = { internet: "var(--crit)", tailnet: "var(--low)", lan: "var(--high)", uses: "var(--muted)" };
  const paths = [];
  edges.forEach(([a, b, kind]) => {
    const p = pos[a], q = pos[b];
    if (!p || !q) return;
    const x1 = p.x + p.w, y1 = p.y + NH / 2, x2 = q.x, y2 = q.y + NH / 2, mx = (x1 + x2) / 2;
    const path = svg("path", { d: `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`, fill: "none", stroke: COLORS[kind], "stroke-width": 2,
      "stroke-dasharray": kind === "uses" ? "" : "5 4", opacity: 0.75 });
    path._ends = [a, b];
    paths.push(path); s.append(path);
  });
  const tip = tooltip(box);
  cols.flat().forEach((n) => {
    const a = n.agent;
    const g = svg("g", { class: "ag-node", transform: `translate(${n.x},${n.y})` });
    g.append(svg("rect", { width: n.w, height: NH, rx: 6, fill: "var(--panel2)", stroke: "var(--line)" }));
    const accent = a ? GRADE_VAR[a.posture.grade] : n.risk ? COLORS[n.risk] : n.tool && (n.tool.capabilities || []).some((c) => ["shell", "filesystem", "browser"].includes(c)) ? "var(--med)" : "var(--line)";
    g.append(svg("rect", { width: 4, height: NH, rx: 2, fill: accent }));
    const maxc = Math.floor((n.w - (a ? 40 : 18)) / 6.6);
    const cut = (t) => (t.length > maxc ? t.slice(0, maxc - 1) + "…" : t);
    g.append(svg("text", { x: 12, y: 16, class: "lbl", text: cut(n.label) }));
    g.append(svg("text", { x: 12, y: 30, text: cut(n.sub || "") }));
    if (a) g.append(svg("text", { x: n.w - 22, y: 24, class: `ag-gtext ${GRADE_CLS[a.posture.grade]}`, text: a.posture.grade }));
    const hot = (on) => paths.forEach((p) => { p.setAttribute("opacity", on ? (p._ends.includes(n.key) ? 1 : 0.12) : 0.75); });
    g.addEventListener("mouseenter", () => {
      hot(true);
      clear(tip).append(el("div", { class: "row" }, el("b", { text: n.label })));
      if (a) {
        tip.append(el("div", { class: "row", text: `Grade ${a.posture.grade} (${a.posture.score}/100) · ${a.posture.fails} fail, ${a.posture.warns} warn` }));
        a.posture.checks.filter((c) => !c.disabled && (c.status === "fail" || c.status === "warn")).slice(0, 4)
          .forEach((c) => tip.append(el("div", { class: "row" }, el("span", { class: STATUS_CLS[c.status], text: `${STATUS_ICON[c.status]} ${c.title}` }))));
      } else if (n.tool) tip.append(el("div", { class: "row", text: `${n.tool.transport} · ${n.tool.pinned === false ? "unpinned" : "pinned/local"}` }));
      else tip.append(el("div", { class: "row", text: n.sub || "" }));
    });
    g.addEventListener("mousemove", (ev) => { const r = box.getBoundingClientRect(); placeTip(tip, box, ev.clientX - r.left, ev.clientY - r.top); });
    g.addEventListener("mouseleave", () => { hot(false); tip.classList.add("hidden"); });
    if (a) g.addEventListener("click", () => openAgent(a));
    s.append(g);
  });
  box.append(s);
  return box;
}

// ------------------------------------------------------------------ memory & context overview
function memoryOverview() {
  const box = el("div", { class: "fd-chart" });
  const all = AG.all;
  const stores = all.flatMap((a) => ((a.memory || {}).stores || []).map((s) => Object.assign({ _agent: a }, s)));
  const loaded = all.flatMap((a) => (((a.memory || {}).models || {}).loaded || []).map((m) => Object.assign({ _agent: a }, m)));
  const remembered = stores.filter((s) => s.kind !== "models").reduce((n, s) => n + s.bytes, 0);
  const poisoned = stores.reduce((n, s) => n + (s.poisoned || []).length, 0);
  const exposedStores = stores.filter((s) => s.kind !== "models" && (s.other_readable || s.other_writable)).length;
  const maxCtx = Math.max(0, ...loaded.map((m) => m.context_length || 0));
  box.append(el("h3", { text: "Memory & context" }),
    el("div", { class: "muted small", text: "What each agent holds in RAM right now, which models give it context, and what it remembers on disk between sessions." }));
  const kpi = (n, l, cls) => el("div", { class: "ag-mk" }, el("div", { class: `n ${cls || ""}`, text: n }), el("div", { class: "l", text: l }));
  box.append(el("div", { class: "ag-mkpis" },
    kpi(bytes(all.reduce((n, a) => n + (((a.memory || {}).runtime || {}).rss_bytes || 0), 0)), "Agent RAM"),
    kpi(String(loaded.length), "Models loaded"),
    kpi(bytes(loaded.reduce((n, m) => n + (m.size_vram || 0), 0)), "GPU / unified memory in use"),
    kpi(maxCtx ? tokens(maxCtx) : "–", "Largest context window"),
    kpi(bytes(remembered), "Remembered data on disk"),
    kpi(String(stores.filter((s) => s.kind !== "models").reduce((n, s) => n + s.files, 0)), "Memory/history files"),
    kpi(poisoned ? `✕ ${poisoned}` : "✓ 0", "Poisoned memory files", poisoned ? "st-bad" : "st-good"),
    kpi(exposedStores ? `! ${exposedStores}` : "✓ 0", "Stores open to other accounts", exposedStores ? "st-warn" : "st-good")));

  // per agent: RAM bar + remembered-data stacked bar (log scale, because sizes range from KB to tens of GB)
  const rows = all.filter((a) => ((a.memory || {}).runtime || {}).rss_bytes || ((a.memory || {}).stores || []).length);
  if (!rows.length) return box;
  box.append(el("div", { class: "fd-legend" }, ...STORE_KINDS.map((k) => el("span", {}, el("i", { style: `background:${STORE_COLOR[k]}` }), STORE_LABEL[k])),
    el("span", {}, el("i", { style: "background:var(--ram)" }), "RAM in use")));
  const W = Math.max(700, ($("ag-body").clientWidth || 1000) - 60), LW = 210, RH = 30, H = rows.length * RH + 26;
  const half = (W - LW - 20) / 2, ramX = LW, stX = LW + half + 20;
  const maxRam = Math.max(1, ...rows.map((a) => (a.memory.runtime || {}).rss_bytes || 0));
  const lg = (b) => (b > 0 ? Math.log10(b) : 0);
  const LMIN = 3, LMAX = Math.max(LMIN + 1, Math.ceil(lg(Math.max(...rows.map((a) => (a.memory.stores || []).reduce((n, s) => n + s.bytes, 0))))));
  const sx = (b) => (Math.max(0, lg(b) - LMIN) / (LMAX - LMIN)) * (half - 70);
  const s = svg("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "RAM and remembered data per agent" });
  s.append(svg("text", { x: ramX, y: 12, class: "lbl", text: "RAM in use (linear)" }), svg("text", { x: stX, y: 12, class: "lbl", text: "Remembered on disk, by kind (log scale)" }));
  const tip = tooltip(box);
  const hover = (node, lines) => {
    node.addEventListener("mousemove", (ev) => { const r = box.getBoundingClientRect(); clear(tip); lines.forEach((t, i) => tip.append(el("div", { class: "row" }, i ? t : el("b", { text: t })))); placeTip(tip, box, ev.clientX - r.left, ev.clientY - r.top); });
    node.addEventListener("mouseleave", () => tip.classList.add("hidden"));
  };
  rows.forEach((a, i) => {
    const y = 22 + i * RH;
    s.append(svg("text", { x: 0, y: y + 13, class: "lbl", text: a.name.length > 30 ? a.name.slice(0, 29) + "…" : a.name }));
    const rss = (a.memory.runtime || {}).rss_bytes || 0;
    const rw = Math.max(rss ? 3 : 0, (rss / maxRam) * (half - 70));
    const rb = svg("rect", { x: ramX, y, width: rw, height: 16, rx: 3, fill: "var(--ram)" });
    hover(rb, [a.name, `RAM ${bytes(rss)} · ${a.memory.runtime.processes || 0} processes`, `CPU time ${a.memory.runtime.cpu_seconds ? dur(a.memory.runtime.cpu_seconds) : "–"} · up ${dur(a.memory.runtime.uptime_s)}`]);
    s.append(rb, svg("text", { x: ramX + rw + 6, y: y + 12, text: rss ? bytes(rss) : "not running" }));
    let x = stX;
    const byKind = {};
    (a.memory.stores || []).forEach((st) => { byKind[st.kind] = (byKind[st.kind] || 0) + st.bytes; });
    const total = Object.values(byKind).reduce((n, b) => n + b, 0);
    const totalW = sx(total);
    STORE_KINDS.filter((k) => byKind[k]).forEach((k, j, arr) => {
      // segments share the log-scaled total in proportion to their bytes (min 3px so small stores stay visible)
      const w = Math.max(3, (byKind[k] / total) * totalW) - (j < arr.length - 1 ? 2 : 0);
      const seg = svg("rect", { x, y, width: Math.max(2, w), height: 16, rx: 3, fill: STORE_COLOR[k] });
      const sts = a.memory.stores.filter((st) => st.kind === k);
      hover(seg, [`${a.name}: ${STORE_LABEL[k]}`, `${bytes(byKind[k])} in ${sts.reduce((n, st) => n + st.files, 0)} file(s)`, ...sts.slice(0, 3).map((st) => st.path)]);
      s.append(seg); x += w + 2;
    });
    const flags = [];
    if ((a.memory.stores || []).some((st) => (st.poisoned || []).length)) flags.push("✕ poisoned");
    if ((a.memory.stores || []).some((st) => st.kind !== "models" && (st.other_writable || st.group_writable))) flags.push("✕ writable by others");
    else if ((a.memory.stores || []).some((st) => st.kind !== "models" && st.other_readable)) flags.push("! readable by others");
    s.append(svg("text", { x: x + 6, y: y + 12, text: total ? bytes(total) : "nothing stored" }));
    if (flags.length) s.append(svg("text", { x: x + 72, y: y + 12, class: flags[0].startsWith("✕") ? "ag-bad" : "ag-warn", text: flags.join(" · ") }));
  });
  box.append(s);

  if (loaded.length) {
    box.append(el("h3", { class: "ag-sub", text: "Loaded models (context engines)" }));
    box.append(modelBars(loaded));
  }
  return box;
}

function modelBars(loaded) {
  const wrap = el("div", { class: "ag-models" });
  const max = Math.max(...loaded.map((m) => m.size || 0), 1);
  loaded.forEach((m) => {
    const vram = m.size_vram || 0, size = m.size || 0, cpu = Math.max(0, size - vram);
    const users = AG.all.filter((a) => ((a.memory || {}).context_engines || []).length && (a.connects_to || []).some((e) => { const r = AG.resolve(a, e); return r.agent && r.agent.id === m._agent.id; }));
    wrap.append(el("div", { class: "ag-mrow" },
      el("div", { class: "ag-mname" }, el("b", { text: m.name }), el("div", { class: "muted small", text: `${m._agent._host} · ${m.params || ""} ${m.quant || ""}` })),
      el("div", { class: "ag-mbar" },
        el("span", { class: "seg", style: `width:${(vram / max) * 100}%;background:var(--s1)`, title: `${bytes(vram)} in GPU/unified memory` }),
        cpu ? el("span", { class: "seg", style: `width:${(cpu / max) * 100}%;background:var(--s2)`, title: `${bytes(cpu)} in CPU RAM` }) : null),
      el("div", { class: "ag-mmeta small" },
        el("div", { text: `${bytes(size)} · ${vram >= size ? "fully on GPU" : `${Math.round((vram / (size || 1)) * 100)}% on GPU`}` }),
        el("div", { text: `context window ${tokens(m.context_length)}` }),
        el("div", { class: "muted", text: users.length ? `used by ${users.map((u) => u.name).join(", ")}` : (m.expires_at ? `unloads ${new Date(m.expires_at).toLocaleTimeString()}` : "") }))));
  });
  wrap.append(el("div", { class: "fd-legend small" }, el("span", {}, el("i", { style: "background:var(--s1)" }), "GPU / unified memory"), el("span", {}, el("i", { style: "background:var(--s2)" }), "CPU RAM (slower)")));
  return wrap;
}

// ------------------------------------------------------------------ agent detail drawer
function openAgent(a) {
  $("d-title").textContent = a.name;
  const b = clear($("d-body"));
  const p = a.posture;
  b.append(el("div", { class: "ag-dhead" }, gradeBadge(p.grade, p.score),
    el("div", {}, el("div", { text: `${p.score}/100 · ${p.fails} fail · ${p.warns} warn` }),
      el("div", { class: "muted small", text: `${KIND_LABEL[a.kind] || a.kind} on ${a._host} · ${a.running ? "running" : "installed, not running"}${a.confidence === "heuristic" ? " · identified by name [VERIFY]" : ""}` }))));
  b.append(el("div", { class: "kv" },
    el("div", { class: "k", text: "Runs as" }), el("div", { text: a.user || "–" }),
    el("div", { class: "k", text: "Container" }), el("div", { text: a.container ? `${a.container.name} (${a.container.image}, network ${a.container.network})` : "–" }),
    el("div", { class: "k", text: "Command" }), el("div", { class: "mono small", text: a.cmd || a.exe || "–" }),
    el("div", { class: "k", text: "Authentication" }), el("div", { text: { none: "none (no login or API key)", login: "own login", unknown: "not determined [VERIFY]", "n/a": "n/a (runs locally for you)" }[a.auth] || a.auth })));

  b.append(el("h2", { text: "Posture checks" }));
  const BR = Object.fromEntries((AG.rules.builtin || []).map((r) => [r.id, r]));
  p.checks.slice().sort((x, y) => ["fail", "warn", "info", "pass"].indexOf(x.status) - ["fail", "warn", "info", "pass"].indexOf(y.status)).forEach((c) => {
    const fix = BR[c.id] && BR[c.id].fix;
    b.append(el("div", { class: `ag-check${c.disabled ? " off" : ""}` },
      el("div", { class: "ag-chead" }, statusChip(c.status), el("b", { text: c.title }), c.source === "custom" ? el("span", { class: "tag", text: "custom rule" }) : null, c.disabled ? el("span", { class: "tag", text: "rule switched off" }) : null),
      el("div", { class: "small", text: c.detail }),
      (c.refs || []).length ? el("div", { class: "ag-refs" }, c.refs.map((r) => el("span", { class: "tag", text: r }))) : null,
      controlChips(c.controls),
      fix && (c.status === "fail" || c.status === "warn") ? el("div", { class: "small ag-fix" }, "Fix: ", fix,
        el("button", { class: "ghost small-btn", onclick: () => { $("drawer").classList.add("hidden"); $("f-q").value = ""; $("f-cat").value = ""; $("f-new").checked = false; $("f-sev").value = "info"; setView("findings"); } }, "Open findings")) : null));
  });

  b.append(el("h2", { text: "Connections" }));
  const reach = reachOf(a);
  b.append(el("div", { class: "kv" },
    el("div", { class: "k", text: "Reachable from" }), el("div", {}, reach.length ? reach.map((r) => el("div", { class: r.cls, text: r.text })) : "nothing (no listener)"),
    el("div", { class: "k", text: "Listens on" }), el("div", { class: "mono small", text: (a.listens || []).map((l) => `${l.ip}:${l.port} (${l.scope})`).join(", ") || "–" }),
    el("div", { class: "k", text: "Live clients" }), el("div", { class: "mono small", text: [...new Set((a.inbound || []).map((i) => `${i.ip} → :${i.port}`))].join(", ") || "none right now" }),
    el("div", { class: "k", text: "Connects to" }), el("div", {}, (a.connects_to || []).length ? a.connects_to.map((e) => {
      const r = AG.resolve(a, e);
      return el("div", { class: "small" }, el("span", { text: r.agent ? `${r.agent.name} on ${r.agent._host}` : r.ext }),
        el("span", { class: "muted mono", text: `  ${e.ip}:${e.port}${e.configured_by ? ` (configured by ${e.configured_by})` : ""}${e.live === false ? " · not connected now" : ""}` }));
    }) : "–"),
    el("div", { class: "k", text: "Credentials held" }), el("div", { class: "mono small", text: ((a.env || {}).secrets_set || []).join(", ") || "none seen (names only; values are never collected)" })));
  if ((a.children || []).length) b.append(el("div", { class: "muted small", text: `Child processes: ${a.children.map((c) => c.name).join(", ")}` }));

  if ((a.tools || []).length) {
    b.append(el("h2", { text: `Tools (${a.tools.length})` }));
    b.append(simpleTable(["Tool", "Can", "Package", "Secrets in config"], a.tools.map((t) => [
      el("span", {}, el("b", { text: t.name }), el("div", { class: "muted small mono", text: t.command || t.url })),
      (t.capabilities || []).join(", ") + (t.fs_scope && t.fs_scope.length ? ` (${t.fs_scope.join(", ")})` : ""),
      t.package ? `${t.package} ${t.pinned === false ? "· UNPINNED" : ""}` : t.transport,
      (t.inline_secret_names || []).length ? el("span", { class: "st-bad", text: `✕ ${t.inline_secret_names.join(", ")}` }) : "–"])));
  }

  if (a.team) {
    b.append(el("h2", { text: `Agent team (${a.team.roles.length} roles)` }));
    b.append(simpleTable(["Role", "Kind", "Model", "Status", "Tools"], a.team.roles.map((r) => {
      const st = modelStatusAnywhere(r.model, r.status);
      return [el("b", { text: r.role }), r.kind, el("span", { class: "mono small", text: r.model }),
        el("span", { class: MST[st.st][0], text: `${MST[st.st][1]}${st.where ? " on " + st.where : ""}` }), String((r.tools || []).length)];
    })));
    if ((a.team.prompt_skills || []).length) b.append(el("div", { class: "muted small", text: `Prompt skills: ${a.team.prompt_skills.join(", ")}` }));
  }
  (a.palaces || []).forEach((p) => {
    b.append(el("h2", { text: `MemPalace: ${Object.keys(p.wings).length} wings, ${p.rooms} rooms, ${p.drawers} drawers` }));
    b.append(el("div", { class: "muted small mono", text: `${p.path} (${p.format}) · ${bytes(p.bytes)}` }));
    b.append(simpleTable(["Wing", "Rooms", "Drawers", "Flags"], Object.entries(p.wings).map(([w, rooms]) => {
      const bad = (p.poisoned || []).filter((x) => x.wing === w);
      return [el("b", { text: w }), Object.keys(rooms).join(", "), String(Object.values(rooms).reduce((n, v) => n + v, 0)),
        bad.length ? el("span", { class: "st-bad", text: `✕ ${bad.length} planted (${bad.map((x) => x.room).join(", ")})` }) : el("span", { class: "st-good", text: "✓ clean" })];
    })));
  });

  const m = a.memory || {};
  b.append(el("h2", { text: "Memory & context" }));
  const rt = m.runtime || {};
  b.append(el("div", { class: "ag-mkpis" },
    ...[[bytes(rt.rss_bytes), "RAM"], [rt.processes || "–", "Processes"], [rt.threads || "–", "Threads"], [rt.cpu_seconds ? dur(rt.cpu_seconds) : "–", "CPU time"], [dur(rt.uptime_s), "Up for"]]
      .map(([n, l]) => el("div", { class: "ag-mk" }, el("div", { class: "n", text: String(n) }), el("div", { class: "l", text: l })))));
  const engines = (a.connects_to || []).map((e) => AG.resolve(a, e)).filter((r) => r.agent && r.agent.kind === "model_server").map((r) => r.agent);
  if (engines.length) {
    b.append(el("div", { class: "small", text: `Context engine: ${[...new Set(engines.map((e) => `${e.name} on ${e._host}`))].join(", ")}` }));
    const ml = engines.flatMap((e) => (((e.memory || {}).models || {}).loaded || []).map((x) => Object.assign({ _agent: e }, x)));
    if (ml.length) b.append(modelBars(ml)); else b.append(el("div", { class: "muted small", text: "No model loaded right now (Ollama loads on first request)." }));
  }
  if (m.models) {
    b.append(el("div", { class: "small", text: `${m.models.installed.count} models installed (${bytes(m.models.installed.bytes)}), ${m.models.loaded.length} loaded.` }));
    if (m.models.loaded.length) b.append(modelBars(m.models.loaded.map((x) => Object.assign({ _agent: a }, x))));
  }
  const stores = m.stores || [];
  if (stores.length) {
    const max = Math.max(...stores.map((s) => s.bytes), 1);
    b.append(el("div", { class: "ag-stores" }, stores.map((st) => el("div", { class: "ag-store" },
      el("div", { class: "ag-shead" }, el("i", { style: `background:${STORE_COLOR[st.kind]}` }), el("b", { text: STORE_LABEL[st.kind] || st.kind }),
        el("span", { class: "muted small", text: ` ${bytes(st.bytes)} · ${st.files} file(s) · last change ${ago(st.newest)}` })),
      el("div", { class: "mono small muted", text: st.path }),
      el("div", { class: "ag-sbar" }, el("span", { style: `width:${Math.max(1, (Math.log10(st.bytes + 1) / Math.log10(max + 1)) * 100)}%;background:${STORE_COLOR[st.kind]}` })),
      el("div", { class: "small" },
        (st.poisoned || []).length ? el("div", { class: "st-bad", text: `✕ planted instructions: ${st.poisoned.map((x) => `${x.file.split("/").pop()} (${x.reasons[0]})`).join("; ")}` }) : (["instructions", "memory"].includes(st.kind) ? el("span", { class: "st-good", text: `✓ scanned ${st.scanned} file(s), no planted instructions  ` }) : null),
        st.other_writable || st.group_writable ? el("span", { class: "st-bad", text: "✕ other accounts can edit  " }) : null,
        st.other_readable && st.kind !== "models" ? el("span", { class: "st-warn", text: "! other accounts can read" }) : null,
        !st.other_readable && !st.other_writable && !st.group_writable ? el("span", { class: "st-good", text: "✓ private to its owner" }) : null)))));
  } else b.append(el("div", { class: "muted small", text: "No memory or history files found for this agent." }));
  $("drawer").classList.remove("hidden");
}

// ------------------------------------------------------------------ rules
function renderRules() {
  const d = clear($("ag-rules"));
  const R = AG.rules, dis = new Set(R.disabled);
  d.append(el("h2", { text: "Posture rules" }),
    el("div", { class: "muted small", text: "Built-in rules run on each agent and map to the OWASP Top 10 for Agentic Applications 2026 (ASI) and for LLM Applications 2025 (LLM). Switching a rule off removes it from the score; the check still shows, marked off." }));
  d.append(el("table", { class: "grid" },
    el("thead", {}, el("tr", {}, ["On", "Rule", "What it checks", "Standards", "Fix"].map((h) => el("th", { text: h })))),
    el("tbody", {}, R.builtin.map((r) => el("tr", {},
      el("td", {}, toggle(!dis.has(r.id), (on) => api("/api/ui/rules/toggle", { method: "POST", body: { id: r.id, enabled: on } }).then(refresh))),
      el("td", {}, el("b", { text: r.title }), el("div", { class: "muted small mono", text: r.id })),
      el("td", { class: "small", text: r.what }),
      el("td", {}, (r.refs || []).map((x) => el("span", { class: "tag", text: x }))),
      el("td", { class: "small", text: r.fix || "–" }))))));
  d.append(el("h2", { text: `Custom rules (${R.custom.length})` }));
  if (!R.custom.length) d.append(el("div", { class: "muted small", text: "None yet. Add one below: e.g. “warn when an agent can use a messaging tool”, or “fail when anything runs as root”." }));
  else d.append(el("table", { class: "grid" },
    el("thead", {}, el("tr", {}, ["On", "Rule", "When", "Result", "Matches now", ""].map((h) => el("th", { text: h })))),
    el("tbody", {}, R.custom.map((r) => {
      const hits = AG.all.filter((a) => a.posture.checks.some((c) => c.id === r.id));
      return el("tr", {},
        el("td", {}, toggle(r.enabled !== false, (on) => api("/api/ui/rules/toggle", { method: "POST", body: { id: r.id, enabled: on } }).then(refresh))),
        el("td", {}, el("b", { text: r.title }), r.advice ? el("div", { class: "muted small", text: r.advice }) : null),
        el("td", { class: "small mono", text: (r.applies_to !== "any" ? `[${r.applies_to}] ` : "") + r.conditions.map((c) => `${c.field} ${R.ops[c.op]}${["is_true", "is_false"].includes(c.op) ? "" : " " + c.value}`).join(" AND ") }),
        el("td", {}, statusChip(r.status)),
        el("td", { class: "small", text: hits.length ? hits.map((a) => a.name).join(", ") : "none" }),
        el("td", {}, el("button", { class: "ghost", onclick: () => editRule(r) }, "Edit"), " ",
          el("button", { class: "ghost", onclick: async () => {
            const ok = await confirmModal({ title: "Delete rule", body: [el("p", { text: r.title })], okText: "Delete" });
            if (ok) { await api("/api/ui/rules/delete", { method: "POST", body: { id: r.id } }); toast("Rule deleted"); refresh(); }
          } }, "Delete")));
    }))));
}
function toggle(on, cb) {
  const i = el("input", { type: "checkbox" });
  i.checked = on;
  i.addEventListener("change", () => cb(i.checked).catch((e) => { toast(e.message); i.checked = !i.checked; }));
  return i;
}

let RULE_EDIT = null;
function renderRuleForm(rule) {
  const d = clear($("ag-ruleform"));
  const R = AG.rules;
  RULE_EDIT = rule ? JSON.parse(JSON.stringify(rule)) : { title: "", status: "warn", applies_to: "any", advice: "", refs: [], conditions: [{ field: "tool_capability", op: "equals", value: "shell" }] };
  const f = el("div", { class: "fd-chart ag-form" });
  f.append(el("h3", { text: rule ? "Edit rule" : "Add a rule" }),
    el("div", { class: "muted small", text: "A rule is a set of conditions on what Aegida already knows about each agent. All conditions must match. Rules can't run anything on your machines." }));
  const title = el("input", { placeholder: "Title, e.g. Agents must not have a shell tool", value: RULE_EDIT.title });
  const status = el("select", {}, ["fail", "warn", "info"].map((s) => el("option", { value: s, text: s === "fail" ? "fail (−25)" : s === "warn" ? "warn (−10)" : "info (0)" })));
  status.value = RULE_EDIT.status;
  const applies = el("select", {}, R.kinds.map((k) => el("option", { value: k, text: k === "any" ? "any agent" : KIND_LABEL[k] || k })));
  applies.value = RULE_EDIT.applies_to;
  const advice = el("input", { placeholder: "What to do about it (shown with the result)", value: RULE_EDIT.advice || "" });
  const refs = el("input", { placeholder: "Standards, comma-separated (e.g. ASI02, LLM06)", value: (RULE_EDIT.refs || []).join(", ") });
  const condBox = el("div", { class: "ag-conds" });
  const drawConds = () => {
    clear(condBox);
    RULE_EDIT.conditions.forEach((c, i) => {
      const fs = el("select", {}, Object.entries(R.fields).map(([k, desc]) => el("option", { value: k, text: `${k} — ${desc}` })));
      fs.value = c.field; fs.addEventListener("change", () => { c.field = fs.value; });
      const os = el("select", {}, Object.entries(R.ops).map(([k, l]) => el("option", { value: k, text: l })));
      os.value = c.op; os.addEventListener("change", () => { c.op = os.value; v.disabled = ["is_true", "is_false"].includes(c.op); });
      const v = el("input", { placeholder: "value", value: c.value });
      v.disabled = ["is_true", "is_false"].includes(c.op);
      v.addEventListener("input", () => { c.value = v.value; });
      condBox.append(el("div", { class: "ag-cond" }, el("span", { class: "muted small", text: i ? "AND" : "WHEN" }), fs, os, v,
        RULE_EDIT.conditions.length > 1 ? el("button", { class: "ghost", onclick: () => { RULE_EDIT.conditions.splice(i, 1); drawConds(); } }, "×") : null));
    });
  };
  drawConds();
  const err = el("div", { class: "err" });
  const preview = el("div", { class: "small muted" });
  f.append(el("div", { class: "ag-frow" }, title, status, applies), el("div", { class: "ag-frow" }, advice, refs), condBox,
    el("div", { class: "ag-frow" },
      el("button", { class: "ghost", onclick: () => { RULE_EDIT.conditions.push({ field: "kind", op: "equals", value: "" }); drawConds(); } }, "+ Condition"),
      el("button", { onclick: async () => {
        err.textContent = "";
        const body = Object.assign({}, RULE_EDIT, { title: title.value, status: status.value, applies_to: applies.value, advice: advice.value,
          refs: refs.value.split(",").map((x) => x.trim()).filter(Boolean) });
        try { await api("/api/ui/rules/save", { method: "POST", body }); toast(rule ? "Rule updated" : "Rule added"); renderRuleForm(); refresh(); }
        catch (e) { err.textContent = e.message; }
      } }, rule ? "Save changes" : "Add rule"),
      rule ? el("button", { class: "ghost", onclick: () => renderRuleForm() }, "Cancel") : null,
      el("span", { class: "muted small", text: "Examples: tool_capability equals messaging · user equals root · public is_true AND kind equals model_server · memory_mb gt 1000" })),
    err, preview);
  d.append(f);
}
function editRule(r) { renderRuleForm(r); $("ag-ruleform").scrollIntoView({ behavior: "smooth" }); }

// ------------------------------------------------------------------ automatic fixing
function renderAuto() {
  const d = clear($("ag-auto"));
  const A = AG.autofix, on = new Set(A.enabled);
  d.append(el("h2", { text: "Automatic fixing" }),
    el("div", { class: "muted small", text: "Turn on a fix type and the console applies it automatically whenever an agent reports that problem, with no click needed. Only low-risk, reversible fixes qualify. The agent still re-checks the system first and refuses if anything changed, rolls back on failure, and each fix can be undone from the Fixes tab. One attempt per finding per day, logged under Activity as auto-policy." }));
  if (!A.candidates.length) d.append(el("div", { class: "muted small", text: "No fixable findings reported yet." }));
  else d.append(el("table", { class: "grid" },
    el("thead", {}, el("tr", {}, ["Automate", "Fix", "Risk", "Undo", "Why / why not"].map((h) => el("th", { text: h })))),
    el("tbody", {}, A.candidates.map((c) => el("tr", {},
      el("td", {}, c.eligible ? autoToggle(c, on.has(c.fix_id)) : el("span", { class: "muted", text: "manual only" })),
      el("td", {}, el("b", { text: c.title }), el("div", { class: "muted small mono", text: c.fix_id })),
      el("td", { class: c.risk === "low" ? "st-good" : "st-warn", text: c.risk || "?" }),
      el("td", { text: c.reversible ? "yes" : "no" }),
      el("td", { class: "small", text: c.eligible ? (on.has(c.fix_id) ? "Automated: applied as soon as it's reported" : "Eligible: low risk and reversible") : !c.reversible ? "Can't be undone automatically, so it always needs your approval" : "Could disrupt something you use, so it always needs your approval" }))))));
  if ((A.log || []).length) {
    d.append(el("h2", { text: "Recent automatic actions" }));
    const host = (id) => { const h = AG.hosts.find((x) => x.agent_id === id); return h ? h.hostname : (id || "").slice(0, 8); };
    const EV = { autofix_on: "Automation turned on", autofix_off: "Automation turned off", "queue:action": "Fix queued automatically" };
    d.append(simpleTable(["When", "What", "Fix", "Host"], A.log.map((x) => {
      let det = {}; try { det = JSON.parse(x.detail || "{}"); } catch (e) { det = {}; }
      return [when(x.ts), EV[x.event] || x.event, el("span", { class: "mono small", text: det.fix_id || (det.action && det.action.target) || "–" }), det.agent ? host(det.agent) : "all hosts"];
    })));
  }
}
function autoToggle(c, isOn) {
  const i = el("input", { type: "checkbox" });
  i.checked = isOn;
  i.addEventListener("change", async () => {
    const want = i.checked;
    try {
      if (want) {
        const word = await confirmModal({ title: `Automate: ${c.title}`, word: "AUTOFIX", okText: "Automate", danger: false,
          body: [el("p", { text: "From now on, whenever any agent reports this, the console queues the fix without asking. It also runs now on everything currently open." }),
            el("p", { class: "muted", text: "Low risk and reversible. Turn it off here any time; undo individual runs from the Fixes tab." })] });
        if (word !== "AUTOFIX") { i.checked = false; return; }
        const r = await api("/api/ui/autofix", { method: "POST", body: { fix_id: c.fix_id, enabled: true, confirm: "AUTOFIX" } });
        toast(r.queued_now ? `Automated; queued ${r.queued_now} now` : "Automated");
      } else {
        await api("/api/ui/autofix", { method: "POST", body: { fix_id: c.fix_id, enabled: false } });
        toast("Automation off");
      }
      refresh();
    } catch (e) { toast(e.message); i.checked = !want; }
  });
  return i;
}

// ------------------------------------------------------------------ agent teams (your own apps: roles -> models -> tools)
function modelStatusAnywhere(model, own) {
  if (own && own !== "unknown") return { st: own, where: "" };
  const n = model.includes(":") || model.includes("/") ? model : `${model}:latest`;
  for (const a of AG.all) {
    const m = (a.memory || {}).models;
    if (!m) continue;
    if ((m.loaded || []).some((x) => x.name === n)) return { st: "loaded", where: a._host };
    if ((m.installed.models || []).includes(n)) return { st: "installed", where: a._host };
  }
  return { st: own || "unknown", where: "" };
}
const MST = { loaded: ["st-good", "● loaded"], installed: ["", "○ installed"], missing: ["st-bad", "✕ missing"], unknown: ["muted", "? unknown"] };

function teamsSection() {
  const teams = AG.all.filter((a) => a.team);
  const box = el("div", { class: "fd-chart" });
  box.append(el("h3", { text: "Agent teams" }),
    el("div", { class: "muted small", text: "The agents inside your own apps: each role, the model it runs on, and the tools it can call. Read from the apps' source code; nothing is executed." }));
  if (!teams.length) { box.append(el("div", { class: "muted small", text: "No apps with model roles found yet." })); return box; }
  teams.forEach((a) => box.append(teamCard(a)));
  return box;
}

function teamCard(a) {
  const t = a.team;
  const card = el("div", { class: "ag-team" });
  card.append(el("div", { class: "ag-thead" },
    gradeBadge(a.posture.grade, a.posture.score),
    el("div", {}, el("b", { text: t.project }), el("div", { class: "muted small mono", text: `${a._host} · ${t.path} · ${a.running ? "running" : "not running"}` })),
    el("button", { class: "ghost small-btn", onclick: () => openAgent(a) }, "Details")));
  const roles = t.roles;
  const models = [...new Set(roles.map((r) => r.model))];
  const NH = 34, GAP = 8, W = Math.max(640, ($("ag-body").clientWidth || 1000) - 90), RW = 230, MW = 300;
  const H = Math.max(roles.length, models.length) * (NH + GAP) + 24;
  const s = svg("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${t.project} roles and models` });
  s.append(svg("text", { x: 0, y: 12, class: "lbl", text: "Roles" }), svg("text", { x: W - MW, y: 12, class: "lbl", text: "Models" }));
  const ry = {}, my = {};
  const tip = tooltip(card);
  const paths = [];
  models.forEach((m, i) => { my[m] = 22 + i * (NH + GAP) + (Math.max(roles.length, models.length) - models.length) * (NH + GAP) / 2; });
  roles.forEach((r, i) => { ry[r.role] = 22 + i * (NH + GAP); });
  roles.forEach((r) => {
    const x1 = RW, y1 = ry[r.role] + NH / 2, x2 = W - MW, y2 = my[r.model] + NH / 2, mx = (x1 + x2) / 2;
    const p = svg("path", { d: `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`, fill: "none", stroke: r.kind === "helper" ? "var(--line)" : "var(--muted)", "stroke-width": r.kind === "helper" ? 1.5 : 2, opacity: 0.8 });
    p._ends = [r.role, r.model]; paths.push(p); s.append(p);
  });
  const hot = (key, on) => paths.forEach((p) => p.setAttribute("opacity", on ? (p._ends.includes(key) ? 1 : 0.12) : 0.8));
  const hover = (g, key, lines) => {
    g.addEventListener("mouseenter", () => hot(key, true));
    g.addEventListener("mousemove", (ev) => { const b = card.getBoundingClientRect(); clear(tip); lines.forEach((l, i) => tip.append(el("div", { class: "row" }, i ? l : el("b", { text: l })))); placeTip(tip, card, ev.clientX - b.left, ev.clientY - b.top); });
    g.addEventListener("mouseleave", () => { hot(key, false); tip.classList.add("hidden"); });
  };
  const tools = Object.fromEntries((t.tools || []).map((x) => [x.name, x]));
  roles.forEach((r) => {
    const g = svg("g", { transform: `translate(0,${ry[r.role]})`, class: "ag-node" });
    g.append(svg("rect", { width: RW, height: NH, rx: 6, fill: "var(--panel2)", stroke: "var(--line)" }));
    g.append(svg("rect", { width: 4, height: NH, rx: 2, fill: r.kind === "helper" ? "var(--line)" : r.kind === "prompt role" ? "var(--s4)" : "var(--s1)" }));
    g.append(svg("text", { x: 12, y: 15, class: "lbl", text: r.role }));
    const tl = (r.tools || []).length;
    g.append(svg("text", { x: 12, y: 28, text: `${r.kind}${tl ? ` · ${tl} tools` : ""}` }));
    const open = (r.tools || []).filter((n) => tools[n] && tools[n].risky && !tools[n].gated && !tools[n].sandboxed);
    hover(g, r.role, [`${r.role} (${r.kind})`, `model ${r.model}`, tl ? `tools: ${(r.tools || []).join(", ")}` : "no tools",
      open.length ? `unapproved risky: ${open.join(", ")}` : "", r.defined_in ? `defined in ${r.defined_in}` : ""].filter(Boolean));
    s.append(g);
  });
  models.forEach((m) => {
    const own = (roles.find((r) => r.model === m) || {}).status;
    const st = modelStatusAnywhere(m, own);
    const g = svg("g", { transform: `translate(${W - MW},${my[m]})`, class: "ag-node" });
    g.append(svg("rect", { width: MW, height: NH, rx: 6, fill: "var(--panel2)", stroke: st.st === "missing" ? "var(--crit)" : "var(--line)" }));
    g.append(svg("text", { x: 12, y: 15, class: "lbl", text: m.length > 38 ? m.slice(0, 37) + "…" : m }));
    g.append(svg("text", { x: 12, y: 28, class: MST[st.st][0], text: `${MST[st.st][1]}${st.where ? " on " + st.where : ""} · ${roles.filter((r) => r.model === m).length} role(s)` }));
    hover(g, m, [m, `${MST[st.st][1]}${st.where ? " on " + st.where : ""}`, `used by: ${roles.filter((r) => r.model === m).map((r) => r.role).join(", ")}`]);
    s.append(g);
  });
  card.append(s);
  if ((t.tools || []).length) {
    const grp = (label, list, cls) => list.length ? el("div", { class: "ag-tgroup" }, el("span", { class: "muted small", text: label }),
      ...list.map((x) => el("span", { class: `tag ${cls(x)}`, title: x.description || "", text: `${x.name}${x.default_on ? " •on" : ""}` }))) : null;
    const T = t.tools;
    card.append(el("div", { class: "ag-tools" },
      grp("Needs your approval", T.filter((x) => x.gated), () => "ag-t-gated"),
      grp("Sandboxed", T.filter((x) => x.sandboxed), () => "ag-t-sb"),
      grp("Runs freely", T.filter((x) => !x.gated && !x.sandboxed), (x) => (x.risky ? "ag-t-risk" : x.private_data && x.egress ? "ag-t-warn" : "")),
      el("div", { class: "muted small", text: "•on = enabled by default." + (t.sandbox_roles.length ? ` Sandbox tools only for: ${t.sandbox_roles.join(", ")}.` : "") +
        (Object.keys(t.limits || {}).length ? " Limits: " + Object.entries(t.limits).map(([k, v]) => `${k}=${v}`).join(", ") : "") })));
  }
  const rc = a.posture.checks.filter((c) => c.id.startsWith("role_"));
  card.append(el("div", { class: "ag-tchecks" }, ...rc.map((c) => el("div", { class: "small" }, statusChip(c.status), " ", el("b", { text: c.title }), " ", el("span", { class: "muted", text: c.detail })))));
  if ((t.guardrails || []).length) card.append(el("div", { class: "ag-refs" }, el("span", { class: "muted small", text: "Guardrails in code:" }), ...t.guardrails.map((g) => el("span", { class: "tag st-good", text: `✓ ${g}` }))));
  return card;
}

// ------------------------------------------------------------------ memory sphere
const SPH = window.__agSphere || (window.__agSphere = { yaw: 0.6, pitch: 0.35, raf: 0, hover: false, drag: null });
function memorySphere() {
  cancelAnimationFrame(SPH.raf);
  const box = el("div", { class: "fd-chart ag-sphere-box" });
  box.append(el("h3", { text: "Memory sphere" }),
    el("div", { class: "muted small", text: "Everything your agents remember, on one globe. Each cluster is an agent or a MemPalace wing; each dot is a memory store or room, sized by how much it holds. Red rings are memory with planted instructions. Drag to turn; click a dot for details." }));
  // points
  const clusters = [];
  AG.all.forEach((a) => {
    const st = ((a.memory || {}).stores || []).filter((x) => x.kind !== "models" && x.owner !== "MemPalace");
    if (st.length) clusters.push({ label: a.name, sub: a._host, agent: a, pts: st.map((x) => ({ w: x.bytes, kind: x.kind, poisoned: (x.poisoned || []).length,
      exposed: x.other_readable || x.other_writable, title: `${a.name}: ${STORE_LABEL[x.kind] || x.kind}`, lines: [x.path, `${bytes(x.bytes)} · ${x.files} file(s) · last change ${ago(x.newest)}`] })) });
    (a.palaces || []).forEach((p) => Object.entries(p.wings).forEach(([wing, rooms]) => {
      const bad = (p.poisoned || []).filter((x) => x.wing === wing);
      clusters.push({ label: `MemPalace · ${wing}`, sub: a._host, agent: a, palace: true, pts: Object.entries(rooms).map(([room, n]) => ({
        w: n, unit: "drawers", kind: "palace", poisoned: bad.filter((x) => x.room === room).length, exposed: p.other_readable || p.other_writable,
        title: `${wing} / ${room}`, lines: [`${n} drawer(s) in MemPalace`, p.path] })) });
    }));
  });
  if (!clusters.length) { box.append(el("div", { class: "muted small", text: "No agent memory found yet." })); return box; }
  const all = clusters.flatMap((c, ci) => c.pts.map((p) => Object.assign(p, { ci })));
  const nc = clusters.length, golden = Math.PI * (3 - Math.sqrt(5));
  clusters.forEach((c, i) => {                       // cluster centres spread evenly over the sphere (Fibonacci)
    const y = 1 - (i + 0.5) / nc * 2, r = Math.sqrt(1 - y * y), th = golden * i;
    c.cx = Math.cos(th) * r; c.cy = y; c.cz = Math.sin(th) * r;
    const spread = Math.min(0.55, 0.12 + 0.06 * Math.sqrt(c.pts.length));
    // tangent basis at the centre, points on a small golden spiral around it
    const up = Math.abs(c.cy) > 0.9 ? [1, 0, 0] : [0, 1, 0];
    const t1 = norm(cross(up, [c.cx, c.cy, c.cz])), t2 = cross([c.cx, c.cy, c.cz], t1);
    c.pts.forEach((p, j) => {
      const rr = spread * Math.sqrt((j + 0.5) / c.pts.length), a = j * golden;
      const v = norm([c.cx + rr * (Math.cos(a) * t1[0] + Math.sin(a) * t2[0]), c.cy + rr * (Math.cos(a) * t1[1] + Math.sin(a) * t2[1]), c.cz + rr * (Math.cos(a) * t1[2] + Math.sin(a) * t2[2])]);
      p.x = v[0]; p.y = v[1]; p.z = v[2];
    });
  });
  const maxw = Math.max(...all.map((p) => Math.log10((p.w || 1) + 1)));
  all.forEach((p) => { p.r = 4 + 12 * Math.log10((p.w || 1) + 1) / (maxw || 1); });
  const COL = Object.assign({}, STORE_COLOR, { palace: "var(--waf)" });
  const W = Math.max(420, Math.min(760, ($("ag-body").clientWidth || 900) - 380)), H = 500, R = Math.min(W, H) / 2 - 22, CX = W / 2, CY = H / 2;
  const wrap = el("div", { class: "ag-sphere-wrap" });
  const s = svg("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Memory sphere", class: "ag-sphere" });
  s.append(svg("circle", { cx: CX, cy: CY, r: R, fill: "none", stroke: "var(--line)", "stroke-dasharray": "2 5" }));
  const eq = svg("ellipse", { cx: CX, cy: CY, rx: R, ry: R * 0.3, fill: "none", stroke: "var(--grid)" });
  s.append(eq);
  const linkG = svg("g", {}), dotG = svg("g", {}), lblG = svg("g", {});
  s.append(linkG, dotG, lblG);
  const tip = tooltip(box);
  const links = all.map(() => { const l = svg("line", { stroke: "var(--grid)", "stroke-width": 1 }); linkG.append(l); return l; });
  const dots = all.map((p) => {
    const c = svg("circle", { fill: COL[p.kind] || "var(--muted)", stroke: p.poisoned ? "var(--crit)" : p.exposed ? "var(--med)" : "none", "stroke-width": p.poisoned ? 3 : 1.5, class: "ag-dot" });
    c.addEventListener("mouseenter", () => { SPH.hover = true; });
    c.addEventListener("mousemove", (ev) => { const b = box.getBoundingClientRect(); clear(tip).append(el("div", { class: "row" }, el("b", { text: p.title })));
      p.lines.forEach((l) => tip.append(el("div", { class: "row", text: l })));
      if (p.poisoned) tip.append(el("div", { class: "row" }, el("span", { class: "st-bad", text: `✕ ${p.poisoned} item(s) with planted instructions` })));
      if (p.exposed) tip.append(el("div", { class: "row" }, el("span", { class: "st-warn", text: "! other accounts can open this" })));
      placeTip(tip, box, ev.clientX - b.left, ev.clientY - b.top); });
    c.addEventListener("mouseleave", () => { SPH.hover = false; tip.classList.add("hidden"); });
    c.addEventListener("click", () => openAgent(clusters[p.ci].agent));
    dotG.append(c); return c;
  });
  const hubs = clusters.map((c) => { const t = svg("text", { class: "lbl ag-hub", "text-anchor": "middle", text: c.label.length > 28 ? c.label.slice(0, 27) + "…" : c.label }); lblG.append(t); return t; });
  const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function proj(x, y, z) {
    const cy = Math.cos(SPH.yaw), sy = Math.sin(SPH.yaw), cp = Math.cos(SPH.pitch), sp = Math.sin(SPH.pitch);
    const x1 = x * cy + z * sy, z1 = -x * sy + z * cy;
    const y2 = y * cp - z1 * sp, z2 = y * sp + z1 * cp;
    const k = 1 / (1.9 - z2 * 0.5);                    // gentle perspective
    return [CX + x1 * R * k * 1.15, CY - y2 * R * k * 1.15, z2];
  }
  function frame() {
    if (!s.isConnected) return;
    if (!SPH.hover && !SPH.drag && !reduce) SPH.yaw += 0.0025;
    const order = all.map((p, i) => [proj(p.x, p.y, p.z), i]).sort((a, b) => a[0][2] - b[0][2]);
    order.forEach(([[x, y, z], i]) => {
      const p = all[i], c = clusters[p.ci], [hx, hy] = proj(c.cx * 0.86, c.cy * 0.86, c.cz * 0.86);
      const d = dots[i], vis = 0.25 + 0.75 * (z + 1) / 2;
      d.setAttribute("cx", x.toFixed(1)); d.setAttribute("cy", y.toFixed(1));
      d.setAttribute("r", (p.r * (0.7 + 0.3 * (z + 1) / 2) * (p.poisoned ? 1 + 0.15 * Math.sin(Date.now() / 300) : 1)).toFixed(1));
      d.setAttribute("opacity", vis.toFixed(2));
      dotG.append(d);                                  // back-to-front
      const l = links[i];
      l.setAttribute("x1", hx.toFixed(1)); l.setAttribute("y1", hy.toFixed(1)); l.setAttribute("x2", x.toFixed(1)); l.setAttribute("y2", y.toFixed(1));
      l.setAttribute("opacity", (0.6 * vis).toFixed(2));
    });
    clusters.forEach((c, i) => {
      const [x, y, z] = proj(c.cx * 1.12, c.cy * 1.12, c.cz * 1.12);
      hubs[i].setAttribute("x", x.toFixed(1)); hubs[i].setAttribute("y", (y - 4).toFixed(1));
      const cut = nc > 12 ? 0.35 : -0.1;               // many wings: only label the clusters facing you
      hubs[i].setAttribute("opacity", z > cut ? (0.35 + 0.65 * z).toFixed(2) : 0);
    });
    SPH.raf = requestAnimationFrame(frame);
  }
  s.addEventListener("pointerdown", (ev) => { SPH.drag = [ev.clientX, ev.clientY, SPH.yaw, SPH.pitch]; s.setPointerCapture(ev.pointerId); });
  s.addEventListener("pointermove", (ev) => { if (!SPH.drag) return; const [x0, y0, yw, pt] = SPH.drag;
    SPH.yaw = yw + (ev.clientX - x0) / 150; SPH.pitch = Math.max(-1.2, Math.min(1.2, pt + (ev.clientY - y0) / 150)); });
  s.addEventListener("pointerup", () => { SPH.drag = null; });
  wrap.append(s);
  // side stats
  const pal = AG.all.flatMap((a) => a.palaces || []);
  const st = (n, l, cls) => el("div", { class: "ag-mk" }, el("div", { class: `n ${cls || ""}`, text: String(n) }), el("div", { class: "l", text: l }));
  const poisoned = all.reduce((n, p) => n + (p.poisoned || 0), 0), exposed = all.filter((p) => p.exposed).length;
  wrap.append(el("div", { class: "ag-sphere-side" },
    st(clusters.length, "Clusters (agents + wings)"), st(all.length, "Memory stores / rooms"),
    st(pal.reduce((n, p) => n + p.drawers, 0), "MemPalace drawers"), st(pal.reduce((n, p) => n + Object.keys(p.wings).length, 0), "MemPalace wings"),
    st(poisoned ? `✕ ${poisoned}` : "✓ 0", "Poisoned items", poisoned ? "st-bad" : "st-good"),
    st(exposed ? `! ${exposed}` : "✓ 0", "Open to other accounts", exposed ? "st-warn" : "st-good"),
    el("div", { class: "fd-legend small" }, ...["instructions", "memory", "history", "database"].map((k) => el("span", {}, el("i", { style: `background:${COL[k]}` }), STORE_LABEL[k])),
      el("span", {}, el("i", { style: "background:var(--waf)" }), "MemPalace room"),
      el("span", {}, el("i", { style: "background:transparent;outline:2px solid var(--crit)" }), "planted instructions"),
      el("span", {}, el("i", { style: "background:transparent;outline:2px solid var(--med)" }), "open to others"))));
  box.append(wrap);
  SPH.raf = requestAnimationFrame(frame);
  return box;
}
function cross(a, b) { return [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]; }
function norm(v) { const l = Math.hypot(v[0], v[1], v[2]) || 1; return [v[0] / l, v[1] / l, v[2] / l]; }
