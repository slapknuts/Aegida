"use strict";
// Local AI models: asks for permission, shows what the model wrote, turns it off again.
// What a model writes is shown as plain text (el() uses textContent), always labelled, never as an action.

const AI_JOBS = [
  ["explain", "Explain a finding in plain words", "Only when you click Explain on a finding."],
  ["monitor", "Write a short status briefing", "Every 6 hours, from Aegida's counts and the titles of the most severe findings."],
  ["alert", "Help with new alerts", "When new findings arrive, say why each one matters and which to look at first."],
];
let AI = null, AI_DRAWN = "";

async function renderLocalAI(force) {
  let s;
  try { s = await api("/api/ui/local-ai"); } catch (e) { return; }
  AI = s;
  const now = JSON.stringify(s) + (ME && ME.role) + Math.floor(Date.now() / 60000);
  if (!force && now === AI_DRAWN) return;       // the page refreshes every 10 s: leave buttons alone when nothing changed
  AI_DRAWN = now;
  const box = clear($("ai-panel")), admin = ME && ME.role === "admin";
  if (!s.available) return;
  const btn = (text, onclick, cls) => (admin ? el("button", { class: cls || "ghost", onclick, text }) : null);
  if (!s.enabled) {
    if (!admin) return;
    if (!s.ask) {
      box.append(el("p", { class: "muted small" }, "Help from local AI models is off. ", el("a", { href: "#", onclick: (e) => { e.preventDefault(); aiSetup(); }, text: "Set it up" })));
      return;
    }
    box.append(el("div", { class: "ai-box" }, el("b", { text: "Do you run AI models on this computer?" }),
      el("p", { text: "If you have one in Ollama, LM Studio or a similar app, Aegida can use it to explain findings, brief you on how your computers are doing and help you sort new alerts. Your data stays on your own computers, and the model can't change or hide anything." }),
      el("div", { class: "row" }, btn("Yes, look for them", aiSetup, "primary"), btn("Not now", () => aiAnswer("later")), btn("No, don't ask again", () => aiAnswer("no")))));
    return;
  }
  const card = el("div", { class: "ai-box" }, el("div", { class: "ai-head" }, el("b", { text: "Local AI" }),
    el("span", { class: "ai-by", text: `${s.model} on ${s.server.label} (${s.server.address.replace(/^https?:\/\//, "")})${s.busy ? " · working…" : s.brief_queued ? " · waiting…" : ""}` }), el("span", { class: "grow" }),
    s.jobs.includes("monitor") ? btn("New briefing", () => aiPost("brief", {}, "Writing a new briefing")) : null,
    btn("Change", aiSetup), btn("Turn off", aiOff)));
  if (s.error) card.append(el("div", { class: "warn", text: `⚠ Last try: ${s.error}. Aegida's own checks aren't affected.` }));
  if (s.briefing) {
    card.append(el("p", { text: s.briefing.summary }));
    if (s.briefing.watch.length) card.append(el("ul", {}, s.briefing.watch.map((w) => el("li", { text: w }))));
    card.append(el("div", { class: "ai-by", text: `Written by ${s.briefing.model} ${ago(s.briefing.ts)}. It can be wrong: the counts and findings on this page are what Aegida measured.` }));
  } else if (s.jobs.includes("monitor") && !s.error) card.append(el("p", { class: "muted small", text: "The first briefing is being written." }));
  if ((s.alerts || []).length) {
    card.append(el("h2", { text: "New findings, most pressing first" }), el("ol", { class: "ai-list" }, s.alerts.map((a) => el("li", {},
      el("span", { class: `pill ${a.severity}`, text: a.severity }),
      el("a", { href: "#", onclick: (e) => { e.preventDefault(); aiOpen(a.agent_id, a.finding_id); }, text: `${a.title} (${a.hostname})` }),
      el("div", { class: "small muted", text: a.why || "The model didn't comment on this one." })))),
      el("div", { class: "ai-by", text: `Severity comes from Aegida. The model only adds the comments and orders findings of equal severity.${s.alerts_total > s.alerts.length ? ` ${s.alerts_total - s.alerts.length} more are in the Findings tab.` : ""}` }));
  }
  box.append(card);
}

async function aiPost(op, body, msg) {
  try { await api(`/api/ui/local-ai/${op}`, { method: "POST", body }); if (msg) toast(msg); }
  catch (e) { toast(e.message); return false; }
  renderLocalAI(true); return true;
}
const aiAnswer = (answer) => aiPost("answer", { answer }, answer === "no" ? "OK. You can still set it up from the Overview." : "OK, Aegida will ask again in a week");
async function aiOff() {
  const ok = await confirmModal({ title: "Turn off local AI?", okText: "Turn off", danger: false,
    body: [el("p", { text: "Aegida stops using the model right away and deletes everything it wrote. Findings, rules and scans stay as they are." })] });
  if (ok) aiPost("off", {}, "Local AI is off");
}
async function aiOpen(agentId, findingId) {
  const all = await api(`/api/ui/findings?agent=${encodeURIComponent(agentId)}&status=all`).catch(() => []);
  const f = all.find((x) => x.id === findingId);
  if (f) openFinding(f); else toast("That finding is gone");
}

// ------------------------------------------------------------------ permission
async function aiSetup() {
  toast("Looking for local models…");
  let servers = [];
  try { servers = (await api("/api/ui/local-ai/find", { method: "POST", body: {} })).servers; } catch (e) { toast(e.message); return; }
  const cur = AI && AI.enabled ? AI : null;
  if (cur && !servers.some((s) => s.address === cur.server.address)) {
    try { servers.push(...(await api("/api/ui/local-ai/find", { method: "POST", body: { address: cur.server.address } })).servers); } catch (e) { /* listed servers still work */ }
  }
  const sel = el("select", { "aria-label": "Model" }), note = el("div");
  const addr = el("input", { placeholder: "127.0.0.1:11434", autocomplete: "off", spellcheck: "false", "aria-label": "Address of a model server" });
  const boxes = {};
  const sync = () => { $("m-ok").disabled = !sel.value || !AI_JOBS.some(([k]) => boxes[k].checked); };
  const fill = (pick) => {
    clear(sel); clear(note);
    servers.forEach((s, i) => s.models.forEach((m) => sel.append(el("option", { value: JSON.stringify([i, m.name]), text: `${m.name}${m.gb ? ` · ${m.gb} GB` : ""} · ${s.label} (${s.address.replace(/^https?:\/\//, "")})` }))));
    const first = servers.findIndex((s) => s.models.length);
    if (pick) sel.value = JSON.stringify(pick); else if (first >= 0) sel.value = JSON.stringify([first, servers[first].suggested]);
    sel.classList.toggle("hidden", !sel.options.length);
    if (!sel.options.length) note.append(el("p", { class: "warn", text: servers.length ? "A model server is running, but it has no local chat model Aegida can use." : "No running model server found. Start Ollama, LM Studio or a similar app and try again, or enter an address below." }));
    const hidden = servers.reduce((n, s) => n + s.cloud_hidden, 0);
    if (hidden) note.append(el("p", { class: "muted small", text: `${hidden} cloud model${hidden === 1 ? " isn't" : "s aren't"} listed: findings would leave your computers.` }));
    if (servers.some((s) => s.api !== "ollama" && s.models.length)) note.append(el("p", { class: "muted small", text: "For servers other than Ollama, Aegida can't always tell whether a model really runs locally. Pick one you know does." }));
    sync();
  };
  const look = el("button", { class: "ghost", text: "Check address", onclick: async () => {
    try {
      const r = (await api("/api/ui/local-ai/find", { method: "POST", body: { address: addr.value.trim() } })).servers;
      if (!r.length) return toast("No model server answered there");
      servers = servers.filter((s) => s.address !== r[0].address).concat(r);
      fill(r[0].suggested ? [servers.length - 1, r[0].suggested] : null);
    } catch (e) { toast(e.message); }
  } });
  sel.addEventListener("change", sync);
  const jobs = AI_JOBS.map(([k, label, detail]) => {
    boxes[k] = el("input", { type: "checkbox" }); boxes[k].checked = cur ? cur.jobs.includes(k) : true;
    boxes[k].addEventListener("change", sync);
    return el("label", { class: "ai-opt" }, boxes[k], el("span", {}, label, el("div", { class: "muted small", text: detail })));
  });
  const ask = confirmModal({ title: "Let Aegida use a local AI model?", okText: "Allow", danger: false, body: [
    el("h4", { class: "where", text: "Model" }), sel, note,
    el("details", {}, el("summary", { class: "muted small", text: "Another address (this computer or your Tailscale network)" }), el("div", { class: "ai-addr" }, addr, look)),
    el("h4", { class: "where", text: "It may" }), ...jobs,
    el("h4", { class: "where", text: "What it sees, and what it can't do" }),
    el("p", { class: "small", text: "The model sees finding titles and evidence such as file paths, program names and addresses, with passwords and keys removed where Aegida recognises them. It only writes text for you to read. It can't apply fixes, block, quarantine, dismiss or change a severity." }),
    el("p", { class: "small", text: "Models make mistakes, and attackers can write text meant to mislead them. Go by Aegida's own findings." })] });
  const at = cur ? servers.findIndex((s) => s.address === cur.server.address && s.models.some((m) => m.name === cur.model)) : -1;
  fill(at >= 0 ? [at, cur.model] : null);
  if (!(await ask)) return;
  const [i, model] = JSON.parse(sel.value);
  const body = { address: servers[i].address, model };
  AI_JOBS.forEach(([k]) => { body[k] = boxes[k].checked; });
  aiPost("allow", body, "Local AI is on");
}

// ------------------------------------------------------------------ one finding, in the drawer
function aiExplainBox(f) {
  const box = el("div");
  const draw = (r) => {
    clear(box);
    if (!r.allowed && !r.note) return;
    const admin = ME && ME.role === "admin", n = r.note;
    if (!n && !r.pending && !r.error && !admin) return;
    const card = el("div", { class: "ai-box" }, el("div", { class: "ai-head" }, el("b", { text: "In plain words" }), el("span", { class: "grow" }),
      admin && r.allowed && !r.pending ? el("button", { class: "ghost", onclick: run, text: n ? "Explain again" : "Explain with local AI" }) : null));
    if (r.pending) card.append(el("p", { class: "muted", text: "The model is working on it. The first answer can take a minute or two." }));
    if (r.error) card.append(el("div", { class: "warn", text: `⚠ No explanation: ${r.error}.` }));
    if (n && !r.pending) {
      card.append(el("p", { text: n.what }), el("p", { text: n.why }));
      if (n.checks.length) card.append(el("p", { text: "What you can check:" }), el("ul", {}, n.checks.map((c) => el("li", { text: c }))));
      card.append(el("div", { class: "ai-by", text: `Written by ${n.model} ${ago(n.ts)}. It can be wrong; the evidence below is what Aegida found.${n.stale ? " The finding has changed since." : ""}` }));
    }
    box.append(card);
  };
  const load = async () => {
    const r = await api(`/api/ui/local-ai/note?agent=${encodeURIComponent(f.agent_id)}&finding=${encodeURIComponent(f.id)}`).catch(() => null);
    if (!r) return;
    draw(r);
    if (r.pending) setTimeout(() => { if (box.isConnected && !$("drawer").classList.contains("hidden")) load(); }, 2000);
  };
  async function run() {
    try { await api("/api/ui/local-ai/explain", { method: "POST", body: { agent_id: f.agent_id, finding_id: f.id } }); load(); }
    catch (e) { toast(e.message); }
  }
  load();
  return box;
}
