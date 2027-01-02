"use strict";
// All finding text is attacker-influenced (file names, log lines, injected prompts).
// Everything is rendered with textContent via el(); innerHTML is never used.

const $ = (id) => document.getElementById(id);
const SEV = ["critical", "high", "medium", "low", "info"];
const sevRank = (s) => SEV.indexOf(s);
let CSRF = null, FINGERPRINT = null, AGENTS = [], FINDINGS = [], VIEW = "overview";

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined) e.append(k instanceof Node ? k : String(k));
  return e;
}
const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); return n; };
const ago = (ts) => {
  if (!ts) return "never";
  const s = Date.now() / 1000 - ts;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
};
const when = (ts) => ts ? new Date(ts * 1000).toLocaleString() : "";
function toast(msg) { const t = $("toast"); t.textContent = msg; t.classList.remove("hidden"); clearTimeout(t._h); t._h = setTimeout(() => t.classList.add("hidden"), 3500); }

async function api(path, opts = {}) {
  const o = { method: opts.method || "GET", headers: { "Content-Type": "application/json" }, credentials: "same-origin" };
  if (o.method !== "GET" && CSRF) o.headers["X-CSRF-Token"] = CSRF;
  if (opts.body) o.body = JSON.stringify(opts.body);
  const r = await fetch(path, o);
  const data = await r.json().catch(() => ({}));
  // a background refresh must never reset a sign-in already in progress (that hid the 2FA step)
  if (r.status === 401) { if (signedIn()) showAuth(false); throw new Error("login required"); }
  if (r.status === 403 && data.view_only) throw new Error("View-only account: you can look around, but changes are turned off.");
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

// ------------------------------------------------------------------ auth (password -> [new password] -> 2FA)
let STEP = "login", TICKET = null, ME = null, DEMO = false;
const authShow = (id, on) => $(id).classList.toggle("hidden", !on);
const signedIn = () => $("auth").classList.contains("hidden");
function showAuth(setup) {
  setStep(setup ? "setup" : "login");
  $("app").classList.add("hidden"); $("auth").classList.remove("hidden");
}
function setStep(step, r = {}) {
  STEP = step; $("auth-err").textContent = ""; $("auth-code").value = "";
  if (r.ticket) TICKET = r.ticket;
  const msg = {
    setup: "First run: create the admin account (12+ character password). Two-factor setup comes next.",
    login: DEMO ? "Sign in with the account you were given." : "Sign in to the console.",
    password: `Welcome, ${r.username || ""}. Choose your own password (12+ characters).`,
    mfa_setup: "Set up two-factor: scan this with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy), then enter the 6-digit code it shows.",
    mfa: "Enter the 6-digit code from your authenticator app.",
  }[step];
  $("auth-msg").textContent = msg;
  authShow("auth-user", step === "login" || step === "setup");
  authShow("auth-pw", step !== "mfa" && step !== "mfa_setup");
  authShow("auth-pw2", step === "setup" || step === "password");
  authShow("auth-qr", step === "mfa_setup");
  authShow("auth-code", step === "mfa" || step === "mfa_setup");
  authShow("auth-restart", step !== "login" && step !== "setup");
  $("auth-pw").setAttribute("autocomplete", step === "login" ? "current-password" : "new-password");
  $("auth-pw").placeholder = step === "password" ? "New password" : "Password";
  $("auth-btn").textContent = { setup: "Create account", login: "Continue", password: "Save password", mfa_setup: "Verify and sign in", mfa: "Verify" }[step];
  if (step === "mfa_setup") {
    $("auth-secret").textContent = (r.secret || "").replace(/(.{4})/g, "$1 ").trim();
    const img = $("auth-qr-img");
    if (r.qr) { img.src = r.qr; img.classList.remove("hidden"); } else img.classList.add("hidden");
  }
  setTimeout(() => (step === "mfa" || step === "mfa_setup" ? $("auth-code") : step === "password" ? $("auth-pw") : $("auth-user")).focus(), 30);
}
$("auth-restart").addEventListener("click", () => { TICKET = null; $("auth-pw").value = ""; $("auth-pw2").value = ""; setStep("login"); });
$("auth-form").addEventListener("submit", async (ev) => {
  ev.preventDefault(); $("auth-err").textContent = "";
  const pw = $("auth-pw").value, pw2 = $("auth-pw2").value;
  if ((STEP === "setup" || STEP === "password") && pw !== pw2) { $("auth-err").textContent = "Passwords don't match"; return; }
  const routes = {
    setup: ["/api/ui/setup", { username: $("auth-user").value, password: pw }],
    login: ["/api/ui/login", { username: $("auth-user").value, password: pw }],
    password: ["/api/ui/login/password", { ticket: TICKET, password: pw }],
    mfa_setup: ["/api/ui/login/mfa-setup", { ticket: TICKET, code: $("auth-code").value }],
    mfa: ["/api/ui/login/mfa", { ticket: TICKET, code: $("auth-code").value }],
  };
  const [path, body] = routes[STEP];
  $("auth-btn").disabled = true;
  try {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin", body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      $("auth-err").textContent = d.error || `HTTP ${r.status}`;
      if (d.restart) { TICKET = null; setTimeout(() => setStep("login"), 2500); }
      return;
    }
    $("auth-pw").value = ""; $("auth-pw2").value = "";
    if (d.step) return setStep(d.step, d);
    TICKET = null; CSRF = d.csrf; boot();
  } catch (e) { $("auth-err").textContent = e.message; }
  finally { $("auth-btn").disabled = false; }
});
$("btn-logout").addEventListener("click", async () => { await api("/api/ui/logout", { method: "POST" }).catch(() => {}); CSRF = null; ME = null; showAuth(false); });
function applyMe() {
  const admin = ME && ME.role === "admin";
  document.body.classList.toggle("viewer", !admin);
  document.querySelectorAll(".admin-only").forEach((n) => n.classList.toggle("hidden", !admin));
  $("demo-badge").classList.toggle("hidden", !DEMO);
  if (!ME) return;
  let t = `${ME.username} · ${admin ? "admin" : "view only"}`;
  if (ME.temporary && ME.expires_at) t += ` · expires ${new Date(ME.expires_at * 1000).toLocaleString()}`;
  $("me-badge").textContent = t;
}

// ------------------------------------------------------------------ nav
document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
function setView(v) {
  window.scrollTo(0, 0);
  VIEW = v;
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
  document.querySelectorAll(".view").forEach((s) => s.classList.toggle("hidden", s.id !== `view-${v}`));
  refresh();
}

// ------------------------------------------------------------------ modal (typed confirmation gate)
function confirmModal({ title, body, word, okText = "Confirm", danger = true }) {
  return new Promise((resolve) => {
    $("m-title").textContent = title;
    const b = clear($("m-body"));
    body.forEach((n) => b.append(n));
    let input = null;
    if (word) {
      b.append(el("p", { class: "muted", text: `Type ${word} to confirm.` }));
      input = el("input", { autocomplete: "off", spellcheck: "false" });
      b.append(input);
    }
    const ok = $("m-ok"); ok.textContent = okText; ok.className = danger ? "danger" : "";
    ok.disabled = !!word;
    if (input) { input.addEventListener("input", () => { ok.disabled = input.value !== word; }); setTimeout(() => input.focus(), 30); }
    $("modal").classList.remove("hidden");
    const done = (v) => { $("modal").classList.add("hidden"); ok.onclick = null; $("m-cancel").onclick = null; resolve(v); };
    ok.onclick = () => done(word ? input.value : true);
    $("m-cancel").onclick = () => done(null);
  });
}

// ------------------------------------------------------------------ overview
function renderOverview() {
  const totals = {};
  AGENTS.forEach((a) => SEV.forEach((s) => { totals[s] = (totals[s] || 0) + (a.open[s] || 0); }));
  const sum = clear($("summary"));
  SEV.forEach((s) => sum.append(el("div", { class: `stat ${s}`, onclick: () => { $("f-sev").value = s === "info" ? "info" : s; $("f-new").checked = false; setView("findings"); } },
    el("div", { class: "n", text: totals[s] || 0 }), el("div", { class: "l", text: `${s} open` }))));

  api("/api/ui/attacks").then((at) => {
    const old = $("attack-banner"); if (old) old.remove();
    if (!at.count_24h) return;
    const last = at.recent[0] || {};
    sum.after(el("div", { id: "attack-banner", class: "attack-banner" },
      el("b", { text: `${at.count_24h} attack${at.count_24h === 1 ? "" : "s"} on this console blocked in the last 24 h` }),
      el("span", { class: "small", text: ` · latest: ${(last.reasons || []).join(", ") || "injection attempt"} on ${last.path || "?"} from ${last.ip || "?"} ${ago(last.ts)}` +
        ` · top senders: ${at.top_ips.map(([ip, n]) => `${ip} (${n})`).join(", ")} · details in Activity` })));
  }).catch(() => {});
  const box = clear($("agents"));
  if (!AGENTS.length) {
    box.append(el("div", { class: "agent" }, el("div", { class: "name", text: "No agents yet" }),
      el("p", { class: "muted", text: "Click “+ Add agent” to enroll this Mac or your server." })));
  }
  AGENTS.forEach((a) => {
    const phone = isPhone(a), readOnly = phone || isWindowsApp(a);
    const online = a.last_seen && Date.now() / 1000 - a.last_seen < (phone ? 3600 : 120);   // a phone checks in every ~15 min
    const meta = a.last_meta || {};
    const counts = el("div", { class: "counts" });
    SEV.slice(0, 4).forEach((s) => { if (a.open[s]) counts.append(el("span", { class: `pill ${s}`, text: `${a.open[s]} ${s}` })); });
    if (!counts.childNodes.length) counts.append(el("span", { class: "muted small", text: "No open findings" }));
    const warns = [];
    if (meta.euid !== undefined && meta.euid !== 0 && meta.euid !== null) warns.push("Agent is not running as root: visibility is limited.");
    if (meta.baseline_exists === false) warns.push("No baseline yet. Review findings, then Rebaseline.");
    if (meta.paused) warns.push(`Paused on the ${phone ? "phone" : "computer"}. The findings here are from before that.`);
    Object.entries(meta.collectors || {}).forEach(([k, v]) => { if (!v.ok) warns.push(`Collector ${k} failed: ${v.error}`); });
    const cmd = (type, label, cls) => el("button", { class: cls || "ghost", disabled: a.revoked ? "" : null, onclick: () => sendCommand(a, type, label) , text: label });
    box.append(el("div", { class: "agent" },
      el("div", { class: "top" }, el("span", { class: "name", text: a.hostname }),
        el("span", { class: online ? "online small" : "offline small", text: a.revoked ? "revoked" : online ? "● online" : `○ last seen ${ago(a.last_seen)}` })),
      el("div", { class: "meta", text: `${a.os}${phone && meta.phone ? ` ${meta.phone.android} · ${meta.phone.model} · security update ${meta.phone.security_patch}` : ""}${meta.windows ? ` · ${meta.windows.product} ${meta.windows.version} (${meta.windows.build})` : ""} · agent ${a.version} · last scan ${ago(a.last_scan)}${readOnly ? "" : ` · ${(a.quarantine || []).length} quarantined`}` }),
      counts,
      el("div", { class: "btns" }, cmd("scan", "Scan now", "primary"), readOnly ? "" : cmd("deep_scan", "Deep scan"), cmd("rebaseline", "Rebaseline"),
        el("button", { class: "ghost", onclick: () => { $("f-agent").value = a.id; $("f-new").checked = false; setView("findings"); }, text: "View findings" }),
        a.revoked
          ? el("button", { class: "danger", onclick: () => deleteAgent(a), text: "Delete" })
          : el("button", { class: "ghost", onclick: () => revoke(a), text: "Revoke" })),
      ...warns.map((w) => el("div", { class: "warn", text: `⚠ ${w}` }))));
  });
}

function isPhone(a) { return a.os === "Android"; }
function isWindowsApp(a) { return !!(a.last_meta || {}).windows; }   // the read-only Windows client says so in its reports

async function sendCommand(agent, type, label) {
  if (type === "rebaseline") {
    const ok = await confirmModal({ title: `Rebaseline ${agent.hostname}?`, okText: "Rebaseline", word: "BASELINE",
      body: [el("p", { text: "Everything currently present on this host will be treated as normal. Later scans will only highlight what changes after this." }),
             el("p", { class: "muted", text: "Do this after you have reviewed the open findings, not before." })] });
    if (!ok) return;
  }
  try { await api("/api/ui/command", { method: "POST", body: { agent_id: agent.id, type } }); toast(`${label} queued for ${agent.hostname}; ${isPhone(agent) ? "the phone picks it up at its next check-in, usually within 15 minutes" : "the agent picks it up within ~15s"}`); }
  catch (e) { toast(e.message); }
}
async function revoke(agent) {
  const ok = await confirmModal({ title: `Revoke ${agent.hostname}?`, word: "REVOKE", okText: "Revoke",
    body: [el("p", { text: "The agent's token stops working immediately. You'd need a new enrollment code to add it back." })] });
  if (!ok) return;
  await api("/api/ui/revoke", { method: "POST", body: { agent_id: agent.id } }); refresh();
}
async function deleteAgent(agent) {
  const nf = Object.values(agent.open || {}).reduce((x, y) => x + y, 0);
  const typed = await confirmModal({ title: `Delete ${agent.hostname}?`, word: "DELETE", okText: "Delete permanently",
    body: [el("p", { text: "This permanently removes the agent from the console, along with:" }),
      el("ul", { class: "reasons" }, el("li", { text: `its findings (${nf} open)` }), el("li", { text: "its command history" })),
      el("p", { class: "muted", text: "The audit log entry is kept. Nothing on the machine itself is touched: files it quarantined stay quarantined there. To monitor that machine again, enroll it with a new code." })] });
  if (!typed) return;
  try { await api("/api/ui/delete-agent", { method: "POST", body: { agent_id: agent.id, confirm: typed } }); toast(`${agent.hostname} deleted`); refresh(); }
  catch (e) { toast(e.message); }
}

// ------------------------------------------------------------------ enrollment
$("btn-enroll").addEventListener("click", async () => {
  const r = await api("/api/ui/enroll-code", { method: "POST" });
  const local = `sudo aegida-agent enroll --console http://127.0.0.1:${location.port || 8765} --code ${r.code} --start`;
  const copyBlock = (text) => {
    const btn = el("button", { class: "ghost small copy", text: "Copy" });
    btn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(text); btn.textContent = "Copied"; setTimeout(() => { btn.textContent = "Copy"; }, 1500); }
      catch { btn.textContent = "Select & copy manually"; }
    });
    return el("div", { class: "cmd" }, el("pre", { text }), btn);
  };
  const body = [
    el("p", { class: "muted small", text: `One-time code ${r.code}: valid 15 minutes, works once.` }),
    el("h4", { class: "where", text: "① On THIS Mac (the one showing this page)" }),
    copyBlock(local),
  ];
  if (r.fingerprint) {
    const host = r.lan_ip || r.mdns_name || "MAC-IP-ADDRESS";
    const remote = `sudo /usr/local/bin/aegida-agent enroll --console https://${host}:${r.agent_port} --code ${r.code} \\\n  --fingerprint ${r.fingerprint} --start`;
    body.push(el("h4", { class: "where", text: "② On your SERVER (any other machine)" }), copyBlock(remote));
    const alt = [];
    if (r.lan_ip && r.mdns_name) alt.push(`If this Mac's IP changes, https://${r.mdns_name}:${r.agent_port} also works.`);
    alt.push("The fingerprint pins this console's certificate, so the agent refuses to talk to anything impersonating it.");
    alt.push("Each code works once. Enrolling both machines needs two codes: click + Add agent again.");
    alt.forEach((t) => body.push(el("p", { class: "muted small", text: t })));
    if (r.phone_link) {
      body.push(el("h4", { class: "where", text: "③ On an ANDROID PHONE" }),
        el("p", { class: "small", text: "Install the Aegida app on the phone (see android/README.md), then scan this with the phone's camera, or paste the link into the app." }));
      if (r.phone_qr) body.push(el("img", { class: "phone-qr", src: r.phone_qr, alt: "Setup QR code for the Aegida phone app" }));
      body.push(copyBlock(r.phone_link));
      body.push(el("h4", { class: "where", text: "④ On a WINDOWS COMPUTER" }),
        el("p", { class: "small", text: "Run aegida-setup.exe there (see windows/README.md) and paste this link into it. Each computer needs its own link: click + Add agent again for the next one." }),
        copyBlock(r.phone_link));
      if (!r.tailscale_ip) body.push(el("p", { class: "warn", text: "Tailscale looks off on this Mac, so this link only works on your home network. Turn it on and click + Add agent again." }));
    }
  } else {
    body.push(el("p", { class: "warn", text: "To add your server, reinstall with --remote-agents (turns on the TLS agent port 8766)." }));
  }
  await confirmModal({ title: "Add an agent", body, okText: "Done", danger: false });
  refresh();
});

// ------------------------------------------------------------------ findings
["f-agent", "f-sev", "f-cat", "f-status", "f-new"].forEach((id) => $(id).addEventListener("change", loadFindings));
$("f-q").addEventListener("input", renderFindings);

async function loadFindings() {
  const p = new URLSearchParams();
  if ($("f-agent").value) p.set("agent", $("f-agent").value);
  if ($("f-cat").value) p.set("category", $("f-cat").value);
  p.set("status", $("f-status").value);
  if ($("f-new").checked) p.set("new", "1");
  FINDINGS = await api(`/api/ui/findings?${p}`);
  renderFindings();
}
function hostOf(id) { const a = AGENTS.find((x) => x.id === id); return a ? a.hostname : id; }
function renderFindings() {
  const min = sevRank($("f-sev").value), q = $("f-q").value.toLowerCase();
  const rows = FINDINGS.filter((f) => sevRank(f.severity) <= min && (!q || (f.title + " " + JSON.stringify(f.evidence)).toLowerCase().includes(q)));
  const tb = clear($("findings"));
  $("findings-empty").classList.toggle("hidden", rows.length > 0);
  rows.forEach((f) => {
    const title = el("td", {}, f.title);
    if (f.confidence === "heuristic") title.append(el("span", { class: "tag verify", text: "VERIFY" }));
    if (f.new_since_baseline === 1) title.append(el("span", { class: "tag new", text: "NEW" }));
    if (f.status !== "open") title.append(el("span", { class: "tag", text: f.status }));
    tb.append(el("tr", { class: "click", onclick: () => openFinding(f) },
      el("td", {}, el("span", { class: `pill ${f.severity}`, text: f.severity })),
      el("td", { text: hostOf(f.agent_id) }), el("td", { class: "muted", text: f.category }), title,
      el("td", { class: "muted small", text: ago(f.last_seen) }),
      el("td", {}, f.action && f.status === "open" ? el("span", { class: "tag", text: f.action.type.replace("_", " ") }) : "")));
  });
}

const ACTION_TEXT = {
  apply_fix: (a) => `Apply the "${a.target}" fix on this host. The agent re-checks the system first and refuses if anything changed since you approved it. ` +
    ((a.extra || {}).reversible ? "Reversible from the Fixes tab." : "NOT reversible."),
  quarantine_file: (a) => `Move ${a.target} into quarantine and lock it (mode 000). Reversible from the Quarantine tab. Refuses if the file's SHA-256 no longer matches.`,
  disable_persistence: (a) => `Stop and unload this ${a.platform_hint || ""} item and move its definition (${a.target}) into quarantine. The program stops and won't start again until you restore it. To undo: Quarantine tab > Restore.`,
  kill_process: (a) => `Terminate pid ${a.target} (${a.expect_name}). Not reversible. Refuses if that PID now belongs to a different program.`,
};

function openFinding(f) {
  $("d-title").textContent = f.title;
  const b = clear($("d-body"));
  const ev = f.evidence || {};
  b.append(el("div", { class: "kv" },
    el("div", { class: "k", text: "Severity" }), el("div", {}, el("span", { class: `pill ${f.severity}`, text: f.severity })),
    el("div", { class: "k", text: "Confidence" }), el("div", { text: f.confidence === "heuristic" ? "heuristic: pattern match, verify before acting" : f.confidence }),
    el("div", { class: "k", text: "Host" }), el("div", { text: hostOf(f.agent_id) }),
    el("div", { class: "k", text: "Category" }), el("div", { text: f.category }),
    el("div", { class: "k", text: "First / last seen" }), el("div", { text: `${when(f.first_seen)} / ${when(f.last_seen)}` }),
    el("div", { class: "k", text: "New since baseline" }), el("div", { text: f.new_since_baseline === null ? "no baseline yet" : f.new_since_baseline ? "yes" : "no" }),
    el("div", { class: "k", text: "MITRE" }), el("div", { class: "mono", text: (f.mitre || []).join(", ") || "-" }),
    el("div", { class: "k", text: "Controls" }), el("div", {}, (ev.controls || []).length ? controlChips(ev.controls) : "-"),
    el("div", { class: "k", text: "Finding id" }), el("div", { class: "mono", text: f.id })));
  if ((ev._injection || []).length || (ev._hidden_chars || []).length) {
    b.append(el("div", { class: "warn-box" },
      el("b", { text: "⚠ This finding quotes text that tries to instruct an AI" }),
      el("p", { class: "small", text: "It's shown as plain text and nothing in Aegida acts on it. Don't paste it into an AI assistant as instructions." }),
      el("ul", { class: "small" }, ...(ev._injection || []).map((x) => el("li", { text: `${x.field}: ${x.reasons.join("; ")}` })),
        ...(ev._hidden_chars || []).map((x) => el("li", { text: `${x.field}: ${x.note}` })))));
  }
  if (typeof aiExplainBox === "function") b.append(aiExplainBox(f));
  if (ev.about) b.append(el("h2", { text: "What this rule asks for" }), el("p", { class: "pre-wrap", text: ev.about }));
  if (ev.by_hand) b.append(el("h2", { text: "Why Aegida won't apply it" }), el("p", { text: ev.by_hand }));
  if (ev.fix_plan) {
    b.append(el("h2", { text: "Fix plan" }), planBlock(ev.fix_plan, ev.reversible, ev.risk));
  } else if (ev.fix) {
    b.append(el("h2", { text: "How to fix" }), el("p", { text: ev.fix }));
  }
  if (ev.packages) b.append(el("h2", { text: "Packages" }), el("pre", { text: ev.packages.join("\n") }));
  const reasons = ev.reasons || ev.traits;
  if (reasons && reasons.length) b.append(el("h2", { text: "Why it was flagged" }), el("ul", { class: "reasons" }, reasons.map((r) => el("li", { text: r }))));
  if (ev.snippets && ev.snippets.length) b.append(el("h2", { text: "Matched text" }), el("pre", { text: ev.snippets.join("\n\n---\n\n") }));
  b.append(el("h2", { text: "Evidence" }), el("pre", { text: JSON.stringify(ev, null, 2) }));

  const row = el("div", { class: "row" });
  const last = lastActionBox(f);
  if (last) b.append(last.box);
  if (f.action && f.status === "open" && !(last && last.waiting)) {
    const a = f.action;
    b.append(el("div", { class: "action-box" }, el("strong", { text: `Available action: ${a.type.replace(/_/g, " ")}` }),
      el("p", { class: "muted", text: (ACTION_TEXT[a.type] || (() => ""))(a) }),
      el("button", { class: "danger", onclick: () => approve(f), text: "Review & approve…" })));
  }
  if (f.status === "open") row.append(el("button", { class: "ghost", onclick: () => setStatus(f, "dismissed"), text: "Dismiss (expected / benign)" }));
  if (f.status === "dismissed") row.append(el("button", { class: "ghost", onclick: () => setStatus(f, "open"), text: "Reopen" }));
  b.append(row);
  $("drawer").classList.remove("hidden");
}
$("d-close").addEventListener("click", () => $("drawer").classList.add("hidden"));

// What became of the action already approved for this finding, with its undo. Without this an item that was just
// approved looked untouched and only offered the same action again.
function lastActionBox(f) {
  const c = f.last_action;
  if (!c) return null;
  const host = AGENTS.find((x) => x.id === f.agent_id) || {}, box = el("div", { class: "action-box" });
  const say = (head, text) => box.append(el("strong", { text: head }), el("p", { class: "muted", text }));
  if (c.status === "pending" || c.status === "sent") {
    say("Approved, not finished yet", `Approved ${ago(c.at)}. ${hostOf(f.agent_id)} picks it up, applies it and scans again before it reports back, which can take a few minutes.`);
    return { box, waiting: true };
  }
  if (c.status !== "done") {
    say("The last attempt didn't work", `${when(c.at)}: ${c.message || "no reason given"}`);
    return { box };
  }
  const q = c.qid && (host.quarantine || []).find((x) => x.qid === c.qid);
  const fx = c.rid && (host.fixes || []).find((x) => x.rid === c.rid);
  if (q || (fx && fx.reversible)) {
    say("Applied", `Done ${when(c.at)}.` + (q ? ` ${q.original_path} is in quarantine.` : ""));
    box.append(el("button", { class: "ghost admin-only", onclick: () => (q ? restore(host, q) : revertFix(host, fx)), text: "Undo…" }));
  } else if (c.qid || c.rid) say("Applied earlier", `Done ${when(c.at)}. ${fx ? "It can't be undone from here." : "It has been undone since."}`);
  else if (c.edited) say("Applied", `Done ${when(c.at)}. The line in ${c.edited} now starts with "# disabled by aegida". To undo it, remove that comment on ${hostOf(f.agent_id)}.`);
  else say("Applied", `Done ${when(c.at)}. There is nothing to undo from here.`);
  return { box };
}

function planBlock(plan, reversible, risk) {
  const box = el("div", { class: "plan" });
  box.append(el("ol", { class: "reasons" }, (plan.steps || []).map((x) => el("li", { class: "mono", text: x }))));
  (plan.notes || []).forEach((n) => box.append(el("p", { class: "warn", text: `⚠ ${n}` })));
  if (plan.script) box.append(el("details", {}, el("summary", { class: "small", text: "Exact script that will run" }), el("pre", { text: plan.script })));
  box.append(el("p", { class: "muted small", text: `Reversible: ${reversible ? "yes" : "NO"} · Risk of breaking something you use: ${risk || "low"}` }));
  return box;
}

async function approve(f) {
  const a = f.action, word = String((a.extra && a.extra.confirm_word) || a.type.toUpperCase());
  const body = [el("div", { class: "kv" },
    el("div", { class: "k", text: "Host" }), el("div", { text: hostOf(f.agent_id) }),
    el("div", { class: "k", text: "Action" }), el("div", { text: a.type }),
    el("div", { class: "k", text: "Target" }), el("div", { class: "mono", text: a.target }),
    ...(a.type === "disable_persistence" && f.evidence && f.evidence.cmdline ? [el("div", { class: "k", text: "Runs" }), el("div", { class: "mono", text: f.evidence.cmdline })] : []),
    ...(a.expect_sha256 ? [el("div", { class: "k", text: "Must match" }), el("div", { class: "mono", text: a.expect_sha256 })] : []),
    ...(a.expect_name ? [el("div", { class: "k", text: "Process name" }), el("div", { class: "mono", text: a.expect_name })] : [])),
    el("p", { text: (ACTION_TEXT[a.type] || (() => ""))(a) })];
  if (a.type === "apply_fix" && f.evidence && f.evidence.fix_plan) body.push(planBlock(f.evidence.fix_plan, f.evidence.reversible, f.evidence.risk));
  if (f.confidence === "heuristic") body.push(el("p", { class: "warn", text: "⚠ This is a heuristic finding. Make sure you know what this item is before acting on it." }));
  const typed = await confirmModal({ title: "Approve action", body, word, okText: "Approve & send" });
  if (!typed) return;
  try {
    await api("/api/ui/approve", { method: "POST", body: { agent_id: f.agent_id, finding_id: f.id, confirm: typed } });
    toast("Approved. The signed command is queued for the agent.");
    if (typeof stigStale === "function") stigStale();
    $("drawer").classList.add("hidden"); refresh();
  } catch (e) { toast(e.message); }
}
async function setStatus(f, status) {
  await api("/api/ui/finding-status", { method: "POST", body: { agent_id: f.agent_id, finding_id: f.id, status } });
  $("drawer").classList.add("hidden"); toast(status === "dismissed" ? "Dismissed" : "Reopened"); if (VIEW === "stig") renderStig(true); else loadFindings();
}

// ------------------------------------------------------------------ fixes
$("go-vulns").addEventListener("click", (e) => { e.preventDefault(); $("f-cat").value = "vuln"; $("f-new").checked = false; $("f-sev").value = "info"; setView("findings"); });
function renderFixes() {
  const tb = clear($("fixes")); let n = 0;
  AGENTS.forEach((a) => (a.fixes || []).forEach((fx) => {
    n++;
    const what = Object.entries(fx.params || {}).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ");
    const status = fx.verified === false ? el("span", { class: "warn", text: "applied, not verified" }) : el("span", { class: "st-done", text: "applied ✓" });
    tb.append(el("tr", {}, el("td", { text: a.hostname }), el("td", { class: "small", text: when(fx.applied_at) }),
      el("td", { text: fx.title }), el("td", { class: "mono", text: what.slice(0, 300) }), el("td", {}, status),
      el("td", {}, fx.reversible ? el("button", { class: "ghost", onclick: () => revertFix(a, fx), text: "Revert" })
                                 : el("span", { class: "muted small", text: "permanent" }))));
  }));
  $("fixes-empty").classList.toggle("hidden", n > 0);
}
async function revertFix(a, fx) {
  const typed = await confirmModal({ title: `Revert "${fx.title}" on ${a.hostname}?`, word: "REVERT", okText: "Revert",
    body: [el("p", { text: "This puts back the settings recorded before the fix was applied:" }),
           fx.fix_id && fx.fix_id.startsWith("stig:") ? stigSaved(fx.before || {}) : el("pre", { text: JSON.stringify(fx.before || {}, null, 2) })] });
  if (!typed) return;
  try { await api("/api/ui/revert-fix", { method: "POST", body: { agent_id: a.id, rid: fx.rid, confirm: typed } }); toast("Revert queued"); $("drawer").classList.add("hidden"); refresh(); }
  catch (e) { toast(e.message); }
}

// ------------------------------------------------------------------ quarantine
function renderQuarantine() {
  const tb = clear($("quarantine")); let n = 0;
  AGENTS.forEach((a) => (a.quarantine || []).forEach((q) => {
    n++;
    tb.append(el("tr", {}, el("td", { text: a.hostname }), el("td", { class: "small", text: when(q.quarantined_at) }),
      el("td", { class: "mono", text: q.original_path }), el("td", { class: "mono", text: (q.sha256 || "").slice(0, 16) + "…" }),
      el("td", {}, el("button", { class: "ghost", onclick: () => restore(a, q), text: "Restore" }))));
  }));
  $("quarantine-empty").classList.toggle("hidden", n > 0);
}
async function restore(a, q) {
  const typed = await confirmModal({ title: "Restore file?", word: "RESTORE", okText: "Restore",
    body: [el("p", { text: "This puts the file back where it was, with its original permissions:" }), el("pre", { text: q.original_path })] });
  if (!typed) return;
  try { await api("/api/ui/restore", { method: "POST", body: { agent_id: a.id, qid: q.qid, confirm: typed } }); toast("Restore queued"); $("drawer").classList.add("hidden"); refresh(); }
  catch (e) { toast(e.message); }
}

// ------------------------------------------------------------------ activity
async function renderActivity() {
  const [cmds, audit] = await Promise.all([api("/api/ui/commands"), api("/api/ui/audit")]);
  const tc = clear($("commands"));
  cmds.forEach((c) => tc.append(el("tr", {}, el("td", { class: "small", text: when(c.created) }), el("td", { text: hostOf(c.agent_id) }),
    el("td", { text: c.type + (c.action ? `: ${c.action.type} ${c.action.target}` : c.qid ? ` ${c.qid}` : c.rid ? ` ${c.rid}` : "") }),
    el("td", { class: `st-${c.status}`, text: c.status }), el("td", { class: "small", text: c.result ? c.result.message || "" : "" }))));
  const ta = clear($("audit"));
  audit.forEach((x) => ta.append(el("tr", {}, el("td", { class: "small", text: when(x.ts) }), el("td", { text: x.actor }),
    el("td", { text: x.event }), el("td", { class: "mono", text: (x.detail || "").slice(0, 300) }))));
}

// ------------------------------------------------------------------ refresh loop
async function refresh() {
  // re-rendering empties the view for a moment, which makes the browser jump to the top: keep the reader's place
  const scrollers = [document.scrollingElement, ...document.querySelectorAll(".view, main, #app")].filter(Boolean);
  const saved = scrollers.map((n) => [n, n.scrollTop]);
  const view = document.querySelector(".view:not(.hidden)");
  if (view) view.style.minHeight = `${view.offsetHeight}px`;   // hold the height so nothing clamps while rebuilding
  try {
    AGENTS = await api("/api/ui/agents");
    const sel = $("f-agent"), cur = sel.value;
    clear(sel).append(el("option", { value: "", text: "All agents" }), ...AGENTS.map((a) => el("option", { value: a.id, text: a.hostname })));
    sel.value = cur;
    if (VIEW === "overview") { renderOverview(); if (typeof renderLocalAI === "function") renderLocalAI(); }
    if (VIEW === "findings") await loadFindings();
    if (VIEW === "quarantine") renderQuarantine();
    if (VIEW === "fixes") renderFixes();
    if (VIEW === "frontdoor") await renderFrontdoor();
    if (VIEW === "stig" && typeof renderStig === "function") await renderStig();
    if (VIEW === "network" && typeof renderNetwork === "function") await renderNetwork();
    if (VIEW === "agents" && typeof renderAgents === "function") await renderAgents();
    if (VIEW === "shells" && typeof renderShells === "function") await renderShells();
    if (VIEW === "activity") await renderActivity();
    if (VIEW === "users" && typeof renderUsers === "function") await renderUsers();
    $("refresh-note").textContent = `updated ${new Date().toLocaleTimeString()}`;
  } catch (e) { if (e.message !== "login required") $("refresh-note").textContent = `refresh failed: ${e.message}`; }
  finally {
    if (view) view.style.minHeight = "";
    saved.forEach(([n, y]) => { if (n.scrollTop !== y) n.scrollTop = y; });
  }
}
let timer = null;
function start() {
  $("auth").classList.add("hidden"); $("app").classList.remove("hidden");
  refresh(); clearInterval(timer); timer = setInterval(() => { if (signedIn() && document.visibilityState === "visible" && $("modal").classList.contains("hidden")) refresh(); }, 10000);
}
async function boot() {
  const s = await api("/api/ui/state");
  FINGERPRINT = s.fingerprint; DEMO = !!s.demo; ME = s.me;
  authShow("auth-demo", DEMO);
  if (s.setup_needed) return showAuth(true);
  if (!s.logged_in) return showAuth(false);
  CSRF = s.csrf; applyMe(); start();
}
boot();

// ------------------------------------------------------------------ front door (IDS/IPS)
const SVGNS = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}, ...kids) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "text") e.textContent = v; else if (k.startsWith("on")) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  kids.flat().forEach((k) => k && e.append(k));
  return e;
}
// series colours by position: the app names come from the agent (the front door's Caddyfile), not from here
const APP_PALETTE = ["var(--s1)", "var(--s2)", "var(--s3)", "var(--s4)"];
let APP_COLOR = {};
const fmtN = (n) => (n || 0).toLocaleString();
const hourLabel = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "numeric" });
// Round tick step (1/2/5 x 10^k) giving about 4 gridlines; max is a whole number of steps.
function niceScale(v) {
  v = Math.max(4, v); const raw = v / 4, p = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 5, 10].map((m) => m * p).find((x) => x >= raw);
  return { step, max: Math.ceil(v / step) * step };
}

function tooltip(box) { const t = el("div", { class: "fd-tip hidden" }); box.append(t); return t; }
function placeTip(t, box, x, y) {
  const bw = box.clientWidth; t.classList.remove("hidden");
  const tw = t.offsetWidth; let left = x + 14; if (left + tw > bw - 4) left = x - tw - 14;
  t.style.left = `${Math.max(4, left)}px`; t.style.top = `${Math.max(4, y - 10)}px`;
}

function chartWidth() { return Math.max(480, ($("fd-body").clientWidth || 900) - 30); }
function lineChart(hours, series, title) {
  const W = chartWidth(), H = 240, L = 40, R = 104, T = 10, B = 26, pw = W - L - R, ph = H - T - B;
  const names = Object.keys(series).slice(0, APP_PALETTE.length);   // in the front door's own order
  APP_COLOR = Object.fromEntries(names.map((n, i) => [n, APP_PALETTE[i]]));
  const { step, max } = niceScale(Math.max(1, ...names.flatMap((n) => series[n])));
  const x = (i) => L + (hours.length < 2 ? 0 : (i / (hours.length - 1)) * pw);
  const y = (v) => T + ph - (v / max) * ph;
  const box = el("div", { class: "fd-chart viz-root" }, el("h3", { text: title }));
  const legend = el("div", { class: "fd-legend" });
  names.forEach((n) => legend.append(el("span", {}, el("i", { style: `background:${APP_COLOR[n]}` }), n)));
  box.append(legend);
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": `${title}, last 24 hours, one line per app` });
  for (let v = 0; v <= max; v += step) {
    const yy = y(v);
    g.append(svg("line", { x1: L, x2: L + pw, y1: yy, y2: yy, stroke: "var(--grid)", "stroke-width": 1 }));
    g.append(svg("text", { x: L - 6, y: yy + 4, "text-anchor": "end", text: fmtN(Math.round(v)) }));
  }
  hours.forEach((h, i) => { if (i % 4 === 3 || i === hours.length - 1) g.append(svg("text", { x: x(i), y: H - 6, "text-anchor": "middle", text: hourLabel(h) })); });
  const ends = [];
  names.forEach((n) => {
    const d = series[n].map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    g.append(svg("path", { d, fill: "none", stroke: APP_COLOR[n], "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    const last = series[n].length - 1;
    ends.push({ n, y: y(series[n][last]), v: series[n][last] });
  });
  ends.sort((a, b) => a.y - b.y);
  for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 13) ends[i].y = ends[i - 1].y + 13;
  ends.forEach((e) => {
    g.append(svg("circle", { cx: L + pw + 8, cy: e.y - 4, r: 4, fill: APP_COLOR[e.n] }));
    g.append(svg("text", { class: "lbl", x: L + pw + 16, y: e.y, text: e.n }));
  });
  const cross = svg("line", { y1: T, y2: T + ph, stroke: "var(--muted)", "stroke-width": 1, "stroke-dasharray": "3 3", visibility: "hidden" });
  const dots = names.map((n) => svg("circle", { r: 4, fill: APP_COLOR[n], stroke: "var(--panel)", "stroke-width": 2, visibility: "hidden" }));
  g.append(cross, ...dots);
  const tip = tooltip(box);
  const hit = svg("rect", { x: L, y: T, width: pw, height: ph, fill: "transparent" });
  hit.addEventListener("mousemove", (ev) => {
    const r = g.getBoundingClientRect(), sx = ((ev.clientX - r.left) / r.width) * W;
    const i = Math.max(0, Math.min(hours.length - 1, Math.round(((sx - L) / pw) * (hours.length - 1))));
    cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.setAttribute("visibility", "visible");
    names.forEach((n, k) => { dots[k].setAttribute("cx", x(i)); dots[k].setAttribute("cy", y(series[n][i])); dots[k].setAttribute("visibility", "visible"); });
    clear(tip).append(el("div", { class: "muted", text: `${hourLabel(hours[i])} – next hour` }),
      ...names.map((n) => el("div", { class: "row" }, el("i", { style: `background:${APP_COLOR[n]}` }), n, el("b", { text: fmtN(series[n][i]) }))));
    const br = box.getBoundingClientRect(); placeTip(tip, box, ev.clientX - br.left, ev.clientY - br.top);
  });
  hit.addEventListener("mouseleave", () => { tip.classList.add("hidden"); cross.setAttribute("visibility", "hidden"); dots.forEach((d) => d.setAttribute("visibility", "hidden")); });
  g.append(hit);
  box.append(g);
  return box;
}

function barChart(hours, values, extra, title, color, unit) {
  const W = chartWidth(), H = 190, L = 40, R = 16, T = 10, B = 26, pw = W - L - R, ph = H - T - B;
  const { step, max } = niceScale(Math.max(1, ...values));
  const slot = pw / hours.length, bw = Math.max(2, slot - 2);
  const y = (v) => T + ph - (v / max) * ph;
  const box = el("div", { class: "fd-chart viz-root" }, el("h3", { text: title }));
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: "img", "aria-label": `${title}, last 24 hours, one bar per hour` });
  for (let v = 0; v <= max; v += step) {
    const yy = y(v);
    g.append(svg("line", { x1: L, x2: L + pw, y1: yy, y2: yy, stroke: "var(--grid)", "stroke-width": 1 }));
    g.append(svg("text", { x: L - 6, y: yy + 4, "text-anchor": "end", text: fmtN(Math.round(v)) }));
  }
  hours.forEach((h, i) => { if (i % 4 === 3 || i === hours.length - 1) g.append(svg("text", { x: L + slot * i + slot / 2, y: H - 6, "text-anchor": "middle", text: hourLabel(h) })); });
  const tip = tooltip(box);
  values.forEach((v, i) => {
    const x0 = L + slot * i + 1, top = y(v), hgt = T + ph - top, r = Math.min(4, bw / 2, hgt);
    if (v > 0) g.append(svg("path", { fill: color, d: `M${x0},${T + ph} V${top + r} Q${x0},${top} ${x0 + r},${top} H${x0 + bw - r} Q${x0 + bw},${top} ${x0 + bw},${top + r} V${T + ph} Z` }));
    const hit = svg("rect", { x: L + slot * i, y: T, width: slot, height: ph, fill: "transparent" });
    hit.addEventListener("mousemove", (ev) => {
      clear(tip).append(el("div", { class: "muted", text: `${hourLabel(hours[i])} – next hour` }),
        el("div", { class: "row" }, el("i", { style: `background:${color}` }), unit, el("b", { text: fmtN(v) })),
        ...extra.map(([lbl, arr]) => el("div", { class: "row" }, lbl, el("b", { text: fmtN(arr[i]) }))));
      const br = box.getBoundingClientRect(); placeTip(tip, box, ev.clientX - br.left, ev.clientY - br.top);
    });
    hit.addEventListener("mouseleave", () => tip.classList.add("hidden"));
    g.append(hit);
  });
  box.append(g);
  return box;
}

function statusCard(label, value, cls, detail) {
  const icon = cls === "st-good" ? "✓ " : cls === "st-bad" ? "✕ " : cls === "st-warn" ? "! " : "";
  return el("div", { class: "fd-card" }, el("div", { class: "l", text: label }),
    el("div", { class: `v ${cls || ""}`, text: icon + value }), detail ? el("div", { class: "d", text: detail }) : null);
}
function simpleTable(head, rows) {
  return el("table", { class: "grid" }, el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))),
    el("tbody", {}, rows.length ? rows.map((r) => el("tr", {}, r.map((c) => (c instanceof Node ? el("td", {}, c) : el("td", { text: String(c) }))))) :
      el("tr", {}, el("td", { class: "muted", colspan: head.length, text: "None in the last 24 hours" }))));
}

// Bait pages: fake secrets served by Chicane at paths no real visitor asks for (frontdoor.sh decoys)
function renderBait(body, b) {
  const sites = Object.entries((b || {}).sites || {});
  if (!sites.length) return;
  const on = sites.filter(([, v]) => v === "on").map(([s]) => s);
  const mono = (t) => el("span", { class: "mono", text: t });
  const table = (head, rows) => body.append(el("div", { style: "margin-top:12px" }, simpleTable(head, rows)));
  body.append(el("h2", { text: "Bait pages · 24h" }), el("div", { class: "fd-cards" },
    statusCard("Bait pages", on.length ? `On for ${on.length} of ${sites.length}` : "Off (watching)", on.length ? "st-good" : "",
      on.length ? on.join(", ") : "turn on: sudo bash frontdoor/frontdoor.sh decoys on <app>"),
    statusCard("Fake pages read", fmtN(b.served), "", `${fmtN((b.visitors || []).length)} visitor(s); nothing reached your apps`),
    statusCard("Asked for, bait off", fmtN(b.asked), "", (b.asked_by_site || []).map(([s, n]) => `${s} ${fmtN(n)}`).join(", ") || "none"),
    statusCard("Fake secrets used", fmtN((b.reused || []).length), (b.reused || []).length ? "st-warn" : "", "someone tried a secret from a bait page")));
  if ((b.reused || []).length) {
    table(["When", "IP that used it", "Site", "Path", "Fake secret came from", "Given to"], b.reused.slice(0, 10).map((e) =>
      [when(e.ts), mono(e.ip), e.site, mono(e.path), mono(e.from_page), e.same_visitor ? "same visitor" : mono(e.given_to)]));
  }
  if (on.length) {
    table(["IP", "Fake pages read", "Sites", "Paths", "Client", "Last"], (b.visitors || []).slice(0, 10).map((v) =>
      [mono(v.ip), fmtN(v.n), v.sites.join(", "), mono(v.paths.slice(0, 4).join(" ") + (v.paths.length > 4 ? " …" : "")), (v.ua || "–").slice(0, 60), when(v.last)]));
  }
}

async function renderFrontdoor() {
  const body = clear($("fd-body"));
  const list = await api("/api/ui/frontdoor");
  if (!list.length) {
    body.append(el("div", { class: "empty" }, "No front-door metrics yet. They come from the agent on the machine running the front door (your server), about once a minute after it's updated to this version."));
    return;
  }
  list.forEach(({ hostname, at, data: d }) => {
    const st = d.status || {}, t = d.totals || {};
    const age = Date.now() / 1000 - (at || 0);
    body.append(el("div", { class: "fd-head" }, el("h2", { text: `Front door · ${hostname}` }),
      el("span", { class: "muted small", text: `updated ${ago(at)}` }),
      age > 180 ? el("span", { class: "fd-stale", text: "⚠ stale: the agent hasn't reported for a few minutes" }) : null));
    const apps = st.apps || [];
    const cut = apps.filter((a) => a.cut_over).length;
    const waf = st.waf_mode === "On" ? ["Blocking", "st-good", "attacks scored by OWASP CRS get 403"]
      : st.waf_mode === "DetectionOnly" ? ["Detection only", "st-warn", "logging attacks, not blocking yet"] : [st.waf_mode || "unknown", "st-bad", ""];
    const cs = st.crowdsec || {};
    body.append(el("div", { class: "fd-cards" },
      statusCard("Front door service", st.service === "active" ? "Running" : (st.service || "unknown"), st.service === "active" ? "st-good" : "st-bad", "Caddy on 127.0.0.1 only"),
      statusCard("WAF (IDS)", waf[0], waf[1], waf[2]),
      statusCard("Apps behind it", `${cut} of ${apps.length}`, cut === apps.length && apps.length ? "st-good" : "st-warn",
        apps.filter((a) => !a.cut_over).map((a) => a.name).join(", ") ? `not yet: ${apps.filter((a) => !a.cut_over).map((a) => a.name).join(", ")}` : "all public apps"),
      statusCard("IPS", cs.installed ? `${fmtN(cs.active_bans)} active bans` : "Rate limiting only", cs.installed ? "st-good" : "st-warn",
        cs.installed ? "CrowdSec" : "per-visitor limits work; automatic bans (CrowdSec) not installed")));
    const kpi = (n, l) => el("div", { class: "fd-kpi" }, el("div", { class: "n", text: fmtN(n) }), el("div", { class: "l", text: l }));
    body.append(el("div", { class: "fd-kpis" }, kpi(t.requests, "Requests · 24h"), kpi(t.unique_visitors, "Visitors · 24h"),
      kpi(t.waf_flagged, "WAF flagged"), kpi(t.waf_would_block, st.waf_mode === "On" ? "Blocked" : "Would block"),
      kpi(t.rate_limited, "Rate-limited (429)"), kpi(t.s5xx, "Server errors (5xx)")));
    body.append(lineChart(d.hours || [], d.requests_by_app || {}, "Requests per hour, by app"));
    body.append(barChart(d.hours || [], d.waf_flagged || [], [["would block", d.waf_would_block || []], ["rate-limited", d.rate_limited || []]],
      "WAF-flagged requests per hour", "var(--waf)", "flagged"));
    const lim = (a) => a.per_min ? `${a.per_min}/min, writes ${a.writes_per_min}/min` : "–";
    body.append(el("h2", { text: "Per app · 24h" }), simpleTable(["App", "Behind front door", "Rate limit per visitor", "Requests", "4xx", "5xx", "Rate-limited"],
      apps.map((a) => { const p = (d.per_app || {})[a.name] || {}; return [a.name, a.cut_over ? "yes" : a.cut_over === false ? "NO" : "?", lim(a), fmtN(p.requests), fmtN(p.s4xx), fmtN(p.s5xx), fmtN(p.rate_limited)]; })));
    renderBait(body, d.bait);
    const byType = d.waf_by_type || [];
    if (byType.length) {
      const max = Math.max(...byType.map(([, n]) => n));
      body.append(el("h2", { text: "Attacks by type · 24h" }), el("div", { class: "fd-types" }, byType.map(([ty, n]) =>
        el("div", { class: "fd-type" }, el("span", { class: ty === "SQL injection" || ty === "prompt injection" ? "fd-type-name hot" : "fd-type-name", text: ty }),
          el("span", { class: "fd-bar" }, el("i", { style: `width:${Math.max(2, Math.round(100 * n / max))}%` })), el("b", { text: fmtN(n) })))));
      const sites = d.waf_by_site || [];
      if (sites.length) body.append(simpleTable(["Site", "Attack type", "Hits"], sites.slice(0, 12).map(([s, ty, n]) => [s, ty, fmtN(n)])));
    }
    if ((d.possible_bypass || []).length) {
      body.append(el("div", { class: "warn-box" }, el("b", { text: "⚠ Possible SQL injection bypass" }),
        el("p", { class: "small", text: "The firewall flagged these as SQL injection but didn't block them, and the site answered with success. Check the app's own logs for these requests." }),
        simpleTable(["When", "IP", "Site", "Path", "Status"], d.possible_bypass.slice(0, 10).map((e) => [when(e.ts), el("span", { class: "mono", text: e.ip }), e.site, el("span", { class: "mono", text: e.uri }), String(e.status)]))));
    }
    body.append(el("div", { class: "fd-cols" },
      el("div", {}, el("h2", { text: "Top WAF rules · 24h" }), simpleTable(["Rule", "Hits"], (d.top_rules || []).map(([r, n]) => [r, fmtN(n)]))),
      el("div", {}, el("h2", { text: "Top flagged IPs · 24h" }), simpleTable(["IP", "WAF hits"], (d.top_waf_ips || []).map(([ip, n]) => [el("span", { class: "mono", text: ip }), fmtN(n)])))));
    body.append(el("h2", { text: "Recent WAF events" }), simpleTable(["When", "IP", "Site", "Path", "Rules", "Would block"],
      (d.recent_waf || []).map((e) => [when(e.ts), el("span", { class: "mono", text: e.ip }), e.host || "–", el("span", { class: "mono", text: e.uri }), (e.rules || []).join("; ") || "–", e.would_block ? "yes" : "no"])));
  });
}
