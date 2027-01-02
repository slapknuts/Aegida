"use strict";
// STIG tab: each machine's last compliance scan and the rules it failed. Approving works like any other fix
// (openFinding -> approve in app.js): one rule, one dialog. There is deliberately no "apply all".

const SEV_ORDER = ["high", "medium", "low"];
let STIG_ROWS = [], STIG_KEY = null;
["stig-host", "stig-can", "stig-sev", "stig-q"].forEach((id) => $(id).addEventListener("input", renderStigRows));
$("stig-status").addEventListener("input", () => { STIG_KEY = null; renderStig(); });

const stigStale = () => { STIG_KEY = null; };

async function renderStig(force) {
  const live = AGENTS.filter((a) => !a.revoked);
  clear($("stig-hosts")).append(...live.map(stigCard));
  const sel = $("stig-host"), cur = sel.value;
  clear(sel).append(el("option", { value: "", text: "All machines" }),
    ...live.filter((a) => ((a.last_meta || {}).stig || {}).supported).map((a) => el("option", { value: a.id, text: a.hostname })));
  sel.value = cur;
  // the list is long (each rule carries its script), so fetch it again only when a machine has reported since
  const key = JSON.stringify([$("stig-status").value, live.map((a) => [a.id, a.last_scan])]);
  const waiting = STIG_ROWS.some((f) => f.last_action && ["pending", "sent"].includes(f.last_action.status));
  if (force || waiting || key !== STIG_KEY) {
    STIG_ROWS = await api(`/api/ui/findings?category=stig&status=${$("stig-status").value}`);
    STIG_KEY = key;
  }
  renderStigRows();
}

function stigCard(a) {
  const s = (a.last_meta || {}).stig, head = el("div", { class: "top" }, el("span", { class: "name", text: a.hostname }));
  const note = (t, cls) => el("p", { class: cls || "muted small", text: t });
  if (!s) {
    return el("div", { class: "agent" }, head, note(isPhone(a) || isWindowsApp(a)
      ? "Not covered yet: this app only reports the checks built into it."
      : "No STIG results. Update the Aegida agent on this machine, then give it a few minutes."));
  }
  if (!s.supported) return el("div", { class: "agent" }, head, note(`No STIG content for ${s.system}.`));
  const c = s.counts || {}, pass = c.pass || 0, fail = c.fail || 0, other = (s.unchecked || []).length;
  const card = el("div", { class: "agent" }, head,
    el("div", { class: "meta", text: `${s.label} · ${s.system}` }),
    s.official ? null : el("p", { class: "warn", text: `⚠ Not a DISA STIG. ${s.source}.` }),
    s.at ? el("p", {}, el("b", { text: `${pass} of ${pass + fail} checked rules pass` }),
      el("span", { class: "muted small", text: ` · ${c.notapplicable || 0} don't apply · ${other} need checking by hand · scanned ${ago(s.at)}` })) : null,
    s.install ? el("div", {}, note("OpenSCAP does the checking and isn't installed yet. Run this on that machine; the first scan starts by itself:"), el("pre", { text: s.install })) : null,
    s.error && !s.install ? el("p", { class: "warn", text: `⚠ Last scan failed: ${s.error}` }) : null,
    !s.at && !s.error && !s.install ? note("The first scan hasn't finished yet.") : null,
    s.every_hours ? null : note("Automatic scans are off (sudo aegida-agent stig on)."));
  if (other) {
    card.append(el("details", {}, el("summary", { class: "small", text: `${other} rules to check by hand` }),
      el("ul", { class: "small" }, s.unchecked.map((u) => el("li", { text: u.title + (u.result === "error" ? " (the check failed)" : "") })))));
  }
  card.append(el("div", { class: "btns" }, el("button", { class: "ghost admin-only", onclick: () => sendCommand(a, "stig_scan", "STIG scan"), text: "Scan STIG now" })));
  return card;
}

function renderStigRows() {
  const host = $("stig-host").value, can = $("stig-can").value, sev = $("stig-sev").value, q = $("stig-q").value.toLowerCase();
  const rows = STIG_ROWS.filter((f) => (!host || f.agent_id === host) && (!sev || f.severity === sev) &&
    (can === "" || (can === "1") === !!f.action) && (!q || `${f.title} ${f.key} ${(f.evidence || {}).about || ""}`.toLowerCase().includes(q)))
    .sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) || !!b.action - !!a.action);
  clear($("stig-rows")).append(...rows.map((f) => el("tr", { class: "click", onclick: () => openFinding(f) },
    el("td", {}, el("span", { class: `pill ${f.severity}`, text: f.severity })),
    el("td", { text: hostOf(f.agent_id) }),
    el("td", {}, f.title, el("div", { class: "muted small mono", text: f.key })),
    el("td", {}, f.action ? el("span", { class: "tag", text: `can apply · ${f.evidence.risk} risk` }) : el("span", { class: "muted small", text: "by hand" })))));
  $("stig-empty").classList.toggle("hidden", rows.length > 0);
}

// what Revert will put back: names only, the saved contents stay on that machine
function stigSaved(before) {
  const kinds = { files: "File or folder", units: "Service", services: "Service", kernel: "Kernel setting", modes: "Permissions of" };
  const rows = Object.entries(kinds).flatMap(([k, label]) => Object.keys(before[k] || {}).map((n) =>
    el("li", {}, `${label} `, el("span", { class: "mono", text: n }), k === "files" && !before.files[n].was ? " (created by the fix, will be removed)" : "")));
  return el("ul", { class: "small" }, rows);
}
