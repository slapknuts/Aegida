"use strict";
// Search across hosts, plus the AI Risk Repository control cards. Text only (el / textContent), never innerHTML.

let CATALOG = null;
const CTRL = {};
async function loadCatalog() {
  if (CATALOG) return CATALOG;
  try {
    CATALOG = await api("/api/ui/catalog");
    (CATALOG.controls || []).forEach((c) => { CTRL[c.id] = c; });
  } catch (e) { CATALOG = { controls: [], families: {}, frameworks: {} }; }
  return CATALOG;
}

// a clickable chip for a control id; the name shows on hover once the catalog is loaded
function controlChip(id) {
  const c = CTRL[id];
  return el("button", { class: "tag ctrl", title: c ? `${c.name}: ${c.objective || ""}` : id,
    onclick: (ev) => { ev.stopPropagation(); openControl(id); } }, id);
}
function controlChips(ids) {
  return (ids || []).length ? el("div", { class: "ag-refs" }, ids.map(controlChip)) : null;
}

const FW_ORDER = ["owasp_llm_2026", "owasp_llm_2025", "owasp_agentic_2026", "mitre_atlas", "nist_ai_rmf", "nist_ai_600_1", "iso_42001", "eu_ai_act", "owasp_ml_2023", "owasp_aix"];

async function openControl(id) {
  await loadCatalog();
  const c = CTRL[id];
  $("d-title").textContent = c ? `${c.id} ${c.name}` : id;
  const b = clear($("d-body"));
  if (!c) { b.append(el("p", { class: "muted", text: "This control isn't in the bundled catalog." })); $("drawer").classList.remove("hidden"); return; }
  const fam = (CATALOG.families || {})[c.family];
  b.append(el("div", { class: "kv" },
    el("div", { class: "k", text: "Family" }), el("div", { text: fam ? `${c.family} · ${fam}` : c.family }),
    el("div", { class: "k", text: "Type" }), el("div", { text: c.type || "–" })));
  if (c.objective) b.append(el("h2", { text: "Objective" }), el("p", { text: c.objective }));
  b.append(el("h2", { text: "Framework references" }));
  const refs = c.refs || {};
  const fwRows = FW_ORDER.filter((k) => (refs[k] || []).length).map((k) =>
    el("div", { class: "ctrl-fw" }, el("div", { class: "k small", text: ((CATALOG.frameworks || {})[k] || {}).name || k }),
      el("div", {}, refs[k].map((r) => el("span", { class: "tag mono", text: r })))));
  b.append(fwRows.length ? el("div", {}, fwRows) : el("p", { class: "muted", text: "none listed" }));
  if ((c.tools || []).length) {
    b.append(el("h2", { text: "Tools that help" }), el("ul", { class: "reasons" }, c.tools.map((t) =>
      el("li", {}, el("a", { href: t.url, target: "_blank", rel: "noopener noreferrer", text: t.name }), t.what ? ` — ${t.what}` : ""))));
  }
  b.append(el("h2", { text: "Where it fails in your fleet" }));
  const box = el("div", { class: "muted small", text: "Searching…" });
  b.append(box);
  b.append(el("p", { class: "muted small ctrl-attr" }, "From the AI Risk Repository ", el("a", { href: CATALOG.source || "https://airiskrepo.com/", target: "_blank", rel: "noopener noreferrer", text: "airiskrepo.com" }),
    ` · catalog ${CATALOG.version || "?"}, ATLAS ${CATALOG.atlas_version || "?"} · repository data CC BY 4.0, ATLAS Apache 2.0`));
  $("drawer").classList.remove("hidden");
  try {
    const r = await api(`/api/ui/search?q=${encodeURIComponent("control:" + id)}`);
    clear(box);
    const hits = ["agent", "finding", "model", "service"].flatMap((t) => (r.groups[t] || []));
    if (!hits.length) box.append("Nothing in the fleet fails this control right now.");
    else box.append(resultList(hits));
  } catch (e) { box.textContent = e.message; }
}

function openModel(m) {
  $("d-title").textContent = m.title;
  const b = clear($("d-body"));
  b.append(el("div", { class: "kv" },
    el("div", { class: "k", text: "Host" }), el("div", { text: m.host }),
    el("div", { class: "k", text: "Details" }), el("div", { text: m.sub || "–" }),
    el("div", { class: "k", text: "Path" }), el("div", { class: "mono small", text: m.path || "(served by a model server; file not found on disk)" })));
  if ((m.unsafe || []).length) {
    b.append(el("h2", { text: "Why it's unsafe" }), el("ul", { class: "reasons" }, m.unsafe.map((r) => el("li", { text: r }))),
      el("p", { class: "small" }, "Pickle-based files run the imports they name when loaded. Don't load it; get the model as .safetensors or GGUF. The matching finding has a quarantine action. "),
      controlChips(["SUP-03", "SUP-02"]));
  }
  $("drawer").classList.remove("hidden");
}

function openService(s) {
  $("d-title").textContent = s.title;
  const b = clear($("d-body"));
  b.append(el("div", { class: "kv" }, el("div", { class: "k", text: "Seen" }), el("div", { text: s.sub })));
  b.append(el("p", { class: "small", text: "Found by network discovery from that host (harmless GETs only). An AI service anyone on the network can use without a login should be bound to 127.0.0.1 or the tailnet, or put behind a login." }));
  $("drawer").classList.remove("hidden");
}

async function openHit(h) {
  closeSearch();
  if (h.type === "control") return openControl(h.id);
  if (h.type === "model") return openModel(h);
  if (h.type === "service") return openService(h);
  if (h.type === "router") { setView("network"); return; }
  if (h.type === "agent") {
    if (!AG) { const data = await api("/api/ui/ai-agents"); AG = Object.assign(data, flatten(data)); }
    const a = AG.byId[h.id];
    return a ? openAgent(a) : toast("That agent isn't in the latest inventory.");
  }
  if (h.type === "finding") {
    const rows = await api(`/api/ui/findings?agent=${encodeURIComponent(h.agent_id)}&status=all`);
    const f = rows.find((x) => x.id === h.id);
    return f ? openFinding(f) : toast("That finding is gone.");
  }
}

const GROUP_LABEL = { agent: "AI agents", model: "Models", service: "Network AI services", router: "Routers", finding: "Findings", control: "Controls" };
function resultList(hits) {
  return el("div", { class: "sr-list" }, hits.map((h) => el("button", { class: "sr-item", onclick: () => openHit(h) },
    el("div", { class: "sr-title" }, h.title || "–", h.unsafe ? el("span", { class: "st-bad small", text: " UNSAFE" }) : null),
    el("div", { class: "muted small", text: [h.type === "service" ? null : h.host, h.sub].filter(Boolean).join(" · ") }))));
}

function renderResults(r) {
  const p = clear($("search-panel"));
  p.classList.remove("hidden");
  if (!r.total) {
    p.append(el("div", { class: "muted small sr-empty", text: "No matches." }), searchHelp());
    return;
  }
  p.append(el("div", { class: "muted small sr-count", text: `${r.total} match${r.total === 1 ? "" : "es"}${r.truncated ? " (first 200 shown)" : ""}` }));
  Object.entries(r.groups).forEach(([t, hits]) => {
    p.append(el("div", { class: "sr-group", text: `${GROUP_LABEL[t] || t} (${hits.length})` }), resultList(hits.slice(0, 25)));
  });
}

function searchHelp() {
  return el("div", { class: "sr-help small muted" },
    el("div", { text: "Words match names, paths, models and text. Filters:" }),
    el("div", { class: "mono", text: "host: kind: model: format: unsafe:true grade:F" }),
    el("div", { class: "mono", text: "control:AGT-01 ref:LLM06 atlas:AML.T0051" }),
    el("div", { class: "mono", text: "scope:lan auth:none severity:high type:model" }));
}

function closeSearch() { $("search-panel").classList.add("hidden"); }

let SEARCH_T = null, SEARCH_SEQ = 0;
function initSearch() {
  const q = $("search-q");
  if (!q) return;
  q.addEventListener("input", () => {
    clearTimeout(SEARCH_T);
    const v = q.value.trim();
    if (!v) { clear($("search-panel")).append(searchHelp()); return; }
    SEARCH_T = setTimeout(async () => {
      const seq = ++SEARCH_SEQ;
      try {
        const r = await api(`/api/ui/search?q=${encodeURIComponent(v.slice(0, 200))}`);
        if (seq === SEARCH_SEQ) renderResults(r);
      } catch (e) { toast(e.message); }
    }, 250);
  });
  q.addEventListener("focus", () => {
    loadCatalog();
    const p = $("search-panel");
    if (!p.firstChild) p.append(searchHelp());
    p.classList.remove("hidden");
  });
  q.addEventListener("keydown", (e) => { if (e.key === "Escape") { q.blur(); closeSearch(); } });
  document.addEventListener("click", (e) => { if (!e.target.closest(".search-wrap")) closeSearch(); });
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) { e.preventDefault(); q.focus(); }
  });
}
initSearch();
