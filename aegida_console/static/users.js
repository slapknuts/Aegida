"use strict";
// Users tab (admins only; the server refuses it for everyone else). Built with el()/textContent only.

const DUR_LABEL = { "1h": "1 hour", "24h": "24 hours", "7d": "7 days" };
const until = (ts) => {
  if (!ts) return "never";
  const s = ts - Date.now() / 1000;
  if (s <= 0) return `expired ${ago(ts)}`;
  if (s < 3600) return `in ${Math.ceil(s / 60)}m`;
  if (s < 86400) return `in ${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `in ${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
};

$("u-duration").addEventListener("change", () => {
  const temp = $("u-duration").value !== "permanent";
  $("u-role").disabled = temp;
  if (temp) $("u-role").value = "viewer";
});

function showCreated(username, password, temporary, expires_at, heading) {
  const box = clear($("u-created"));
  const copy = el("button", { class: "ghost", text: "Copy sign-in details", onclick: async () => {
    const txt = `Aegida sign-in\nAddress: ${location.origin}/\nUsername: ${username}\nPassword: ${password}\n` +
      `On first sign-in you'll be asked to set up an authenticator app (Google/Microsoft Authenticator, 1Password, Authy).` +
      (temporary && expires_at ? `\nThis account expires ${new Date(expires_at * 1000).toLocaleString()}.` : "");
    try { await navigator.clipboard.writeText(txt); toast("Copied"); } catch { toast("Copy failed; select the text instead"); }
  } });
  box.append(
    el("div", { class: "u-created-title", text: heading }),
    el("div", {}, "Username: ", el("code", { class: "mono", text: username })),
    el("div", {}, "One-time password: ", el("code", { class: "mono big", text: password })),
    el("p", { class: "muted small", text: "Shown once. Send it by a different channel than the address if you can. " +
      (temporary ? "They'll set up two-factor on first sign-in." : "They'll choose their own password, then set up two-factor.") }),
    el("div", { class: "row" }, copy, el("button", { class: "ghost", text: "Hide", onclick: () => box.classList.add("hidden") })));
  box.classList.remove("hidden");
}

$("u-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const body = { username: $("u-name").value.trim().toLowerCase(), duration: $("u-duration").value,
                 role: $("u-role").value, note: $("u-note").value };
  try {
    const r = await api("/api/ui/users/create", { method: "POST", body });
    $("u-name").value = ""; $("u-note").value = "";
    showCreated(r.user.username, r.password, r.user.temporary, r.user.expires_at,
      r.user.temporary ? `Temporary view-only account created (${DUR_LABEL[body.duration]})` : `Account created (${r.user.role})`);
    renderUsers();
  } catch (e) { toast(e.message); }
});

async function userOp(u, op, extra = {}) {
  try {
    const r = await api("/api/ui/users/action", { method: "POST", body: { id: u.id, op, ...extra } });
    if (op === "reset" && r.password) showCreated(u.username, r.password, u.temporary, u.expires_at, `New one-time password for ${u.username} (two-factor cleared)`);
    else toast({ disable: "Disabled and signed out", enable: "Enabled", unlock: "Unlocked", extend: "Extended", delete: "Deleted" }[op] || "Done");
    renderUsers();
  } catch (e) { toast(e.message); }
}

async function renderUsers() {
  const { users } = await api("/api/ui/users");
  const tb = clear($("users"));
  users.forEach((u) => {
    const acts = el("td", { class: "row-actions" });
    if (!u.me) {
      if (u.status === "locked") acts.append(el("button", { class: "ghost", text: "Unlock", onclick: () => userOp(u, "unlock") }));
      if (u.temporary) {
        const sel = el("select", {}, el("option", { value: "", text: "Extend…" }),
          ...Object.entries(DUR_LABEL).map(([k, v]) => el("option", { value: k, text: `+ ${v} from now` })));
        sel.addEventListener("change", () => { if (sel.value) userOp(u, "extend", { duration: sel.value }); });
        acts.append(sel);
      }
      acts.append(u.status === "disabled"
        ? el("button", { class: "ghost", text: "Enable", onclick: () => userOp(u, "enable") })
        : el("button", { class: "ghost", text: "Revoke access", onclick: async () => {
            const ok = await confirmModal({ title: `Revoke ${u.username}?`, danger: true, okText: "Revoke",
              body: [el("p", { text: "Signs them out everywhere now and blocks sign-in. You can enable the account again later." })] });
            if (ok) userOp(u, "disable");
          } }));
      acts.append(el("button", { class: "ghost", text: "Reset", onclick: async () => {
        const typed = await confirmModal({ title: `Reset ${u.username}?`, word: "RESET", okText: "Reset",
          body: [el("p", { text: "Issues a new one-time password, clears their two-factor app (they set it up again), and signs them out." })] });
        if (typed) userOp(u, "reset", { confirm: typed });
      } }));
      acts.append(el("button", { class: "danger", text: "Delete", onclick: async () => {
        const typed = await confirmModal({ title: `Delete ${u.username}?`, word: "DELETE", okText: "Delete",
          body: [el("p", { text: "Removes the account for good. Their entries in the audit log are kept." })] });
        if (typed) userOp(u, "delete", { confirm: typed });
      } }));
    }
    tb.append(el("tr", {},
      el("td", {}, el("strong", { text: u.username }), u.me ? el("span", { class: "tag", text: "you" }) : null,
        u.temporary ? el("span", { class: "tag new", text: "temporary" }) : null,
        u.note ? el("div", { class: "muted small", text: u.note }) : null),
      el("td", { text: u.role === "admin" ? "Admin" : "View only" }),
      el("td", {}, el("span", { class: `ustat ustat-${u.status.replace(/\W+/g, "-")}`, text: ({ active: "Active", expired: "Expired", disabled: "Revoked", locked: "Locked", "2fa pending": "Waiting for 2FA setup" })[u.status] || u.status }),
        u.sessions ? el("div", { class: "muted small", text: `${u.sessions} signed-in session${u.sessions > 1 ? "s" : ""}` }) : null),
      el("td", { class: "small", text: u.temporary ? until(u.expires_at) : "—" }),
      el("td", { class: "small", text: u.last_login ? ago(u.last_login) : "never" }),
      el("td", { class: "small", text: `${ago(u.created_at)}${u.created_by ? ` by ${u.created_by.replace(/^user:/, "")}` : ""}` }),
      acts));
  });
}
