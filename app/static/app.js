"use strict";

// ---------- helpers ----------
const $ = (sel) => document.querySelector(sel);
let ME = null;

let SUPPORT_TENANT = null;  // operator in support mode inside a tenant
let LICENSE_CAPABILITIES = null;

async function licenseCapabilities() {
  if (LICENSE_CAPABILITIES) return LICENSE_CAPABILITIES;
  try {
    LICENSE_CAPABILITIES = await api("GET", "/license/capabilities");
  } catch (_) {
    // Fail closed visually. The export endpoint remains authoritative.
    LICENSE_CAPABILITIES = { edition: "community", features: {} };
  }
  return LICENSE_CAPABILITIES;
}

function capabilityEnabled(capabilities, feature) {
  return Boolean(capabilities && capabilities.features
    && capabilities.features[feature] === true);
}

async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: "same-origin" };
  if (SUPPORT_TENANT) opts.headers["X-Tenant-Id"] = String(SUPPORT_TENANT.id);
  if (body !== undefined) {
    if (typeof FormData !== "undefined" && body instanceof FormData) {
      // multipart: deixar o browser definir o Content-Type (boundary)
      opts.body = body;
    } else {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
  }
  const res = await fetch(path, opts);
  if (res.status === 204) return null;
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    const detail = (data && data.detail !== undefined) ? data.detail : null;
    const msg = (typeof detail === "string" && detail) ? detail
      : (detail && detail.message) ? detail.message : `Error ${res.status}`;
    const err = new Error(msg);
    err.status = res.status;
    err.detail = detail;
    throw err;
  }
  return data;
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined) node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c == null) continue;
    node.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return node;
}

// escape text before inserting into innerHTML (XSS defense for external data)
function esc(s) {
  const div = document.createElement("div");
  div.textContent = String(s == null ? "" : s);
  return div.innerHTML.replace(/"/g, "&quot;").replace(/'/g, "&#39;");  // also safe inside attributes
}
function defang(s) { return String(s || "").replace(/\./g, "[.]").replace(/^http/, "hxxp"); }

let toastTimer;
function toast(msg, isErr = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast show" + (isErr ? " err" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = "toast"; }, 3500);
}

function can(role) {
  const rank = { viewer: 1, analyst: 2, admin: 3 };
  // in support mode, use the operator effective role inside the tenant
  const myRole = (SUPPORT_TENANT && ME && ME._effRole) ? ME._effRole : (ME && ME.role);
  return ME && rank[myRole] >= rank[role];
}
function verdictCell(v) {
  return `<span class="v v-${esc(v)}">${esc((v || "").toUpperCase())}</span>`;
}
function scoreBar(score) {
  const color = score >= 70 ? "var(--red)" : score >= 40 ? "var(--orange)"
    : score >= 20 ? "var(--yellow)" : "var(--gray)";
  return `<div class="score-bar"><i style="width:${Math.min(100, score)}%;background:${color}"></i></div>`;
}
// button as string with data-action; delegated click handler, CSP-compatible
function actBtn(action, id, label, cls = "ghost") {
  return `<button class="sm ${cls}" data-action="${action}" data-id="${esc(id)}">${esc(label)}</button>`;
}

// ---------- auth ----------
async function doLogin(e) {
  e.preventDefault();
  $("#loginErr").textContent = "";
  const body = { email: $("#email").value, password: $("#password").value };
  if ($("#code").value.trim()) body.code = $("#code").value.trim();
  try {
    const r = await api("POST", "/auth/login", body);
    if (r.mfa_required) { $("#loginCode").classList.remove("hidden"); $("#code").focus(); return; }
    clearLogin();
    await boot();
  } catch (err) {
    $("#loginErr").textContent = err.message;
    if (body.code) { $("#code").value = ""; $("#code").focus(); }
  }
}

function clearLogin() {
  $("#password").value = $("#code").value = "";
  $("#loginCode").classList.add("hidden");
}

async function showLogin() {
  clearLogin();
  showOnly("login");
  let o = {};
  try { o = await api("GET", "/auth/options"); } catch (_) { /* the link stays hidden */ }
  $("#forgot").classList.toggle("hidden", !o.password_recovery);
}

// ---------- password recovery ----------
let RESET_TOKEN = null;

// The token comes after "#", so it never reaches a server log. It leaves the address bar at once.
function resetTokenFromUrl() {
  if (window.location.pathname !== "/reset") return null;
  const token = new URLSearchParams(window.location.hash.slice(1)).get("token");
  window.history.replaceState({}, "", "/");
  return token;
}

function showRecover(token) {
  RESET_TOKEN = token || null;
  showOnly("recover");
  $("#recoverErr").textContent = "";
  $("#recoverSub").textContent = token ? "Choose a new password" : "We send a link to your e-mail";
  $("#forgotForm").classList.toggle("hidden", !!token);
  $("#resetForm").classList.toggle("hidden", !token);
  $(token ? "#rsPass" : "#fgEmail").focus();
}

async function doForgot(e) {
  e.preventDefault();
  $("#recoverErr").textContent = "";
  try {
    const r = await api("POST", "/auth/forgot", { email: $("#fgEmail").value });
    $("#forgotForm").classList.add("hidden");
    $("#recoverSub").textContent = `${r.message} It works for 30 minutes.`;
  } catch (err) { $("#recoverErr").textContent = err.message; }
}

async function doReset(e) {
  e.preventDefault();
  $("#recoverErr").textContent = "";
  if ($("#rsPass").value !== $("#rsPass2").value) { $("#recoverErr").textContent = "Passwords do not match."; return; }
  try {
    await api("POST", "/auth/reset", { token: RESET_TOKEN, password: $("#rsPass").value });
    $("#resetForm").reset();
    RESET_TOKEN = null;
    toast("Password changed. Sign in with the new one.");
    await showLogin();
  } catch (err) {
    $("#recoverErr").textContent = err.status === 422 ? "Use at least 10 characters, with one letter and one number." : err.message;
  }
}

async function logout() {
  try { await api("POST", "/auth/logout"); } catch {}
  ME = null;
  SUPPORT_TENANT = null;
  LICENSE_CAPABILITIES = null;
  $("#supportBanner").classList.add("hidden");
  await showLogin();
}

function showOnly(id) {
  ["login", "recover", "secondFactor", "createAdmin", "invite", "wizard", "operator", "app"].forEach(s =>
    $("#" + s).classList.toggle("hidden", s !== id));
  loadVersion(id === "app" || id === "operator");
  if (id === "app" || id === "operator") loadLicenseNotice();
  else $("#licenseNotice").classList.add("hidden");
}

// Which version is running. The Enterprise version is shown only after signing in.
async function loadVersion(signedIn) {
  let text = "";
  try {
    if (signedIn) {
      const v = await api("GET", "/version");
      text = `ThreatForge Community ${v.community}${v.enterprise ? ` · Enterprise ${v.enterprise}` : ""}`;
    } else text = `ThreatForge ${(await api("GET", "/health")).version}`;
  } catch (_) { /* the version is never worth an error message */ }
  $("#appVersion").textContent = text;
}

function licenseNoticeText(n) {
  const kind = n.trial ? "Trial license" : "Enterprise license";
  const contact = n.contact ? ` Contact ${n.contact}.` : "";
  if (n.state === "expired") {
    return `${kind} expired. Enterprise features are locked; your data and Community features remain available.${contact}`;
  }
  const days = n.days_remaining === 1 ? "1 day" : `${n.days_remaining} days`;
  return `${kind} expires in ${days} (${String(n.expires_at || "").slice(0, 10)} UTC).${contact}`;
}

// Administrators only; the notice never blocks the interface.
async function loadLicenseNotice() {
  const box = $("#licenseNotice");
  let n = null;
  if (can("admin")) {
    try { n = await api("GET", "/license/notice"); } catch { /* no permission or offline */ }
  }
  const show = !!ME && !!n && (n.state === "expiring" || n.state === "expired");
  box.classList.toggle("hidden", !show);
  box.classList.toggle("expired", show && n.state === "expired");
  box.textContent = show ? licenseNoticeText(n) : "";
}

function inviteTokenFromUrl() {
  const u = new URL(window.location.href);
  if (u.pathname === "/invite/accept" || u.searchParams.has("token")) {
    return u.searchParams.get("token");
  }
  return null;
}

let INVITE_TOKEN = null;

async function showInviteAccept(token) {
  INVITE_TOKEN = token;
  showOnly("invite");
  $("#inviteErr").textContent = "";
  try {
    const v = await api("GET", `/invites/validate?token=${encodeURIComponent(token)}`);
    if (!v.valid) {
      $("#inviteSub").textContent = v.reason || "Invalid invitation.";
      $("#inviteForm").classList.add("hidden");
      return;
    }
    $("#inviteForm").classList.remove("hidden");
    $("#inviteSub").textContent = `Invitation for ${v.tenant_name || "your tenant"}`;
    $("#invEmail").value = v.email || "";
  } catch (e) {
    $("#inviteSub").textContent = "Could not validate the invitation.";
    $("#inviteForm").classList.add("hidden");
  }
}

async function doInviteAccept(e) {
  e.preventDefault();
  $("#inviteErr").textContent = "";
  if ($("#invPass").value !== $("#invPass2").value) {
    $("#inviteErr").textContent = "Passwords do not match."; return;
  }
  try {
    await api("POST", "/invites/accept", { token: INVITE_TOKEN, password: $("#invPass").value });
    toast("Password saved");
    // remove the token from the URL and continue normally
    window.history.replaceState({}, "", "/");
    INVITE_TOKEN = null;
    await boot();
  } catch (err) { $("#inviteErr").textContent = err.message; }
}

async function boot() {
  const resetToken = resetTokenFromUrl();
  if (resetToken) { showRecover(resetToken); return; }
  // 0) invitation acceptance flow from e-mail link
  const inviteToken = inviteTokenFromUrl();
  if (inviteToken && !ME) { await showInviteAccept(inviteToken); return; }

  let st = null;
  try { st = await api("GET", "/setup/status"); } catch { /* segue */ }

  // 1) no users -> create platform operator
  if (st && st.needs_operator) { showOnly("createAdmin"); return; }

  // 2) session
  try { ME = await api("GET", "/auth/me"); }
  catch { await showLogin(); return; }
  if (ME.mfa_setup_required) { showOnly("secondFactor"); mfaPanel($("#secondFactorBox"), boot); return; }

  // 3) operator -> operations console
  if (ME.is_operator) { showOnly("operator"); renderOperator(); return; }

  // 4) tenant user -> own tenant setup gate
  let ts = null;
  try { ts = await api("GET", "/tenant/setup-status"); } catch { /* segue */ }
  if (ts && !ts.setup_completed) {
    showOnly("wizard");
    if (can("admin")) { startWizard(); }
    else {
      $("#wizSteps").style.display = "none";
      $("#wizBody").innerHTML = '<p class="hint">The platform is in initial setup. Wait for an administrator to complete the setup.</p>';
      $("#wizBack").style.display = $("#wizNext").style.display = "none";
    }
    return;
  }

  // 5) tenant app enabled
  showOnly("app");
  $("#who").innerHTML = `${esc(ME.subject)} &nbsp;<span class="badge role-${esc(ME.role)}">${esc(ME.role)}</span>`;
  $("#navUsers").style.display = can("admin") ? "" : "none";
  $("#navAudit").style.display = can("admin") ? "" : "none";
  navigate("dashboard");
}

async function doCreateAdmin(e) {
  e.preventDefault();
  $("#adminErr").textContent = "";
  try {
    await api("POST", "/setup/operator", { email: $("#caEmail").value,
      password: $("#caPass").value, setup_code: $("#caCode").value });
    toast("Operator created");
    await boot();
  } catch (err) { $("#adminErr").textContent = err.message; }
}

// ===================== OPERATOR CONSOLE =====================
let OP_TAB = "tenants";
function isPlatformAdmin() { return ME && ME.operator_role === "platform_admin"; }

async function renderOperator() {
  const roleLabel = ME.operator_role === "platform_admin" ? "platform admin"
    : ME.operator_role === "support_operator" ? "support" : "support (read-only)";
  $("#opWho").innerHTML = `${esc(ME.subject)} &nbsp;<span class="badge role-admin">${esc(roleLabel)}</span>`;
  const m = $("#opMain");
  const tabs = el("div", { class: "optabs" });
  const tb = (id, label) => el("button", {
    class: OP_TAB === id ? "active" : "", onclick: () => { OP_TAB = id; renderOperator(); }
  }, label);
  tabs.append(tb("tenants", "Tenants"));
  if (isPlatformAdmin()) {
    tabs.append(tb("operators", "Operators"));
    api("GET", "/license/capabilities").then(c => {
      if (Object.values(c.features).some(Boolean)) tabs.append(tb("billing", "Billing"));
    }).catch(() => {});
  }
  m.innerHTML = "";
  m.append(tabs);
  const body = el("div", { id: "opBody" });
  m.append(body);
  if (OP_TAB === "operators" && isPlatformAdmin()) await viewOpOperators(body);
  else if (OP_TAB === "billing" && isPlatformAdmin()) await viewOpBilling(body);
  else await viewOpTenants(body);
}

// ---- Tenants ----
async function viewOpTenants(box) {
  box.innerHTML = `<h2 class="title">Tenants (customers)</h2>
    <p class="muted" style="margin:-8px 0 16px">Each tenant is isolated. Enter support mode to validate the customer environment.</p>`;
  if (isPlatformAdmin()) {
    const p = el("div", { class: "panel" });
    p.append(el("div", { class: "row" },
      field("Tenant name", inputEl("tName", "e.g. Customer X")),
      field("Admin e-mail", inputEl("tEmail", "admin@customer.com")),
      field("Password (empty = send invitation)", inputEl("tPass", "", "password")),
      field("Domains (one or more, separated by commas)", inputEl("tDomains", "customer.com, customer.com.br")),
      el("span", { id: "tPaid", class: "row" }),
      el("button", { onclick: createTenant }, "Create tenant")));
    box.append(p);
    tenantPaidFields();
  }
  const list = el("div", { class: "panel", id: "tList" }, "loading…");
  box.append(list);
  try {
    const items = await api("GET", "/tenants");
    if (!items.length) { list.innerHTML = '<span class="muted">No tenant assigned.</span>'; return; }
    const rows = items.map(t => `
      <tr>
        <td>${esc(t.id)}</td>
        <td><b>${esc(t.name)}</b></td>
        <td><code>${esc(t.slug)}</code></td>
        <td title="${esc(t.domains.join(", "))}">${_domainCount(t.domains.length, t.contracted_domains)}</td>
        <td class="muted">${esc(t.status)}${t.delete_after ? `<br><b style="color:var(--orange)">will be deleted on ${esc(t.delete_after.slice(0, 10))}</b>` : ""}</td>
        <td>
          ${actBtn("tenantDomains", t.id, "Domains")}
          ${actBtn("enterTenant", t.id, "Enter tenant")}
          ${isPlatformAdmin() ? actBtn("tenantKey", t.id, "API key") : ""}
          ${!isPlatformAdmin() ? "" : t.delete_after ? actBtn("tenantKeep", t.id, "Cancel deletion") + " " + actBtn("tenantLeave", t.id, "Download data") : actBtn(t.status === "active" ? "tenantSuspend" : "tenantActivate", t.id, t.status === "active" ? "Suspend" : "Activate") + " " + actBtn("tenantLeave", t.id, "Export or delete")}
        </td>
      </tr>`).join("");
    list.innerHTML = `<table><thead><tr><th>ID</th><th>Name</th><th>Slug</th><th>Domains</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table><div id="domainBox"></div>`;
    list.dataset.names = JSON.stringify(Object.fromEntries(items.map(t => [t.id, t.name])));
  } catch (e) { list.textContent = e.message; }
}
// A suggestion only: the server knows every ending and is who counts.
const _ownDomains = (all) => [...new Set(all.map(d => d.replace(/^www\./, "")))].filter((d, _, own) => !own.some(o => d.endsWith("." + o)));
const _domainsIn = (text) => [...new Set(text.toLowerCase().split(/[\s,;]+/).filter(Boolean))];

// Contract and continuous monitoring exist only with Enterprise.
async function tenantPaidFields() {
  let c;
  try { c = await api("GET", "/license/capabilities"); } catch { return; }
  const box = $("#tPaid");
  if (!box || !Object.values(c.features).some(Boolean)) return;
  const count = inputEl("tContract", "No contract", "number");
  count.min = "1";
  count.addEventListener("input", () => { count.dataset.typed = "1"; });
  $("#tDomains").addEventListener("input", (e) => {
    if (!count.dataset.typed) count.value = _ownDomains(_domainsIn(e.target.value)).length || "";
  });
  box.append(field("Contracted domains", count));
  if (capabilityEnabled(c, "feeds.realtime")) {
    box.append(el("label", { style: "display:flex;gap:8px;align-items:center", html:
      '<input type="checkbox" id="tMonitor" style="width:auto" checked> Monitor them from now on' }));
  }
}

async function createTenant() {
  const name = $("#tName").value.trim(), email = $("#tEmail").value.trim(), pass = $("#tPass").value;
  if (!name || !email) { toast("Provide tenant name and admin e-mail.", true); return; }
  const body = { name, admin_email: email };
  if (pass) body.admin_password = pass;
  body.domains = _domainsIn($("#tDomains").value);
  const contracted = $("#tContract");
  if (contracted && !contracted.checkValidity()) { toast("Contracted domains: use a whole number from 1, or leave it empty.", true); return; }
  if (contracted && contracted.value) body.contracted_domains = Number(contracted.value);
  body.monitor = Boolean(body.domains.length && $("#tMonitor") && $("#tMonitor").checked);
  try {
    const r = await api("POST", "/tenants", body);
    if (r.invite_link) {
      const sent = r.invite_email_sent ? "Invitation e-mail sent." : "SMTP is not configured — use the link below in development.";
      prompt(`Tenant "${r.name}" created.\n${sent}\n\nSingle-use invitation link for ${r.admin_email}:`, r.invite_link);
    } else { toast("Tenant created"); }
    renderOperator();
  } catch (e) { toast(e.message, true); }
}
async function genTenantKey(id) {
  if (!confirm("Generate an API key with analyst role for this tenant?")) return;
  try {
    const r = await api("POST", `/tenants/${id}/api-keys`, { label: "ui", role: "analyst" });
    alert(`Tenant API key ${id} — store it now; it will not be displayed again:\n\n${r.api_key}`);
  } catch (e) { toast(e.message, true); }
}
async function setTenantStatus(id, status) {
  try { await api("PATCH", `/tenants/${id}?status=${status}`); toast("Status updated"); renderOperator(); }
  catch (e) { toast(e.message, true); }
}

// ---- Export and deletion of a customer ----
async function tenantLeave(id) {
  const name = tenantNameFromList(id), waiting = Boolean(document.querySelector(`[data-action="tenantKeep"][data-id="${id}"]`));
  let past = [];
  try { past = await api("GET", "/deletions"); } catch { /* the buttons below say why */ }
  const done = past.filter(d => d.status !== "waiting").slice(0, 10).map(d =>
    `<div class="muted">${esc(d.name)}: deleted on ${utcShort(d.purged_at)}${d.status === "files" ? ", files still being removed" : ""}</div>`).join("");
  $("#domainBox").innerHTML = `<div class="panel" style="margin-top:14px;max-width:760px"><b>${esc(name)}</b>
    <div style="margin-top:12px"><b>Export</b><div class="muted" style="margin:4px 0 8px">One zip with the records and the evidence of this customer. Passwords, keys and tokens are never included. It can take a few minutes.</div>
      <button class="sm" data-action="tenantExport" data-id="${esc(id)}">Download data</button></div>
    ${waiting ? "" : `<div style="margin-top:18px"><b>Delete</b><div class="muted" style="margin:4px 0 8px">The access ends now. In 30 days everything is deleted for good, and until then you can cancel. Export the data first if the customer needs it.</div>
      <label for="leaveName">Type <b>${esc(name)}</b> to confirm</label><input id="leaveName" autocomplete="off">
      <button class="sm danger" data-action="tenantDelete" data-id="${esc(id)}">Delete in 30 days</button></div>`}
    ${done ? `<div style="margin-top:18px"><b>Already deleted</b>${done}</div>` : ""}
    <div style="margin-top:14px"><button class="sm ghost" data-action="domainsClose">Close</button></div></div>`;
  $("#domainBox").scrollIntoView({ block: "nearest" });
}
async function tenantExport(id, btn) {
  btn.disabled = true; btn.textContent = "Preparing…";
  try {
    const res = await fetch(`/tenants/${encodeURIComponent(id)}/export`, { credentials: "same-origin" });
    if (!res.ok) {
      let msg = `Error ${res.status}`;
      try { const j = await res.json(); if (typeof j.detail === "string") msg = j.detail; } catch {}
      throw new Error(msg);
    }
    const name = (/filename="([^"]+)"/.exec(res.headers.get("content-disposition") || "") || [])[1] || "export.zip";
    const url = URL.createObjectURL(await res.blob());
    const a = el("a", { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) { toast(e.message, true); }
  btn.disabled = false; btn.textContent = "Download data";
}
async function tenantDelete(id) {
  try {
    const r = await api("POST", `/tenants/${id}/deletion`, { confirm_name: $("#leaveName").value });
    toast(`Access ended. The data will be deleted on ${r.delete_after.slice(0, 10)}`);
    await renderOperator();
  } catch (e) { toast(e.message, true); }
}
async function tenantKeep(id) {
  try { await api("DELETE", `/tenants/${id}/deletion`); toast("Deletion canceled"); await renderOperator(); }
  catch (e) { toast(e.message, true); }
}

// ---- Domains of a customer ----
const _domainCount = (used, contracted) => !contracted ? esc(used)
  : `${esc(used)} of ${esc(contracted)}` + (used > contracted ? ` <span style="color:var(--orange)">(+${esc(used - contracted)} extra)</span>` : "");
const _money = (cents, currency) => cents == null ? "—" : `${esc(currency)} ${esc((cents / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 }))}`;
const _extraNote = (d) => !d.contracted ? "" : `<div class="muted" style="margin-top:8px">Domains above the contracted number are also monitored and are charged as extra in the month.</div>`;

async function tenantDomains(id) {
  const box = $("#domainBox");
  let d;
  try { d = await api("GET", `/tenants/${id}/domains`); } catch (e) { toast(e.message, true); return; }
  const edit = d.editable && isPlatformAdmin();
  box.innerHTML = `<div class="panel" style="margin-top:14px;max-width:760px"><b>Domains — ${esc(tenantNameFromList(id))}</b>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px;margin-top:10px">
      <div><b>Monitored: ${_domainCount(d.used, d.contracted)}</b>${_domainList(d)
        || '<div class="muted">None yet.</div>'}
        <div class="muted" style="margin-top:8px">To add or remove one, enter the tenant and open Brands.</div></div>
      <div><b>Contracted</b>
        ${[["contractCount", "Domains", "1", "1", "No contract", d.contracted], ["contractPrice", "Price per domain, each month", "0", "0.01", "Not informed", _units(d.terms.price_cents)],
          ["contractExtra", "Price per extra domain", "0", "0.01", "Same price", _units(d.terms.extra_cents)]].map(([key, label, min, step, hint, value]) =>
          `<label style="display:block;margin-top:6px">${label}<input id="${key}" type="number" min="${min}" step="${step}" placeholder="${hint}" value="${esc(value ?? "")}" ${edit ? "" : "disabled"} style="display:block"></label>`).join("")}
        <label style="display:block;margin-top:6px">Currency<input id="contractCurrency" maxlength="3" value="${esc(d.terms.currency || "BRL")}" ${edit ? "" : "disabled"} style="display:block"></label>
        <div class="muted" style="margin-top:6px">${d.editable ? "Nothing is blocked above this number: the extra domains go to the billing report."
          : "Needs a valid ThreatForge Enterprise license."}</div></div>
      <div><b>Use of each month</b>${d.months.map(m => `<div>${esc(m.month)}: ${_domainCount(m.domains, m.contracted)}</div>`).join("")
        || '<div class="muted">Not measured yet.</div>'}
        <div class="muted" style="margin-top:6px">The most domains at the same time in the month.</div></div></div>
    <div class="row" style="margin-top:12px">${edit ? actBtn("contractSave", id, "Save", "") : ""}
      <button class="sm ghost" data-action="domainsClose">Close</button></div></div>`;
  box.scrollIntoView({ block: "nearest" });
}

const _domainList = (d) => d.domains.map(x => `<div><code>${esc(x)}</code></div>` + d.subdomains.filter(s => s.endsWith("." + x))
  .map(s => `<div class="muted" style="padding-left:14px"><code>${esc(s)}</code> included</div>`).join("")).join("");
const _units = (cents) => cents == null ? null : (cents / 100).toFixed(2);
const _cents = (input) => input.value ? Math.round(Number(input.value) * 100) : null;

async function saveContract(id) {
  const input = $("#contractCount");
  const price = $("#contractPrice"), extra = $("#contractExtra");
  if (!input.checkValidity()) { toast("Domains: use a whole number from 1, or leave it empty.", true); return; }
  if (!price.checkValidity() || !extra.checkValidity()) { toast("Prices: use a number with up to two decimals.", true); return; }
  if (!input.value && (price.value || extra.value)) { toast("Enter how many domains were contracted.", true); return; }
  try {
    await api("PUT", `/tenants/${id}/contract`, { domains: input.value ? Number(input.value) : null,
      price_cents: _cents(price), extra_cents: _cents(extra), currency: $("#contractCurrency").value.trim() });
    toast("Contract saved");
    await renderOperator();
  } catch (e) { toast(e.message, true); }
}

// ---- Billing: use of each month and what to charge ----
async function viewOpBilling(box, month) {
  let d;
  try { d = await api("GET", "/billing" + (month ? `?month=${encodeURIComponent(month)}` : "")); }
  catch (e) { box.textContent = e.message; return; }
  const rows = d.customers.map(c => `<tr>
      <td><b>${esc(c.name)}</b>${c.status === "active" ? "" : ` <span class="muted">${esc(c.status)}</span>`}</td>
      <td>${esc(c.contracted ?? "—")}</td>
      <td title="${esc(c.names.join(", "))}">${esc(c.domains)}</td>
      <td>${c.extra ? `<b style="color:var(--orange)">${esc(c.extra)}</b>` : "0"}</td>
      <td>${_money(c.contracted_cents, c.currency)}</td>
      <td>${_money(c.extra_total_cents, c.currency)}</td>
      <td><b>${_money(c.total_cents, c.currency)}</b></td>
      <td class="muted">${utcShort(c.measured_at)}</td></tr>`).join("");
  const totals = Object.entries(d.totals).map(([currency, cents]) => _money(cents, currency)).join(" + ");
  box.innerHTML = `<h2 class="title">Billing</h2>
    <p class="muted">The most domains that each customer had at the same time in the month, and the contract valid in it.</p>
    <div class="panel"><div class="row"><select id="billMonth" style="width:auto">${d.months.map(m =>
      `<option ${m === d.month ? "selected" : ""}>${esc(m)}</option>`).join("")}</select>
      <b>${d.closed ? "Closed month" : "Month in progress: it can still change"}</b>
      <button class="sm" data-action="billingCsv" ${d.customers.length ? "" : "disabled"}>Download CSV</button></div></div>
    <div class="panel">${rows ? `<div style="overflow-x:auto"><table><thead><tr><th>Customer</th><th>Contracted</th><th>Used</th><th>Extra</th><th>Contracted amount</th><th>Extra amount</th><th>Total</th><th>Last measured</th></tr></thead><tbody>${rows}</tbody></table></div>
      <p><b>Total: ${totals || "—"}</b>${d.without_price ? ` <span class="muted">Customers without a contract or price, not in the total: ${esc(d.without_price)}</span>` : ""}</p>`
      : '<span class="muted">Nothing was measured in this month. The webhook-worker service measures it several times a day.</span>'}</div>`;
  $("#billMonth").addEventListener("change", (e) => viewOpBilling(box, e.target.value));
}

async function downloadBilling() {
  const month = $("#billMonth").value;
  const comma = (1.5).toLocaleString().includes(",") ? "comma" : "point";  // as the spreadsheet of this person expects
  try {
    const res = await fetch(`/billing.csv?month=${encodeURIComponent(month)}&decimal=${comma}`, { credentials: "same-origin" });
    if (!res.ok) throw new Error(`Error ${res.status}`);
    const url = URL.createObjectURL(await res.blob());
    const a = el("a", { href: url, download: `threatforge-billing-${month}.csv` });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  } catch (e) { toast(e.message, true); }
}

// ---- Modo support: entrar/sair do tenant ----
function tenantNameFromList(id) {
  try { return JSON.parse($("#tList").dataset.names || "{}")[id] || ("tenant " + id); }
  catch { return "tenant " + id; }
}
function enterTenant(id) {
  SUPPORT_TENANT = { id, name: tenantNameFromList(id) };
  $("#supportTenantName").textContent = SUPPORT_TENANT.name;
  $("#supportBanner").classList.remove("hidden");
  showOnly("app");
  $("#who").innerHTML = `${esc(ME.subject)} &nbsp;<span class="badge role-admin">${esc(ME.operator_role || "operador")}</span>`;
  // operador em support: mostra abas conforme papel efetivo
  const eff = ME.operator_role === "platform_admin" ? "admin"
    : ME.operator_role === "support_operator" ? "analyst" : "viewer";
  $("#navUsers").style.display = eff === "admin" ? "" : "none";
  $("#navAudit").style.display = eff === "admin" ? "" : "none";
  ME._effRole = eff;
  navigate("dashboard");
}
function exitTenant() {
  SUPPORT_TENANT = null;
  ME._effRole = null;
  $("#supportBanner").classList.add("hidden");
  showOnly("operator");
  renderOperator();
}

// ---- Operators (platform_admin) ----
async function viewOpOperators(box) {
  box.innerHTML = `<h2 class="title">Operators</h2>
    <p class="muted" style="margin:-8px 0 16px">Platform Admin manages the platform. Support Operator can access only assigned tenants.</p>`;
  const p = el("div", { class: "panel" });
  p.append(el("div", { class: "row" },
    field("E-mail", inputEl("opEmail", "operador@empresa.com")),
    field("Password (empty = generate)", inputEl("opPass", "", "password")),
    field("Role", selectEl("opRole", ["support_operator", "support_viewer", "platform_admin"])),
    el("button", { onclick: createOperator }, "Create operator")));
  box.append(p);
  const list = el("div", { class: "panel", id: "opList" }, "loading…");
  box.append(list);
  try {
    const ops = await api("GET", "/operators");
    const rows = ops.map(o => `
      <tr>
        <td>${esc(o.email)}</td>
        <td><span class="badge role-${o.operator_role === "platform_admin" ? "admin" : "analyst"}">${esc(o.operator_role || "")}</span></td>
        <td>${o.is_active ? '<span style="color:var(--green)">active</span>' : '<span class="muted">inactive</span>'}</td>
        <td>${o.mfa_enabled ? "On" : '<span class="muted">Off</span>'}</td>
        <td>
          ${o.operator_role !== "platform_admin" ? actBtn("opAccess", o.id, "Allowed tenants") : '<span class="muted">full access</span>'}
          ${actBtn(o.is_active ? "opOff" : "opOn", o.id, o.is_active ? "Deactivate" : "Activate")}
          ${o.mfa_enabled && o.email !== ME.subject ? actBtn("opMfaOff", o.id, "Turn off two-factor") : ""}
        </td>
      </tr>`).join("");
    list.innerHTML = `<table><thead><tr><th>E-mail</th><th>Role</th><th>Status</th><th>Two-factor</th><th></th></tr></thead><tbody>${rows}</tbody></table><div id="opAccessBox"></div>`;
  } catch (e) { list.textContent = e.message; }
}
async function createOperator() {
  const email = $("#opEmail").value.trim(), pass = $("#opPass").value, role = $("#opRole").value;
  if (!email) { toast("Informe o e-mail.", true); return; }
  const body = { email, operator_role: role };
  if (pass) body.password = pass;
  try {
    await api("POST", "/operators", body);
    if (!pass) toast("Operator created — set the password through reset or provide a password.");
    else toast("Operator created");
    renderOperator();
  } catch (e) { toast(e.message, true); }
}
async function toggleOperator(id, active) {
  try { await api("PATCH", `/operators/${id}`, { is_active: active }); toast("Atualizado"); renderOperator(); }
  catch (e) { toast(e.message, true); }
}
async function manageOpAccess(id) {
  const box = $("#opAccessBox");
  try {
    const [access, tenants] = await Promise.all([
      api("GET", `/operators/${id}/tenant-access`), api("GET", "/tenants")]);
    const granted = new Set(access.filter(a => a.is_active).map(a => a.tenant_id));
    const rows = tenants.map(t => `
      <tr><td>${esc(t.name)}</td>
        <td>${granted.has(t.id) ? '<span style="color:var(--green)">permitido</span>' : '<span class="muted">—</span>'}</td>
        <td>${granted.has(t.id)
          ? `<button class="sm ghost" data-action="opRevoke" data-id="${id}" data-tid="${t.id}">Revogar</button>`
          : `<button class="sm ghost" data-action="opGrant" data-id="${id}" data-tid="${t.id}">Conceder</button>`}</td>
      </tr>`).join("");
    box.innerHTML = `<div class="panel" style="margin-top:14px"><b>Allowed tenants — operador #${id}</b>
      <table style="margin-top:8px"><thead><tr><th>Tenant</th><th>Access</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } catch (e) { toast(e.message, true); }
}
async function grantAccess(opId, tid) {
  try { await api("POST", `/operators/${opId}/tenant-access`, { tenant_id: tid, access_role: "support_operator" }); toast("Access granted"); manageOpAccess(opId); }
  catch (e) { toast(e.message, true); }
}
async function revokeAccess(opId, tid) {
  try { await api("DELETE", `/operators/${opId}/tenant-access/${tid}`); toast("Access revoked"); manageOpAccess(opId); }
  catch (e) { toast(e.message, true); }
}

// ===================== SETUP WIZARD =====================
const WIZ = { step: 1, max: 5 };
const SCOPE_SOURCES = [
  ["iocs", "IOCs"], ["dominios", "Domains"], ["typosquatting", "Typosquatting"],
  ["certificate_transparency", "Certificate Transparency"], ["urlhaus", "URLhaus"],
  ["cisa_kev", "CISA KEV"], ["epss", "EPSS"], ["mitre", "MITRE ATT&CK"],
  ["github", "GitHub"], ["paste_sites", "Paste sites"], ["foruns", "Forums"],
  ["deep_web", "Deep web"], ["dark_web", "Dark web"],
  ["telegram_publico", "Public/authorized Telegram"],
  ["whatsapp_intake", "WhatsApp (intake manual/autorizado)"],
];
const ORG_WIZ_FIELDS = [
  ["name", "Name *"], ["trade_name", "Trade name"], ["legal_name", "Legal name"],
  ["tax_id", "CNPJ"], ["subsector", "Subsector"], ["country", "Country"],
  ["state", "State"], ["city", "City"], ["website", "Website"],
  ["security_email", "Security e-mail"], ["legal_email", "Legal e-mail"],
  ["phone", "Phone"], ["timezone", "Timezone"], ["language", "Language"],
];

function startWizard() {
  $("#wizSteps").style.display = "";
  $("#wizBack").style.display = $("#wizNext").style.display = "";
  WIZ.step = 1;
  renderWizard();
}

function renderWizard() {
  document.querySelectorAll("#wizSteps li").forEach(li => {
    const n = Number(li.dataset.step);
    li.classList.toggle("active", n === WIZ.step);
    li.classList.toggle("done", n < WIZ.step);
  });
  $("#wizErr").textContent = "";
  $("#wizBack").style.visibility = WIZ.step === 1 ? "hidden" : "visible";
  $("#wizNext").textContent = WIZ.step === WIZ.max ? "Complete setup" : "Continuar";
  $("#wizNext").disabled = false;  // reabilita; a etapa de revisão pode desabilitar
  WIZ_RENDER[WIZ.step]();
}

async function wizNext() {
  $("#wizErr").textContent = "";
  try {
    const ok = await WIZ_SAVE[WIZ.step]();
    if (ok === false) return;
    if (WIZ.step < WIZ.max) { WIZ.step++; renderWizard(); }
    else { await api("POST", "/setup/complete"); toast("Setup completed"); await boot(); }
  } catch (err) { $("#wizErr").textContent = err.message; }
}
function wizBack() { if (WIZ.step > 1) { WIZ.step--; renderWizard(); } }

// ---- Step 1: Organization ----
const WIZ_RENDER = {};
const WIZ_SAVE = {};
WIZ_RENDER[1] = async () => {
  let org = {};
  try { org = (await api("GET", "/organization")) || {}; } catch {}
  const grid = el("div", { class: "srow2" });
  // setor + criticidade primeiro (dirigem o threat profile)
  const sectorSel = selectEl("wz_sector",
    [["", ""], ["Telecom", "Telecom"], ["Financeiro", "Finance"], ["Varejo", "Retail"], ["Saúde", "Healthcare"], ["Governo", "Government"], ["Indústria", "Industry"], ["Tecnologia", "Technology"], ["Energia", "Energy"], ["Outro", "Other"]]);
  sectorSel.value = org.sector || "";
  const critSel = selectEl("wz_criticality", [["baixo", "low"], ["medio", "medium"], ["alto", "high"], ["critico", "critical"]]);
  critSel.value = org.criticality || "medio";
  grid.append(field("Sector *", sectorSel), field("Criticality", critSel));
  ORG_WIZ_FIELDS.forEach(([k, label]) => {
    const inp = inputEl("wz_org_" + k, "");
    inp.value = org[k] || "";
    grid.append(field(label, inp));
  });
  $("#wizBody").innerHTML = "<h3>Organization</h3><p class='hint'>Information about your organization. The sector defines the suggested Threat Profile.</p>";
  $("#wizBody").append(grid);
};
WIZ_SAVE[1] = async () => {
  const name = $("#wz_org_name").value.trim();
  const sector = $("#wz_sector").value;
  if (!name) { $("#wizErr").textContent = "Provide the organization name."; return false; }
  if (!sector) { $("#wizErr").textContent = "Selecione o setor."; return false; }
  const body = { name, sector, criticality: $("#wz_criticality").value };
  ORG_WIZ_FIELDS.forEach(([k]) => { if (k !== "name") body[k] = $("#wz_org_" + k).value || null; });
  await api("PUT", "/organization", body);
  return true;
};

// ---- Step 2: Brand and assets ----
const BRAND_LIST_FIELDS = [
  ["variations", "Name variations"], ["aliases", "Acronyms"], ["products", "Products"],
  ["subdomains", "Official subdomains"], ["social_profiles", "Official profiles"],
  ["keywords", "Keywords"], ["sensitive_terms", "Sensitive fraud terms"],
];
WIZ_RENDER[2] = async () => {
  let brands = [];
  try { brands = await api("GET", "/brands"); } catch {}
  const existing = brands.length
    ? `<p class="hint">Brands already registered: ${brands.map(b => esc(b.name)).join(", ")}. You can add another one or continue.</p>` : "";
  $("#wizBody").innerHTML = `<h3>Brand and official assets</h3>
    <p class="hint">Register at least one brand. Lists accept comma-separated items.</p>${existing}`;
  const grid = el("div", { class: "srow2" });
  grid.append(field("Brand name", inputEl("wz_b_name", "e.g. Example Bank")));
  grid.append(field("Official domains (comma-separated)", inputEl("wz_b_domains", "exemplo.com.br")));
  BRAND_LIST_FIELDS.forEach(([k, label]) => grid.append(field(label, inputEl("wz_b_" + k, ""))));
  grid.append(field("Logotipo (URL)", inputEl("wz_b_logo", "https://...")));
  $("#wizBody").append(grid);
  $("#wizBody").dataset.hasBrands = brands.length ? "1" : "";
};
WIZ_SAVE[2] = async () => {
  const name = $("#wz_b_name").value.trim();
  const hadBrands = $("#wizBody").dataset.hasBrands === "1";
  if (!name) {
    if (hadBrands) return true;  // a brand already exists; continue without adding another
    $("#wizErr").textContent = "Add at least one brand."; return false;
  }
  const csv = (id) => $("#" + id).value.split(",").map(s => s.trim()).filter(Boolean);
  const domains = csv("wz_b_domains");
  if (!domains.length) { $("#wizErr").textContent = "Provide at least one official domain."; return false; }
  const body = { name, official_domains: domains, logo_url: $("#wz_b_logo").value || null };
  BRAND_LIST_FIELDS.forEach(([k]) => { body[k] = csv("wz_b_" + k); });
  try { await api("POST", "/brands", body); }
  catch (e) { if (!/já cadastrada/i.test(e.message)) throw e; }
  return true;
};

// ---- Passo 3: Escopo ----
WIZ_RENDER[3] = async () => {
  let org = {};
  try { org = (await api("GET", "/organization")) || {}; } catch {}
  const sel = new Set(org.monitoring_scope || [
    "iocs", "dominios", "typosquatting", "certificate_transparency", "urlhaus", "cisa_kev", "epss", "mitre"]);
  $("#wizBody").innerHTML = "<h3>Monitoring scope</h3><p class='hint'>Select what the platform should monitor. WhatsApp is manual/authorized intake only.</p>";
  const grid = el("div", { class: "scope-grid" });
  SCOPE_SOURCES.forEach(([k, label]) => {
    const cb = el("input", { type: "checkbox", id: "sc_" + k });
    if (sel.has(k)) cb.setAttribute("checked", "true");
    grid.append(el("label", {}, cb, label));
  });
  $("#wizBody").append(grid);
};
WIZ_SAVE[3] = async () => {
  const scope = SCOPE_SOURCES.filter(([k]) => $("#sc_" + k).checked).map(([k]) => k);
  if (!scope.length) { $("#wizErr").textContent = "Selecione ao menos uma fonte de monitoramento."; return false; }
  await api("PUT", "/setup/scope", { monitoring_scope: scope });
  return true;
};

// ---- Passo 4: Threat Profile ----
WIZ_RENDER[4] = async () => {
  let org = {};
  try { org = (await api("GET", "/organization")) || {}; } catch {}
  const sector = org.sector || "";
  $("#wizBody").innerHTML = `<h3>Threat Profile — ${esc(sector || "setor")}</h3>
    <p class="hint">Typical sector suggestions. They generate <b>monitoring seeds</b> (watchlist), not confirmed findings.</p>
    <div id="tpBody">loading…</div>`;
  try {
    const p = await api("GET", `/sectors/${encodeURIComponent(sector)}/profile`);
    const chips = (arr) => `<div class="chips">${(arr || []).map(x => `<span class="chip">${esc(x)}</span>`).join("") || '<span class="muted">—</span>'}</div>`;
    $("#tpBody").innerHTML = `
      <div style="margin-bottom:10px"><b>Keywords</b>${chips(p.keywords)}</div>
      <div style="margin-bottom:10px"><b>Common threats</b>${chips(p.threats)}</div>
      <div style="margin-bottom:10px"><b>Categorias de IOC</b>${chips(p.ioc_categories)}</div>
      <div style="margin-bottom:10px"><b>Recommended sources</b>${chips(p.sources)}</div>
      <button id="genSeeds" style="margin-top:8px">Gerar seeds de monitoramento</button>
      <span id="seedMsg" class="muted" style="margin-left:10px"></span>`;
    $("#genSeeds").addEventListener("click", async () => {
      try {
        const r = await api("POST", "/setup/threat-profile");
        $("#seedMsg").textContent = `${r.seeds_created} seeds criadas (watchlist).`;
        toast(`${r.seeds_created} seeds geradas`);
      } catch (e) { toast(e.message, true); }
    });
  } catch (e) { $("#tpBody").textContent = e.message; }
};
WIZ_SAVE[4] = async () => true;  // seed generation is optional

// ---- Step 5: Review ----
WIZ_RENDER[5] = async () => {
  let org = {}, brands = [], seeds = [];
  try { org = (await api("GET", "/organization")) || {}; } catch {}
  try { brands = await api("GET", "/brands"); } catch {}
  try { seeds = await api("GET", "/seeds?status=candidate"); } catch {}
  const scope = (org.monitoring_scope || []).map(k =>
    (SCOPE_SOURCES.find(s => s[0] === k) || [k, k])[1]);
  const hasDomain = brands.some(b => (b.official_domains || "").trim());

  // checklist de pendências que bloqueiam a conclusão
  const checks = [
    [!!(org.name && org.sector), "Organization (name + sector)"],
    [brands.length > 0, "At least one brand"],
    [hasDomain, "At least one official domain"],
    [scope.length > 0, "Escopo de monitoramento"],
  ];
  const pending = checks.filter(([ok]) => !ok);
  const checklist = checks.map(([ok, label]) =>
    `<div class="factor">${ok ? "✅" : "⛔"} ${esc(label)}</div>`).join("");

  $("#wizBody").innerHTML = `<h3>Review</h3>
    <p class="hint">Review and finish. You can adjust everything later in the platform tabs.</p>
    <table>
      <tr><th>Organization</th><td>${esc(org.name || "—")} ${org.sector ? "· " + esc(org.sector) : ""}</td></tr>
      <tr><th>Brands</th><td>${brands.map(b => esc(b.name)).join(", ") || "—"}</td></tr>
      <tr><th>Official domains</th><td><code>${brands.map(b => esc(b.official_domains)).filter(Boolean).join("; ") || "—"}</code></td></tr>
      <tr><th>Escopo</th><td>${scope.map(esc).join(", ") || "—"}</td></tr>
      <tr><th>Seeds (watchlist)</th><td>${seeds.length} candidatas</td></tr>
    </table>
    <div style="margin-top:16px"><b>Requirements to complete</b>${checklist}</div>
    <p class="hint" style="margin-top:12px">${pending.length
      ? "Resolve the items marked with ⛔ before finishing. Go back to the previous steps."
      : "Everything is ready. After completion, platform tabs will be enabled."}</p>`;

  // bloqueia o botão Concluir enquanto houver pendência
  $("#wizNext").disabled = pending.length > 0;
};
WIZ_SAVE[5] = async () => true;

// ---------- views ----------
function navigate(view) {
  document.querySelectorAll("#nav button").forEach(b =>
    b.classList.toggle("active", b.dataset.view === view));
  return ({ dashboard: viewDashboard, intelligence: viewIntelligence, iocs: viewIocs,
     brands: viewBrands, watchlist: viewWatchlist, org: viewOrg, users: viewUsers,
     audit: viewAudit, cases: viewCases, integrations: viewIntegrations,
     exposure: viewExposure, credentials: viewCredentials,
     phishing: viewPhishing }[view] || viewDashboard)();
}

let DASH_OVERVIEW = null;
let DASH_METRIC_SELECTED = "intelligence_events_24h";

async function viewDashboard() {
  DASH_METRIC_SELECTED = "intelligence_events_24h";
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Overview</h2><div id="dashBody">loading…</div>`;
  try {
    const o = await api("GET", "/dashboard/overview");
    DASH_OVERVIEW = o;
    $("#dashBody").innerHTML = renderDashboard(o);
  } catch (e) { $("#dashBody").textContent = e.message; }
}

function _dashMetricCard(n, label, metric, alert = false) {
  const active = DASH_METRIC_SELECTED === metric;
  return `<button type="button" class="card dash-metric-card ${alert ? "alert" : ""} ${active ? "active" : ""}"
    data-action="dashboardMetric" data-metric="${esc(metric)}" aria-pressed="${active ? "true" : "false"}">
    <span class="n">${esc(n)}</span><span class="l">${esc(label)}</span><span class="dash-card-hint">View summary</span>
  </button>`;
}

function _dashSummaryRows(items) {
  return `<div class="dash-summary-list">${items.map(([label, value]) => `<div><span class="muted">${esc(label)}</span><b>${esc(value)}</b></div>`).join("")}</div>`;
}

function renderDashboardMetricSummary(o, metric) {
  const s = o.summary || {};
  const intelligence = o.intelligence || {};
  const recentImports = o.recent_ingests || [];
  const recentCases = o.recent_cases || [];
  const recentFindings = o.recent_exposure_findings || [];
  const topAssets = o.top_exposed_assets || [];
  const highCases = Number((o.cases_by_severity || {}).critico || 0) + Number((o.cases_by_severity || {}).alto || 0);
  const cards = {
    iocs_total: {
      title: "Indicators (IOCs)", value: s.iocs_total || 0,
      description: "Tenant-scoped indicators currently registered in ThreatForge.",
      rows: [["Malicious", s.iocs_malicious || 0], ["Other verdicts", Math.max(0, Number(s.iocs_total || 0) - Number(s.iocs_malicious || 0))]],
      action: "Open IOCs",
    },
    iocs_malicious: {
      title: "Malicious IOCs", value: s.iocs_malicious || 0,
      description: "Indicators whose current verdict is malicious and require operational attention.",
      rows: [["All IOCs", s.iocs_total || 0], ["Malicious", s.iocs_malicious || 0]],
      action: "Review IOCs",
    },
    brands_active: {
      title: "Active brands", value: s.brands_active || 0,
      description: "Brands currently enabled for monitoring and Digital Risk Protection workflows.",
      rows: [["Registered brands", s.brands_total || 0], ["Priority findings", s.brand_findings_priority || 0]],
      action: "Open Brands",
    },
    brand_findings_priority: {
      title: "Priority brand findings", value: s.brand_findings_priority || 0,
      description: "High-priority brand findings that should be reviewed before routine monitoring results.",
      rows: [["All brand findings", s.brand_findings_total || 0], ["Active brands", s.brands_active || 0]],
      action: "Review brand findings",
    },
    cases_open: {
      title: "Open cases", value: s.cases_open || 0,
      description: "Investigation cases that remain open in the current tenant.",
      rows: [["All cases", s.cases_total || 0], ["Critical / high", highCases], ["Correlated intelligence events", s.intelligence_case_events_total || 0], ["Recent shown", recentCases.length]],
      action: "Open Cases",
    },
    intelligence_case_events_total: {
      title: "Case-linked intelligence events", value: s.intelligence_case_events_total || 0,
      description: "Intelligence events correlated into investigation cases. Multiple events may belong to one deduplicated case.",
      rows: [["Open cases", s.cases_open || 0], ["All cases", s.cases_total || 0], ["Correlated events", s.intelligence_case_events_total || 0]],
      action: "Open Cases",
    },
    exposure_findings_open: {
      title: "Open exposure findings", value: s.exposure_findings_open || 0,
      description: "Exposure findings that have not reached a terminal review state.",
      rows: [["All exposure findings", s.exposure_findings_total || 0], ["Recent shown", recentFindings.length], ["Active assets", s.monitored_assets_active || 0]],
      action: "Open Exposure findings",
    },
    monitored_assets_active: {
      title: "Active monitored assets", value: s.monitored_assets_active || 0,
      description: "Assets currently included in tenant-scoped exposure monitoring.",
      rows: [["All monitored assets", s.monitored_assets_total || 0], ["Exposed assets shown", topAssets.length]],
      action: "Open monitored assets",
    },
    credential_identities_high_risk: {
      title: "High-risk credential identities", value: s.credential_identities_high_risk || 0,
      description: "Credential identities whose current risk band is high and should be triaged.",
      rows: [["All identities", s.credential_identities_total || 0], ["Active identities", s.credential_identities_active || 0]],
      action: "Open Credentials",
    },
    integrations_connected: {
      title: "Connected integrations", value: s.integrations_connected || 0,
      description: "Integrations and collection sources that already exchanged data for this tenant.",
      rows: [["Catalog entries", s.integrations_catalog_total || 0], ["Connected", s.integrations_connected || 0]],
      action: "Manage integrations",
    },
    intelligence_sources_active: {
      title: "Active intelligence sources", value: s.intelligence_sources_active || 0,
      description: "Authorized inbound intelligence sources currently active across enabled collectors.",
      rows: [["All sources", s.intelligence_sources_total || 0], ["Enabled collectors", s.intelligence_connections_enabled || 0], ["Collector", intelligence.collector_state || "not configured"]],
      action: "Open Intelligence",
    },
    intelligence_events_24h: {
      title: "Intelligence events (24h)", value: s.intelligence_events_24h || 0,
      description: "Redacted intelligence events collected in the last 24 hours. Full evidence remains in the Intelligence Workspace.",
      rows: [["Total events", s.intelligence_events_total || 0], ["Active sources", s.intelligence_sources_active || 0], ["Collector", intelligence.collector_state || "not configured"], ["Last event", _tgWhen(intelligence.last_event_at)]],
      action: "Review 24h Intelligence",
    },
    exposure_ingests_total: {
      title: "Imports processed", value: s.exposure_ingests_total || 0,
      description: "Exposure intake batches processed for the current tenant.",
      rows: [["Recent imports shown", recentImports.length], ["Created records", recentImports.reduce((total, row) => total + Number(row.created_count || 0), 0)], ["Errors", recentImports.reduce((total, row) => total + Number(row.error_count || 0), 0)]],
      action: "Review recent imports",
    },
  };
  const selectedMetric = cards[metric] ? metric : "intelligence_events_24h";
  const selected = cards[selectedMetric];
  return `<div class="panel dash-metric-summary" aria-live="polite">
    <div class="dash-summary-head"><div><span class="muted" style="font-size:11px;text-transform:uppercase;letter-spacing:.05em">Selected dashboard metric</span><h3>${esc(selected.title)}</h3></div><div class="dash-summary-value">${esc(selected.value)}</div></div>
    <p class="muted">${esc(selected.description)}</p>
    ${_dashSummaryRows(selected.rows)}
    <div class="dash-summary-actions"><button class="sm" data-action="dashboardMetricAction" data-metric="${esc(selectedMetric)}">${esc(selected.action)}</button></div>
  </div>`;
}

function dashboardMetric(metric) {
  DASH_METRIC_SELECTED = metric || "intelligence_events_24h";
  document.querySelectorAll(".dash-metric-card").forEach(card => {
    const active = card.dataset.metric === DASH_METRIC_SELECTED;
    card.classList.toggle("active", active);
    card.setAttribute("aria-pressed", active ? "true" : "false");
  });
  const host = $("#dashboardMetricSummary");
  if (host && DASH_OVERVIEW) host.innerHTML = renderDashboardMetricSummary(DASH_OVERVIEW, DASH_METRIC_SELECTED);
}

async function dashboardMetricAction(metric) {
  switch (metric) {
    case "iocs_total":
    case "iocs_malicious":
      return navigate("iocs");
    case "brands_active":
    case "brand_findings_priority":
      return navigate("brands");
    case "cases_open":
    case "intelligence_case_events_total":
      return navigate("cases");
    case "exposure_findings_open":
      EXPOSURE_TAB = "findings";
      return navigate("exposure");
    case "monitored_assets_active":
      EXPOSURE_TAB = "assets";
      return navigate("exposure");
    case "credential_identities_high_risk":
      return navigate("credentials");
    case "integrations_connected":
      return navigate("integrations");
    case "intelligence_sources_active":
      await navigate("intelligence");
      return intelligenceMetric("sources_active");
    case "intelligence_events_24h":
      await navigate("intelligence");
      intelligenceMetric("events_24h");
      return intelligenceMetricFilter("events_24h");
    case "exposure_ingests_total": {
      const target = $("#dashRecentImports");
      if (target) target.scrollIntoView({behavior:"smooth", block:"start"});
      return;
    }
    default:
      return;
  }
}

// ---- Overview: real-data aggregation from GET /dashboard/overview ----
const _DASH_CASE_SEV_ORDER = ["critico", "alto", "medio", "baixo"];
const _DASH_CASE_STATUS_ORDER = ["open", "triage", "investigating", "contained", "closed", "false_positive"];
const _DASH_EXP_SEV_ORDER = ["critical", "high", "medium", "low"];
const _DASH_EXP_STATUS_ORDER = ["new", "triaging", "confirmed", "mitigated", "closed", "false_positive", "duplicate"];

function renderDashboard(o) {
  const s = o.summary || {};
  const cards = [
    _dashMetricCard(s.iocs_total, "IOCs", "iocs_total"),
    _dashMetricCard(s.iocs_malicious, "Malicious IOCs", "iocs_malicious", s.iocs_malicious > 0),
    _dashMetricCard(s.brands_active, "Active brands", "brands_active"),
    _dashMetricCard(s.brand_findings_priority, "Priority brand findings", "brand_findings_priority", s.brand_findings_priority > 0),
    _dashMetricCard(s.cases_open, "Open cases", "cases_open", s.cases_open > 0),
    _dashMetricCard(s.intelligence_case_events_total, "Case-linked intelligence events", "intelligence_case_events_total", s.intelligence_case_events_total > 0),
    _dashMetricCard(s.exposure_findings_open, "Open exposure findings", "exposure_findings_open", s.exposure_findings_open > 0),
    _dashMetricCard(s.monitored_assets_active, "Active monitored assets", "monitored_assets_active"),
    _dashMetricCard(s.credential_identities_high_risk, "High-risk credential identities", "credential_identities_high_risk", s.credential_identities_high_risk > 0),
    _dashMetricCard(s.integrations_connected, "Integrations connected", "integrations_connected"),
    _dashMetricCard(s.intelligence_sources_active, "Active intelligence sources", "intelligence_sources_active"),
    _dashMetricCard(s.intelligence_events_24h, "Intelligence events (24h)", "intelligence_events_24h"),
    _dashMetricCard(s.exposure_ingests_total, "Imports processed", "exposure_ingests_total"),
  ].join("");

  const gen = (o.generated_at || "").slice(0, 19).replace("T", " ");
  return `
    <div class="cards" style="margin-bottom:12px">${cards}</div>
    <div id="dashboardMetricSummary">${renderDashboardMetricSummary(o, DASH_METRIC_SELECTED)}</div>
    <div class="dashgrid">
      <div class="panel"><h3 style="margin-top:0">Cases by severity</h3>${distList(o.cases_by_severity, _DASH_CASE_SEV_ORDER, SEV_COLOR, severityLabel)}</div>
      <div class="panel"><h3 style="margin-top:0">Cases by status</h3>${distList(o.cases_by_status, _DASH_CASE_STATUS_ORDER, {}, null)}</div>
      <div class="panel"><h3 style="margin-top:0">Exposure findings by severity</h3>${distList(o.exposure_by_severity, _DASH_EXP_SEV_ORDER, _SEV_COLOR, null)}</div>
      <div class="panel"><h3 style="margin-top:0">Exposure findings by status</h3>${distList(o.exposure_by_status, _DASH_EXP_STATUS_ORDER, _STATUS_COLOR, null)}</div>
    </div>
    <div class="dashgrid">
      <div class="panel"><h3 style="margin-top:0">Recent cases</h3>${dashRecentCases(o.recent_cases)}</div>
      <div class="panel"><h3 style="margin-top:0">Recent exposure findings</h3>${dashRecentFindings(o.recent_exposure_findings)}</div>
    </div>
    <div class="dashgrid">
      <div class="panel"><h3 style="margin-top:0">Top exposed assets</h3>${dashTopAssets(o.top_exposed_assets)}</div>
      <div class="panel"><h3 style="margin-top:0">Intelligence operations</h3>${dashIntelligenceSummary(o.intelligence)}</div>
    </div>
    <div class="panel"><h3 style="margin-top:0">Integrations status</h3>${dashIntegrationsStatus(o.integrations)}</div>
    <div class="panel" id="dashRecentImports"><h3 style="margin-top:0">Recent imports</h3>${dashRecentIngests(o.recent_ingests)}</div>
    <p class="muted" style="font-size:11px;margin-top:6px">Generated at ${esc(gen)} UTC · tenant #${esc(o.tenant_id)}</p>`;
}

function distList(counts, order, colorMap, labelFn) {
  counts = counts || {};
  colorMap = colorMap || {};
  const total = order.reduce((a, k) => a + (counts[k] || 0), 0) || 1;
  const rows = order.map(k => {
    const n = counts[k] || 0;
    const pct = Math.round((n / total) * 100);
    const label = labelFn ? labelFn(k) : k;
    const color = colorMap[k] || "var(--muted)";
    return `<div class="dist-row">
      <span class="dist-label">${esc(label)}</span>
      <div class="dist-bar"><i style="width:${pct}%;background:${color}"></i></div>
      <span class="dist-n">${esc(n)}</span>
    </div>`;
  }).join("");
  return `<div class="distlist">${rows}</div>`;
}

function dashRecentCases(items) {
  if (!items || !items.length) return '<p class="muted">No cases yet.</p>';
  const rows = items.map(c => `
    <tr>
      <td>#${esc(c.id)}</td>
      <td><b>${esc(c.title)}</b></td>
      <td><span style="color:${SEV_COLOR[c.severity] || "var(--muted)"}">${esc(severityLabel(c.severity))}</span></td>
      <td class="muted">${esc(c.status)}</td>
      <td>${caseIntelligenceCell(c.intelligence)}</td>
      <td class="muted">${esc((c.created_at || "").slice(0, 16).replace("T", " "))}</td>
      <td>${actBtn("dashCaseView", c.id, "View")}</td>
    </tr>`).join("");
  return `<table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Intelligence</th><th>Created</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function dashRecentFindings(items) {
  if (!items || !items.length) return '<p class="muted">No exposure findings yet.</p>';
  const rows = items.map(f => `
    <tr>
      <td>#${esc(f.id)}</td>
      <td class="muted">${esc(f.exposure_type)}</td>
      <td><b>${esc(f.title)}</b></td>
      <td>${sevBadge(f.severity)}</td>
      <td>${statusBadge(f.status)}</td>
      <td>${esc(f.risk_score)} <span class="muted" style="font-size:11px">${esc((f.risk_band || "").toUpperCase())}</span></td>
      <td class="muted">${esc(f.source)}</td>
      <td class="muted">${esc((f.created_at || "").slice(0, 16).replace("T", " "))}</td>
      <td>${actBtn("dashFindingView", f.id, "View")}</td>
    </tr>`).join("");
  return `<table><thead><tr><th>ID</th><th>Type</th><th>Title</th><th>Severity</th><th>Status</th><th>Risk</th><th>Source</th><th>Created</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function dashTopAssets(items) {
  if (!items || !items.length) return '<p class="muted">No exposed assets yet.</p>';
  const rows = items.map(a => `
    <tr>
      <td><b>${esc(a.label)}</b></td>
      <td class="muted">${esc(a.asset_type)}</td>
      <td class="muted">${esc(a.criticality)}</td>
      <td>${esc(a.finding_count)}</td>
      <td>${esc(a.max_risk_score)} <span class="muted" style="font-size:11px">${esc((a.max_risk_band || "").toUpperCase())}</span></td>
      <td>${actBtn("dashAssetView", a.id, "View")}</td>
    </tr>`).join("");
  return `<table><thead><tr><th>Asset</th><th>Type</th><th>Criticality</th><th>Findings</th><th>Max risk</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

function dashRecentIngests(items) {
  if (!items || !items.length) return '<p class="muted">No imports yet.</p>';
  const rows = items.map(b => `
    <tr>
      <td>#${esc(b.id)}</td>
      <td class="muted">${esc(b.source)}</td>
      <td class="muted">${esc(b.parser)}</td>
      <td class="muted">${esc(b.original_filename || "—")}</td>
      <td>${esc(b.record_count)}</td>
      <td>${esc(b.created_count)}</td>
      <td>${esc(b.deduped_count)}</td>
      <td>${esc(b.error_count)}</td>
      <td class="muted">${esc(b.status)}</td>
      <td class="muted">${esc((b.created_at || "").slice(0, 16).replace("T", " "))}</td>
    </tr>`).join("");
  return `<table><thead><tr><th>ID</th><th>Source</th><th>Parser</th><th>File</th><th>Records</th><th>Created</th><th>Deduped</th><th>Errors</th><th>Status</th><th>When</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function _dashCollectorPill(state) {
  const value = String(state || "pending");
  const colors = {
    healthy: "#2e7d32", paused: "#b8860b", pending: "#555",
    not_configured: "#555", degraded: "#b8860b",
    unauthorized: "#b71c1c", offline: "#b71c1c",
  };
  return _pill(value.replaceAll("_", " "), colors[value] || "#555", "#fff");
}

function dashIntelligenceSummary(data) {
  data = data || {};
  const enabled = Boolean(data.license_enabled);
  const lastEvent = _tgWhen(data.last_event_at);
  const lastSuccess = _tgWhen(data.last_success_at);
  return `<div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px">
    <div><span class="muted" style="font-size:11px">Collector</span><div style="margin-top:4px">${_dashCollectorPill(data.collector_state)}</div></div>
    <div><span class="muted" style="font-size:11px">License</span><div style="margin-top:4px">${enabled ? _pill("enabled", "#2e7d32", "#fff") : _pill("locked", "#555", "#fff")}</div></div>
    <div><span class="muted" style="font-size:11px">Events (24h)</span><div class="v">${esc(data.events_24h || 0)}</div></div>
    <div><span class="muted" style="font-size:11px">Total events</span><div class="v">${esc(data.events_total || 0)}</div></div>
    <div><span class="muted" style="font-size:11px">Active sources</span><div class="v">${esc(data.sources_active || 0)} / ${esc(data.sources_total || 0)}</div></div>
    <div><span class="muted" style="font-size:11px">Enabled connections</span><div class="v">${esc(data.connections_enabled || 0)}</div></div>
  </div>
  <div class="muted" style="font-size:12px;margin-top:10px">Last event: ${lastEvent} · Last successful cycle: ${lastSuccess}</div>
  <div style="margin-top:10px"><button class="sm" data-action="dashGotoIntelligence">Open Intelligence workspace</button></div>`;
}

function dashIntegrationsStatus(items) {
  if (!items || !items.length) return '<p class="muted">No integrations in the catalog.</p>';
  const hasTelegram = items.some(it => it.surface === "collection");
  const rows = items.map(it => {
    const isCollection = it.surface === "collection";
    const connection = it.connected
      ? (it.connection_enabled ? _pill("connected", "#2e7d32", "#fff") : _pill("saved (disabled)", "#b8860b", "#fff"))
      : (Number(it.connection_count || 0) > 0 ? _pill("unverified", "#b8860b", "#fff") : _pill("not connected", "#555", "#fff"));
    const sources = isCollection
      ? `${esc(it.active_source_count || 0)} active / ${esc(it.source_count || 0)}`
      : '<span class="muted">—</span>';
    const collector = isCollection
      ? `${_dashCollectorPill(it.collector_state)}${it.event_count !== null && it.event_count !== undefined ? `<div class="muted" style="font-size:11px;margin-top:4px">${esc(it.event_count)} events</div>` : ""}`
      : '<span class="muted">—</span>';
    return `
      <tr>
        <td><b>${esc(it.title)}</b>${it.premium ? ' <span class="muted" style="font-size:11px">(Enterprise)</span>' : ""}</td>
        <td>${it.license_enabled ? _pill("enabled", "#2e7d32", "#fff") : _pill("locked", "#555", "#fff")}</td>
        <td>${connection}</td>
        <td>${sources}</td>
        <td>${collector}</td>
      </tr>`;
  }).join("");
  return `<table><thead><tr><th>Integration</th><th>License</th><th>Connection</th><th>Sources</th><th>Collector</th></tr></thead><tbody>${rows}</tbody></table>
    <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
      <button class="sm ghost" data-action="dashGotoIntegrations">Manage integrations</button>
      ${hasTelegram ? '<button class="sm ghost" data-action="dashGotoTelegramSources">Manage Telegram sources</button>' : ""}
    </div>`;
}

// ---------- Intelligence Workspace (provider-neutral collection operations) ----------
let INTEL_OVERVIEW = null;
let INTEL_ROWS = [];
let INTEL_HAS_MORE = false;
let INTEL_NEXT_BEFORE = null;
let INTEL_METRIC_SELECTED = "events_24h";
let INTEL_METRIC_FILTER = null;
const INTEL_PAGE_SIZE = 25;

function _intelStateBadge(state) {
  const value = String(state || "received");
  const colors = {
    analyzed: "#2e7d32", normalized: "#1565c0", analyzing: "#1565c0",
    received: "#555", control: "#6a1b9a", rejected: "#b71c1c",
    dead_letter: "#b71c1c", failed: "#b8860b",
  };
  return _pill(value.replaceAll("_", " "), colors[value] || "#555", "#fff");
}

function _intelDecisionBadge(analysis) {
  analysis = analysis || {};
  if (!analysis.decision) return "";
  const score = Number(analysis.score || 0);
  const color = score >= 80 ? "#c0392b" : score >= 60 ? "#d9772e" : score >= 40 ? "#b8860b" : "#555";
  return _pill(`${String(analysis.decision).replaceAll("_", " ")} · ${score}`, color, "#fff", "Explainable analysis decision and confidence score");
}

function _intelFactors(analysis) {
  return (analysis.factors || []).filter(item => item && item.matched).map(item => {
    const sign = Number(item.weight || 0) >= 0 ? "+" : "";
    return `<li><b>${esc(_words(item.code))}</b> <span class="muted">(${sign}${esc(item.weight)})</span>${item.detail ? ` — ${esc(item.detail)}` : ""}</li>`;
  }).join("");
}

function _intelSignals(analysis) {
  return [["target", "matched_target_terms"], ["threat", "matched_threat_terms"],
    ["intent", "matched_intent_terms"], ["email domain", "matched_email_domains"]]
    .filter(([, key]) => (analysis[key] || []).length)
    .map(([label, key]) => `${label}: ${analysis[key].join(", ")}`).join(" · ");
}

function _words(value) { return String(value || "").replaceAll("_", " "); }

// Exposure finding opened by the automated analysis of a collected message.
function intelFindingDetail(d) {
  const cell = (label, value) => value ? `<div style="min-width:150px">
      <div class="muted" style="font-size:11px">${esc(label)}</div><div>${esc(value)}</div></div>` : "";
  const provider = _words(d.provider);
  const factors = _intelFactors(d), signals = _intelSignals(d);
  const events = (d.event_ids || []).map(id => `#${id}`).join(", ");
  const technical = [["analysis version", d.analysis_version], ["target reference", d.target_ref],
    ["correlation", _words(d.correlation_family)], ["earlier decisions", (d.decisions || []).map(_words).join(", ")],
    ["events", events], ["context events", d.context_event_count]]
    .filter(([, value]) => value).map(([label, value]) => `${label}: ${value}`).join(" · ");
  return `<div style="display:flex;flex-wrap:wrap;gap:8px 22px;margin-top:4px">
      ${cell("Monitored target", d.target_label)}
      ${cell("Assessment", _words(d.decision))}
      ${cell("Analysis confidence", d.confidence_score == null ? _words(d.confidence) : `${_words(d.confidence)} · ${d.confidence_score}/100`)}
      ${cell("Category", _words(d.threat_category))}
      ${cell("Collected from", provider.charAt(0).toUpperCase() + provider.slice(1))}
      ${cell("Messages", d.event_count)}
      ${cell("Case", d.case_id ? `#${d.case_id}` : "")}
    </div>
    ${signals ? `<div style="margin-top:8px"><span class="muted" style="font-size:11px">Words found</span><div>${esc(signals)}</div></div>` : ""}
    ${d.human_review_required ? '<div class="muted" style="font-size:12px;margin-top:8px">Automated result. Review the messages in the Intelligence Workspace before acting.</div>' : ""}
    ${factors ? `<details style="margin-top:8px"><summary style="cursor:pointer">Why this was detected</summary><ul style="margin:4px 0 0;padding-left:20px">${factors}</ul></details>` : ""}
    ${technical ? `<details style="margin-top:6px"><summary class="muted" style="cursor:pointer;font-size:12px">Technical details</summary><div class="muted" style="font-size:12px;margin-top:4px;overflow-wrap:anywhere">${esc(technical)}</div></details>` : ""}`;
}

function _intelAnalysisPanel(analysis) {
  analysis = analysis || {};
  if (!analysis.decision) return '<p class="muted">This event has not been analyzed yet.</p>';
  const target = analysis.matched_target || {};
  const factors = _intelFactors(analysis);
  const signals = _intelSignals(analysis);
  return `<div class="panel" style="margin-top:10px">
    <div style="display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap">
      <div><span class="muted" style="font-size:11px;text-transform:uppercase">Automated analysis</span><h4 style="margin:3px 0 0">${esc(String(analysis.decision).replaceAll("_", " "))}</h4></div>
      <div style="font-size:26px;font-weight:800">${esc(analysis.score || 0)}<span class="muted" style="font-size:12px"> / 100</span></div>
    </div>
    <div class="muted" style="font-size:12px;margin-top:5px">Confidence: ${esc(analysis.confidence || "—")} · Severity: ${esc(analysis.severity || "—")} · Category: ${esc(analysis.threat_category || "—")}${analysis.correlation_family ? ` · Correlation: ${esc(analysis.correlation_family)}` : ""}</div>
    ${target.label ? `<div style="margin-top:7px"><b>Matched target:</b> ${esc(target.label)}${target.criticality ? ` <span class="muted">(${esc(target.criticality)})</span>` : ""}</div>` : ""}
    ${signals ? `<div class="muted" style="font-size:12px;margin-top:5px">${esc(signals)}</div>` : ""}
    <h4 style="margin:10px 0 4px">Why this was detected</h4>
    ${factors ? `<ul style="margin:4px 0 0;padding-left:20px">${factors}</ul>` : '<p class="muted">No matched scoring factors.</p>'}
    <div class="muted" style="font-size:11px;margin-top:8px">Negation: ${analysis.negation ? "yes" : "no"} · Authorized context: ${analysis.authorized_context ? "yes" : "no"} · Informational context: ${analysis.informational_context ? "yes" : "no"} · Contextual target: ${analysis.contextual_match ? "yes" : "no"} · Context events: ${esc(analysis.context_event_count || 0)}${analysis.promotion && analysis.promotion.context_linked_event_count ? ` · Prior events linked: ${esc(analysis.promotion.context_linked_event_count)}` : ""}</div>
  </div>`;
}

function _intelContext(context) {
  const ctx = context || {};
  const parts = [];
  if (ctx.update_kind) parts.push(`kind: ${esc(ctx.update_kind)}`);
  if (ctx.chat_type) parts.push(`source: ${esc(ctx.chat_type)}`);
  if (ctx.forwarded) parts.push("forwarded");
  if (ctx.has_attachment) parts.push("attachment");
  if (Number(ctx.entity_count || 0) > 0) parts.push(`entities: ${esc(ctx.entity_count)}`);
  if ((ctx.email_domains || []).length) parts.push(`email domain: ${esc((ctx.email_domains || []).join(", "))}`);
  if (ctx.actor_ref) parts.push(`actor: ${esc(String(ctx.actor_ref).slice(0, 12))}…`);
  return parts.join(" · ");
}

function _intelDistribution(values, emptyText) {
  const entries = Object.entries(values || {}).filter(([, count]) => Number(count || 0) > 0);
  if (!entries.length) return `<p class="muted">${esc(emptyText)}</p>`;
  const max = Math.max(...entries.map(([, count]) => Number(count || 0)), 1);
  return `<div class="distlist">${entries.map(([name, count]) => `<div class="dist-row">
    <span class="dist-label">${esc(name.replaceAll("_", " "))}</span>
    <div class="dist-bar"><i style="width:${Math.max(4, Math.round((Number(count || 0) / max) * 100))}%;background:var(--accent)"></i></div>
    <span class="dist-n">${esc(count)}</span>
  </div>`).join("")}</div>`;
}

function _intelCollectors(rows) {
  if (!rows || !rows.length) return '<p class="muted">No collection worker configured.</p>';
  return `<table><thead><tr><th>Connection</th><th>Provider</th><th>State</th><th>Last success</th><th>Last event</th></tr></thead><tbody>${rows.map(row => `<tr>
    <td><b>${esc(row.name)}</b></td><td>${esc(row.provider)}</td><td>${_dashCollectorPill(row.state)}</td>
    <td class="muted">${_tgWhen(row.last_success_at)}</td><td class="muted">${_tgWhen(row.last_event_at)}</td>
  </tr>`).join("")}</tbody></table>`;
}

function _intelSources(rows) {
  if (!rows || !rows.length) return '<p class="muted">No authorized intelligence source configured.</p>';
  return `<div class="intel-source-list">${rows.map(row => `<div class="intel-source">
    <div style="display:flex;justify-content:space-between;gap:8px"><b>${esc(row.name)}</b><span>${row.enabled ? _pill("active", "#2e7d32", "#fff") : _pill("paused", "#b8860b", "#fff")}</span></div>
    <div class="muted" style="font-size:12px;margin-top:3px">${esc(row.provider)} · ${esc(row.kind)} · ${esc(row.event_count)} events</div>
    <div class="muted" style="font-size:11px;margin-top:2px">Last event: ${_tgWhen(row.last_event_at)}</div>
  </div>`).join("")}</div>`;
}

function _intelMetricCard(value, label, metric, alert = false) {
  const active = INTEL_METRIC_SELECTED === metric;
  return `<button type="button" class="card intel-metric-card ${alert ? "alert" : ""} ${active ? "active" : ""}"
    data-action="intelligenceMetric" data-metric="${esc(metric)}" aria-pressed="${active ? "true" : "false"}">
    <span class="n">${esc(value)}</span><span class="l">${esc(label)}</span><span class="intel-card-hint">View summary</span>
  </button>`;
}

function _intelSummaryList(items, emptyText) {
  if (!items || !items.length) return `<p class="muted" style="margin:0">${esc(emptyText)}</p>`;
  return `<div class="intel-summary-list">${items.map(item => `<div><b>${esc(item.title)}</b><span class="muted">${esc(item.detail || "")}</span></div>`).join("")}</div>`;
}

function renderIntelligenceMetricSummary(o, metric) {
  const s = o.summary || {};
  const states = o.states || {};
  const cards = {
    events_24h: {
      title: "Events collected in the last 24 hours",
      value: s.events_24h || 0,
      description: "Redacted intelligence events received across all authorized providers and sources during the rolling 24-hour window.",
      detail: `${Number(s.events_24h || 0)} of ${Number(s.events_total || 0)} total retained events`,
      action: '<button class="sm" data-action="intelligenceMetricFilter" data-metric="events_24h">Show these events in the feed</button>',
    },
    events_7d: {
      title: "Events collected in the last 7 days",
      value: s.events_7d || 0,
      description: "Rolling seven-day collection volume for rapid trend review without exposing raw provider payloads.",
      detail: `${Number(s.events_7d || 0)} of ${Number(s.events_total || 0)} total retained events`,
      action: '<button class="sm" data-action="intelligenceMetricFilter" data-metric="events_7d">Show these events in the feed</button>',
    },
    events_total: {
      title: "All retained intelligence events",
      value: s.events_total || 0,
      description: "Tenant-scoped events currently retained in the Intelligence Workspace after deduplication and redaction.",
      detail: `Last event: ${_tgWhen(s.last_event_at)}`,
      action: '<button class="sm" data-action="intelligenceMetricFilter" data-metric="events_total">Show the complete feed</button>',
    },
    pending_analysis: {
      title: "Events pending or requiring analysis attention",
      value: s.pending_analysis || 0,
      description: "Events in received, normalized, analyzing or failed states. This metric highlights the operational analysis backlog.",
      detailHtml: _intelSummaryList([
        {title:"Received", detail:String(states.received || 0)},
        {title:"Normalized", detail:String(states.normalized || 0)},
        {title:"Analyzing", detail:String(states.analyzing || 0)},
        {title:"Failed", detail:String(states.failed || 0)},
      ], "No pending analysis states."),
      action: '<button class="sm" data-action="intelligenceMetricFilter" data-metric="pending_analysis">Review pending events</button>',
    },
    sources_active: {
      title: "Active authorized intelligence sources",
      value: s.sources_active || 0,
      description: "Sources currently enabled for authorized inbound collection within this tenant.",
      detailHtml: _intelSummaryList((o.sources || []).filter(row => row.enabled).map(row => ({
        title: row.name,
        detail: `${row.provider} · ${row.kind} · ${row.event_count || 0} events`,
      })), "No active sources configured."),
      action: '<button class="sm ghost" data-action="dashGotoTelegramSources">Manage sources</button>',
    },
    connections_enabled: {
      title: "Enabled collection connections",
      value: s.connections_enabled || 0,
      description: "Enabled provider connections and their current worker health state.",
      detailHtml: _intelSummaryList((o.collectors || []).filter(row => row.enabled).map(row => ({
        title: row.name,
        detail: `${row.provider} · ${row.state} · last success ${_tgWhen(row.last_success_at)}`,
      })), "No enabled collector connections."),
      action: '<button class="sm ghost" data-action="dashGotoIntegrations">Manage integrations</button>',
    },
    linked_findings: {
      title: "Events linked to findings",
      value: s.linked_findings || 0,
      description: "Collected events already promoted or associated with a tenant-scoped security finding.",
      detail: Number(s.linked_findings || 0) > 0 ? "Use the filtered feed to inspect the supporting redacted evidence." : "No intelligence event is linked to a finding yet.",
      action: '<button class="sm" data-action="intelligenceMetricFilter" data-metric="linked_findings">Show linked events</button>',
    },
    linked_cases: {
      title: "Events linked to investigation cases",
      value: s.linked_cases || 0,
      description: "Collected events already associated with an investigation case and its audit trail.",
      detail: Number(s.linked_cases || 0) > 0 ? "Use the filtered feed to inspect events connected to active investigations." : "No intelligence event is linked to a case yet.",
      action: '<button class="sm" data-action="intelligenceMetricFilter" data-metric="linked_cases">Show linked events</button>',
    },
  };
  const selectedMetric = cards[metric] ? metric : "events_24h";
  const selected = cards[selectedMetric];
  const feedMetrics = new Set(["events_24h", "events_7d", "events_total", "pending_analysis", "linked_findings", "linked_cases"]);
  const canReadFeed = Boolean(o.license_enabled) && can("analyst");
  const action = feedMetrics.has(selectedMetric) && !canReadFeed
    ? '<span class="muted" style="font-size:12px">Analyst or admin access with an active collection entitlement is required to open the filtered feed.</span>'
    : (selected.action || "");
  return `<div class="panel intel-metric-summary" aria-live="polite">
    <div class="intel-summary-head"><div><span class="muted" style="font-size:11px;text-transform:uppercase;letter-spacing:.05em">Selected metric</span><h3>${esc(selected.title)}</h3></div><div class="intel-summary-value">${esc(selected.value)}</div></div>
    <p class="muted" style="margin:0 0 10px">${esc(selected.description)}</p>
    ${selected.detailHtml || `<p style="margin:0 0 12px">${esc(selected.detail || "")}</p>`}
    <div class="intel-summary-actions">${action}</div>
  </div>`;
}

function intelligenceMetric(metric) {
  INTEL_METRIC_SELECTED = metric || "events_24h";
  document.querySelectorAll(".intel-metric-card").forEach(card => {
    const active = card.dataset.metric === INTEL_METRIC_SELECTED;
    card.classList.toggle("active", active);
    card.setAttribute("aria-pressed", active ? "true" : "false");
  });
  const host = $("#intelligenceMetricSummary");
  if (host && INTEL_OVERVIEW) host.innerHTML = renderIntelligenceMetricSummary(INTEL_OVERVIEW, INTEL_METRIC_SELECTED);
}

function _intelMetricFilterText(metric) {
  return ({
    events_24h: "Last 24 hours",
    events_7d: "Last 7 days",
    pending_analysis: "Pending analysis",
    linked_findings: "Linked to findings",
    linked_cases: "Linked to cases",
    events_total: "All retained events",
  })[metric] || "";
}

function renderIntelligenceMetricFilterStatus() {
  const host = $("#intelMetricFilterStatus");
  if (!host) return;
  const label = _intelMetricFilterText(INTEL_METRIC_FILTER);
  host.classList.toggle("hidden", !label);
  host.innerHTML = label ? `<span>Metric filter: <b>${esc(label)}</b></span><button class="sm ghost" data-action="intelligenceClearMetricFilter">Clear</button>` : "";
}

async function intelligenceMetricFilter(metric) {
  INTEL_METRIC_FILTER = metric === "events_total" ? null : metric;
  for (const id of ["intelProvider", "intelSource", "intelState", "intelLink", "intelQuery"]) {
    const node = $("#" + id); if (node) node.value = "";
  }
  renderIntelligenceMetricFilterStatus();
  await intelligenceLoadEvents(true);
  const feed = $("#intelligenceFeed");
  if (feed) feed.scrollIntoView({behavior:"smooth", block:"start"});
}

async function intelligenceClearMetricFilter() {
  INTEL_METRIC_FILTER = null;
  renderIntelligenceMetricFilterStatus();
  await intelligenceLoadEvents(true);
}

function renderIntelligenceOverview(o) {
  const s = o.summary || {};
  const cards = [
    _intelMetricCard(s.events_24h || 0, "Events (24h)", "events_24h"),
    _intelMetricCard(s.events_7d || 0, "Events (7d)", "events_7d"),
    _intelMetricCard(s.events_total || 0, "Total events", "events_total"),
    _intelMetricCard(s.pending_analysis || 0, "Pending analysis", "pending_analysis", Number(s.pending_analysis || 0) > 0),
    _intelMetricCard(s.sources_active || 0, "Active sources", "sources_active"),
    _intelMetricCard(s.connections_enabled || 0, "Enabled collectors", "connections_enabled"),
    _intelMetricCard(s.linked_findings || 0, "Linked findings", "linked_findings"),
    _intelMetricCard(s.linked_cases || 0, "Linked cases", "linked_cases"),
  ].join("");
  const locked = !o.license_enabled;
  const upgrade = o.upgrade || {};
  const lockPanel = locked ? `<div class="panel" style="border-color:#725d22">
    <b>Enterprise collection is locked</b>
    <p class="muted">The Intelligence catalog is visible, but event access requires an active collection entitlement.</p>
    <span class="muted">${esc(upgrade.message || "Contact the ThreatForge maintainer for Enterprise licensing.")}</span>
  </div>` : "";
  return `${lockPanel}<div class="cards" style="margin-bottom:12px">${cards}</div>
    <div id="intelligenceMetricSummary">${renderIntelligenceMetricSummary(o, INTEL_METRIC_SELECTED)}</div>
    <div class="dashgrid">
      <div class="panel"><h3 style="margin-top:0">Collector health</h3>
        <div style="display:flex;gap:10px;align-items:center;margin-bottom:10px">${_dashCollectorPill(s.collector_state)}<span class="muted">Last event: ${_tgWhen(s.last_event_at)}</span></div>
        ${_intelCollectors(o.collectors)}
      </div>
      <div class="panel"><h3 style="margin-top:0">Authorized sources</h3>${_intelSources(o.sources)}</div>
    </div>
    <div class="dashgrid">
      <div class="panel"><h3 style="margin-top:0">Events by provider</h3>${_intelDistribution(o.providers, "No provider events yet.")}</div>
      <div class="panel"><h3 style="margin-top:0">Processing states</h3>${_intelDistribution(o.states, "No processing states yet.")}</div>
    </div>`;
}

function _intelFilterOptions(values, selected, allLabel) {
  return [`<option value="">${esc(allLabel)}</option>`].concat((values || []).map(value => {
    const item = typeof value === "object" ? value : {value, label:value};
    return `<option value="${esc(item.value)}"${String(item.value) === String(selected || "") ? " selected" : ""}>${esc(item.label)}</option>`;
  })).join("");
}

function intelligenceFilterPanel() {
  const providers = Object.keys((INTEL_OVERVIEW && INTEL_OVERVIEW.providers) || {}).map(value => ({value, label:value}));
  const sources = ((INTEL_OVERVIEW && INTEL_OVERVIEW.sources) || []).map(row => ({value:row.id, label:`${row.name} (${row.provider})`}));
  const states = ["received", "normalized", "analyzing", "analyzed", "failed", "rejected", "dead_letter", "control"];
  return `<div class="panel">
    <div style="display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap">
      <div><h3 style="margin:0">Intelligence Feed</h3><p class="muted" style="margin:4px 0 0">Redacted evidence only. Message content, URLs and markup are rendered as inert text.</p></div>
      <button class="sm ghost" data-action="intelligenceRefresh">Refresh workspace</button>
    </div>
    <div id="intelMetricFilterStatus" class="intel-filter-status hidden"></div>
    <div class="intel-toolbar" style="margin-top:12px">
      <div><label for="intelProvider">Provider</label><select id="intelProvider">${_intelFilterOptions(providers, "", "All providers")}</select></div>
      <div><label for="intelSource">Source</label><select id="intelSource">${_intelFilterOptions(sources, "", "All sources")}</select></div>
      <div><label for="intelState">State</label><select id="intelState">${_intelFilterOptions(states, "", "All states")}</select></div>
      <div><label for="intelLink">Linked</label><select id="intelLink"><option value="">Any linkage</option><option value="finding">Has finding</option><option value="case">Has case</option><option value="none">No finding/case</option></select></div>
      <div style="grid-column:span 2"><label for="intelQuery">Search redacted text</label><input id="intelQuery" maxlength="200" placeholder="Keyword or phrase"></div>
      <div style="display:flex;gap:7px"><button class="sm" data-action="intelligenceApplyFilters">Apply</button><button class="sm ghost" data-action="intelligenceResetFilters">Reset</button></div>
    </div>
  </div>`;
}

function renderIntelligenceFeed() {
  const host = $("#intelligenceFeed");
  if (!host) return;
  const rows = INTEL_ROWS.length ? INTEL_ROWS.map(event => {
    const context = _intelContext(event.context);
    const text = event.redacted_text
      ? `<div class="intel-text">${esc(event.redacted_text)}</div>`
      : '<div class="muted" style="margin-top:8px">No textual content.</div>';
    const links = [event.finding_id ? `finding #${esc(event.finding_id)}` : "", event.case_id ? `case #${esc(event.case_id)}` : ""].filter(Boolean).join(" · ");
    return `<div class="intel-event">
      <div class="intel-meta">
        <div><b>${esc(event.source_name)}</b> <span class="muted">${esc(event.provider)} · event #${esc(event.id)}</span></div>
        <span class="muted" style="font-size:12px">${_tgWhen(event.occurred_at || event.created_at)}</span>
      </div>
      <div class="muted" style="font-size:12px;margin-top:4px">${_intelStateBadge(event.state)} ${_intelDecisionBadge(event.analysis)}${context ? ` · ${context}` : ""}${event.text_truncated ? " · truncated" : ""}${links ? ` · ${links}` : ""}</div>
      ${text}
      <div style="margin-top:9px"><button class="sm ghost" data-action="intelligenceEventDetail" data-id="${esc(event.id)}">Open event detail</button></div>
    </div>`;
  }).join("") : '<div class="panel"><p class="muted">No intelligence events match the current filters.</p></div>';
  host.innerHTML = `${rows}${INTEL_HAS_MORE ? '<div style="text-align:center;margin-top:10px"><button class="sm ghost" data-action="intelligenceLoadOlder">Load older events</button></div>' : ""}`;
}

function _intelligenceParams() {
  const params = new URLSearchParams({limit:String(INTEL_PAGE_SIZE)});
  const provider = $("#intelProvider") && $("#intelProvider").value;
  const source = $("#intelSource") && $("#intelSource").value;
  const state = $("#intelState") && $("#intelState").value;
  const query = $("#intelQuery") && $("#intelQuery").value.trim();
  const linked = $("#intelLink") && $("#intelLink").value;
  if (provider) params.set("provider", provider);
  if (source) params.set("source_id", source);
  if (state) params.set("state", state);
  if (query) params.set("query", query);
  if (linked === "finding") params.set("has_finding", "true");
  if (linked === "case") params.set("has_case", "true");
  if (linked === "none") { params.set("has_finding", "false"); params.set("has_case", "false"); }
  if (INTEL_METRIC_FILTER === "events_24h") params.set("occurred_from", new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString());
  if (INTEL_METRIC_FILTER === "events_7d") params.set("occurred_from", new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString());
  if (INTEL_METRIC_FILTER === "pending_analysis") params.set("pending_analysis", "true");
  if (INTEL_METRIC_FILTER === "linked_findings") params.set("has_finding", "true");
  if (INTEL_METRIC_FILTER === "linked_cases") params.set("has_case", "true");
  return params;
}

async function intelligenceLoadEvents(reset) {
  const host = $("#intelligenceFeed");
  if (!host) return;
  if (reset) {
    INTEL_ROWS = [];
    INTEL_HAS_MORE = false;
    INTEL_NEXT_BEFORE = null;
    host.innerHTML = '<div class="panel"><p class="muted">Loading intelligence events…</p></div>';
  }
  renderIntelligenceMetricFilterStatus();
  const params = _intelligenceParams();
  if (!reset && INTEL_NEXT_BEFORE) params.set("before_id", String(INTEL_NEXT_BEFORE));
  try {
    const page = await api("GET", `/intelligence/events?${params.toString()}`);
    const items = page.items || [];
    INTEL_ROWS = reset ? items : INTEL_ROWS.concat(items);
    INTEL_HAS_MORE = Boolean(page.has_more);
    INTEL_NEXT_BEFORE = page.next_before_id || null;
    renderIntelligenceFeed();
  } catch (e) {
    host.innerHTML = `<div class="panel"><p class="muted">${esc(e.message || "Unable to load intelligence events.")}</p></div>`;
  }
}

async function intelligenceEventDetail(id) {
  const host = $("#intelligenceDetail");
  if (!host) return;
  host.innerHTML = '<div class="panel"><p class="muted">Loading event detail…</p></div>';
  try {
    const event = await api("GET", `/intelligence/events/${id}`);
    const context = _intelContext(event.context);
    const text = event.redacted_text
      ? `<div class="intel-text" style="max-height:360px">${esc(event.redacted_text)}</div>`
      : '<p class="muted">No textual content.</p>';
    host.innerHTML = `<div class="panel" style="position:sticky;top:12px">
      <div style="display:flex;justify-content:space-between;gap:8px"><h3 style="margin:0">Event #${esc(event.id)}</h3>${_intelStateBadge(event.state)}</div>
      <div class="muted" style="font-size:12px;margin-top:5px">${esc(event.provider)} · ${esc(event.source_name)} · ${_tgWhen(event.occurred_at || event.created_at)}</div>
      ${context ? `<div class="muted" style="font-size:12px;margin-top:4px">${context}</div>` : ""}
      ${text}
      ${_intelAnalysisPanel(event.analysis)}
      <table style="margin-top:10px"><tbody>
        <tr><th>Redaction profile</th><td>${esc(event.redaction_profile || "default")}</td></tr>
        <tr><th>Content version</th><td>${esc(event.content_version || 1)}</td></tr>
        <tr><th>Analysis attempts</th><td>${esc(event.attempts || 0)}</td></tr>
        <tr><th>Finding</th><td>${event.finding_id ? `#${esc(event.finding_id)}` : "—"}</td></tr>
        <tr><th>Case</th><td>${event.case_id ? `#${esc(event.case_id)}` : "—"}</td></tr>
        <tr><th>Rejection</th><td>${esc(event.rejection_reason || "—")}</td></tr>
      </tbody></table>
      <div style="display:flex;gap:7px;flex-wrap:wrap;margin-top:10px">
        ${event.finding_id ? `<button class="sm ghost" data-action="intelligenceOpenFinding" data-id="${esc(event.finding_id)}">Open finding #${esc(event.finding_id)}</button>` : ""}
        ${event.case_id ? `<button class="sm" data-action="intelligenceOpenCase" data-id="${esc(event.case_id)}">Open case #${esc(event.case_id)}</button>` : ""}
      </div>
      <p class="muted" style="font-size:11px;margin-bottom:0">Raw provider payloads, external identifiers, fingerprints and secrets are never exposed by this view.</p>
    </div>`;
  } catch (e) {
    host.innerHTML = `<div class="panel"><p class="muted">${esc(e.message || "Unable to load event detail.")}</p></div>`;
  }
}

async function intelligenceApplyFilters() {
  INTEL_METRIC_FILTER = null;
  renderIntelligenceMetricFilterStatus();
  await intelligenceLoadEvents(true);
}

async function intelligenceResetFilters() {
  INTEL_METRIC_FILTER = null;
  for (const id of ["intelProvider", "intelSource", "intelState", "intelLink", "intelQuery"]) {
    const node = $("#" + id); if (node) node.value = "";
  }
  renderIntelligenceMetricFilterStatus();
  await intelligenceLoadEvents(true);
}

async function intelligenceRefresh() {
  await viewIntelligence();
  toast("Intelligence workspace refreshed");
}

async function viewIntelligence() {
  INTEL_METRIC_SELECTED = "events_24h";
  INTEL_METRIC_FILTER = null;
  const m = $("#main");
  m.innerHTML = `<div class="intel-hero"><div><h2>Intelligence Workspace</h2><p class="muted" style="margin:0">Unified operational view for authorized inbound intelligence collection, analysis status and investigation linkage.</p></div><button class="sm ghost" data-action="dashGotoIntegrations">Manage integrations and sources</button></div><div id="intelligenceBody">loading…</div>`;
  try {
    INTEL_OVERVIEW = await api("GET", "/intelligence/overview");
  } catch (e) {
    $("#intelligenceBody").textContent = e.message;
    return;
  }
  const canReadEvents = can("analyst") && INTEL_OVERVIEW.license_enabled;
  $("#intelligenceBody").innerHTML = `${renderIntelligenceOverview(INTEL_OVERVIEW)}
    ${canReadEvents ? `<div class="intel-layout"><div>${intelligenceFilterPanel()}<div id="intelligenceFeed"></div></div><div id="intelligenceDetail"><div class="panel"><h3 style="margin-top:0">Event detail</h3><p class="muted">Select an intelligence event to inspect its redacted evidence and investigation linkage.</p></div></div></div>` : `<div class="panel"><h3 style="margin-top:0">Intelligence Feed</h3><p class="muted">${INTEL_OVERVIEW.license_enabled ? "Analyst or admin access is required to read redacted evidence." : "An active Enterprise collection entitlement is required to read events."}</p></div>`}`;
  if (canReadEvents) await intelligenceLoadEvents(true);
}

// ---- IOCs ----
async function viewIocs() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Indicators (IOCs)</h2>`;
  if (can("analyst")) {
    const p = el("div", { class: "panel" });
    p.append(el("div", { class: "row" },
      field("Type", selectEl("iocType", ["cve", "ip", "domain", "url", "hash", "email"])),
      field("Value", inputEl("iocValue", "e.g. CVE-2024-3400 or evil.examplel[.]com")),
      el("button", { onclick: addIoc }, "Add"),
      el("button", { class: "ghost", onclick: syncFeeds }, "Sync feeds (KEV/MITRE)")
    ));
    m.append(p);
  }
  const find = el("div", { class: "row", style: "margin-bottom:10px" },
    field("Search", inputEl("iocSearch", "part of the value")),
    field("Origin", selectKV("iocSource", [["misp", "MISP"]], "Any")),
    el("button", { class: "ghost", onclick: () => loadIocs() }, "Apply"));
  m.append(find, el("div", { class: "panel", id: "iocList" }, "loading…"));
  $("#iocSearch").addEventListener("keydown", (e) => { if (e.key === "Enter") loadIocs(); });
  await loadIocs();
}

async function loadIocs(offset = 0) {
  try {
    const query = new URLSearchParams({ limit: "200", offset: String(offset) });
    if ($("#iocSearch") && $("#iocSearch").value.trim()) query.set("q", $("#iocSearch").value.trim());
    if ($("#iocSource") && $("#iocSource").value) query.set("source", $("#iocSource").value);
    const items = await api("GET", `/observables?${query}`);
    const box = $("#iocList");
    if (!items.length) { box.innerHTML = `<span class="muted">${offset ? "No more indicators." : "No indicators found."}</span>${offset ? " " + actBtn("iocPage", 0, "First page") : ""}`; return; }
    const rows = items.map(o => `
      <tr>
        <td><code>${esc(o.type)}</code></td>
        <td><code>${esc(o.value)}</code></td>
        <td>${scoreBar(o.score)} <span class="muted">${o.score}</span></td>
        <td>${verdictCell(o.verdict)}</td>
        <td>${can("analyst") ? actBtn("enrich", o.id, "Enrich") : ""}
            ${actBtn("iocDetail", o.id, "Details")}</td>
      </tr>`).join("");
    box.innerHTML = `<table><thead><tr><th>Type</th><th>Value</th><th>Score</th><th>Verdict</th><th></th></tr></thead><tbody>${rows}</tbody></table>
      <div class="row" style="margin-top:10px">${offset ? actBtn("iocPage", Math.max(0, offset - 200), "Previous") : ""}${items.length === 200 ? actBtn("iocPage", offset + 200, "Next") : ""}</div><div id="iocDetail"></div>`;
  } catch (e) { $("#iocList").textContent = e.message; }
}

async function addIoc() {
  try {
    await api("POST", "/observables", { type: $("#iocType").value, value: $("#iocValue").value });
    $("#iocValue").value = "";
    toast("IOC adicionado");
    await loadIocs();
  } catch (e) { toast(e.message, true); }
}
async function enrich(id) {
  toast("Enriching...");
  try {
    const o = await api("POST", `/observables/${id}/enrich`);
    if (o && o.enrichment_warnings && o.enrichment_warnings.length) {
      // Friendly, source-level warnings (e.g. an external source unavailable).
      // Never a raw exception/HTTP error — the backend never sends that here.
      toast(o.enrichment_warnings.join(" "), true);
    } else {
      toast("Enriched");
    }
    await loadIocs();
  } catch (e) { toast(e.message, true); }
}
async function iocDetail(id) {
  try {
    const o = await api("GET", `/observables/${id}`);
    const factors = (o.score_factors || []).map(f =>
      `<div class="factor"><b>+${esc(f.points)}</b> ${esc(f.reason)} <span class="muted">(${esc(f.source)})</span></div>`).join("") || '<span class="muted">No scoring factors yet. Enrich the IOC.</span>';
    $("#iocDetail").innerHTML = `<div class="panel" style="margin-top:14px">
      <b>${esc(o.value)}</b> — ${verdictCell(o.verdict)} score ${o.score}/100
      <div style="margin-top:8px">${factors}</div>${iocOrigins(o.sources || [])}</div>`;
    $("#iocDetail").scrollIntoView({ block: "nearest" });
  } catch (e) { toast(e.message, true); }
}
// Origin is evidence for the analyst. It does not add points to the score.
function iocOrigins(sources) {
  if (!sources.length) return "";
  return `<div style="margin-top:12px"><b>Origin</b>${sources.map(s => { const d = s.data || {}; return `<div class="factor">
    <b>${esc(String(s.source).toUpperCase())}</b> ${esc(d.event_title || "")} <span class="muted">${esc(d.organization || "")} · ${esc(d.event_date || "")}
    ${d.type ? `· ${esc(d.type)} ` : ""}${"score" in d ? `· score ${esc(d.score)}` : `· threat level ${esc(d.threat_level || "undefined")}`}${(d.tags || []).length ? ` · ${esc(d.tags.join(", "))}` : ""}</span>
    ${s.withdrawn_at ? `<div class="muted">No longer listed since ${_phWhen(s.withdrawn_at)}</div>` : ""}</div>`; }).join("")}
    <div class="muted" style="font-size:12px;margin-top:6px">Being listed by a source does not set the verdict.</div></div>`;
}
async function syncFeeds() {
  toast("Syncing KEV...");
  try {
    const k = await api("POST", "/sync/kev");
    toast(`KEV: ${k.items} CVEs. Syncing MITRE...`);
    const mi = await api("POST", "/sync/mitre");
    toast(`Feeds OK — KEV ${k.items}, MITRE ${mi.items}`);
  } catch (e) { toast(e.message, true); }
}

// ---- Brands ----
async function viewBrands() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Brand monitoring</h2>`;
  if (can("analyst")) {
    const p = el("div", { class: "panel" });
    p.append(el("div", { class: "row" },
      field("Brand name", inputEl("brName", "e.g. Example Bank")),
      field("Official domains (comma-separated)", inputEl("brDomains", "example-bank.example")),
      el("button", { onclick: addBrand }, "Add brand")));
    const count = el("div", { id: "brCount" });
    p.append(count);
    m.append(p);
    api("GET", "/organization/domains").then(d => {
      if (d.contracted) count.innerHTML = `<div style="margin-top:10px"><b>Monitored domains: ${_domainCount(d.used, d.contracted)}</b></div>${_extraNote(d)}`;
    }).catch(() => {});
  }
  m.append(el("div", { class: "panel", id: "brList" }, "loading…"));
  await loadBrands();
}
let brandMonitor = { licensed: false, intervals: [], monitors: [] };
const MONITOR_ERRORS = {
  dns_unavailable: "DNS did not answer", brand_changed: "the brand was edited during the scan",
  dns_rewrites_answers: "this network's DNS answers for domains that do not exist",
};
const monitorOf = (id) => brandMonitor.monitors.find(m => m.brand_id === id);
const utcShort = (v) => v ? `${esc(v.slice(0, 16).replace("T", " "))} UTC` : "never";
function monitorCell(b) {
  const m = monitorOf(b.id);
  if (b.status === "archived" || !m || !m.enabled) return '<span class="muted">Off</span>';
  if (!brandMonitor.licensed) return '<span class="muted">Stopped: not included in the license</span>';
  const every = `Every ${esc(m.interval_hours)} h`;
  if (m.running) return `${every}<br><span class="muted">Scanning now</span>`;
  if (m.late) return `${every}<br><span style="color:var(--orange)">Overdue. The brand-worker service is not running.</span>`;
  if (m.error_code) return `${every}<br><span style="color:var(--orange)">Last run failed: ${esc(MONITOR_ERRORS[m.error_code] || m.error_code)}. Next try ${utcShort(m.next_run_at)}</span>`;
  const r = m.result || {};
  const opened = r.pages_opened ? `, ${esc(r.pages_opened)} pages opened, ${esc(r.phishing_pages)} phishing` : "";
  const last = m.last_success_at ? `${esc(r.checked)} names checked, ${esc(r.new_findings)} new${opened}, ${esc(r.alerts_sent)} alerts<br>` : "";
  const cert = m.last_success_at && !["ok", "name_too_short"].includes(r.certificates) ? "Certificate search (crt.sh) was not completed in the last run<br>" : "";
  const search = { ok: "", internal_error: "Subdomain search failed in the last run<br>" }[r.subdomain_search || "ok"] ?? "Subdomain search was not completed in the last run<br>";
  const lost = r.abandoned ? `<span style="color:var(--orange)">Abandoned subdomains: ${esc(r.abandoned)}</span><br>` : "";
  return `${every}<br>${lost}<span class="muted">${last}${cert}${search}Next ${utcShort(m.next_run_at)}</span>`;
}
function brandMonitorForm(id) {
  const m = monitorOf(id) || { enabled: false, interval_hours: 12, analyze_pages: true };
  $("#brandEdit").innerHTML = `<div class="panel" style="margin-top:14px;border-left:3px solid var(--accent)">
    <b>Continuous monitoring of brand #${esc(id)}</b>
    ${brandMonitor.licensed || m.enabled ? "" : '<div class="muted" style="margin-top:8px">Requires the Enterprise license with real-time collection. Quick and Deep scan stay available.</div>'}
    <div class="muted" style="margin-top:8px">Looks for new domains that imitate the brand and alerts once for each: when it appears, when its risk increases, or when it returns after a day offline. It also follows the real subdomains, and alerts when a new one appears or one is abandoned.</div>
    <label for="bm_hours">Interval</label>
    <select id="bm_hours">${brandMonitor.intervals.map(h => `<option value="${esc(h)}" ${h === m.interval_hours ? "selected" : ""}>Every ${esc(h)} hours</option>`).join("")}</select>
    <label style="display:flex;gap:8px;align-items:center;margin-top:10px">
      <input type="checkbox" id="bm_pages" ${m.analyze_pages ? "checked" : ""}> Open the page of domains with a risk signal and check for phishing</label>
    <div class="muted" style="font-size:12px">Risk signals are a recent registration, e-mail, a new certificate or a listing in URLhaus. The site can see the address of this server. A phishing page is kept as evidence in a new case.</div>
    <div style="margin-top:12px;display:flex;gap:10px">
      ${brandMonitor.licensed ? `<button data-action="brandMonitorOn" data-id="${esc(id)}">${m.enabled ? "Save and run now" : "Turn on"}</button>` : ""}
      ${m.enabled ? `<button class="ghost" data-action="brandMonitorOff" data-id="${esc(id)}">Turn off</button>` : ""}
      <button class="ghost" data-action="brandCancel" data-id="${esc(id)}">Cancel</button>
    </div><div class="err" id="bm_err"></div></div>`;
}
async function brandMonitorSave(id, enabled) {
  try {
    await api("PUT", `/brands/${id}/monitor`, { enabled, interval_hours: Number($("#bm_hours").value), analyze_pages: $("#bm_pages").checked });
    toast(enabled ? "Monitoring on. The first scan starts in up to a minute." : "Monitoring off");
    await loadBrands();
  } catch (e) { $("#bm_err").textContent = e.message; }
}
async function loadBrands() {
  try {
    const [items, mon] = await Promise.all([api("GET", "/brands"), api("GET", "/brands/monitor")]);
    brandMonitor = mon;
    const box = $("#brList");
    if (!items.length) { box.innerHTML = '<span class="muted">No brands registered.</span>'; return; }
    const rows = items.map(b => `
      <tr>
        <td><b>${esc(b.name)}</b>${b.status === "archived" ? ' <span class="muted">(archived)</span>' : ""}</td>
        <td><code>${esc(b.official_domains)}</code></td>
        <td class="muted">${utcShort(b.last_scan_at)}</td>
        <td>${monitorCell(b)}</td>
        <td>
          ${can("analyst") && b.status !== "archived" ? actBtn("scanFast", b.id, "Quick scan") + " " + actBtn("scanDeep", b.id, "Deep scan") : ""}
          ${actBtn("findings", b.id, "Findings")}
          ${actBtn("subdomains", b.id, "Subdomains")}
          ${can("admin") && b.status !== "archived" ? actBtn("brandMonitor", b.id, "Monitoring") : ""}
          ${can("admin") ? actBtn("editBrand", b.id, "Edit") : ""}
          ${can("admin") ? actBtn(b.status === "archived" ? "brandUnarchive" : "brandArchive", b.id, b.status === "archived" ? "Unarchive" : "Archive") : ""}
          ${can("admin") ? actBtn("brandDelete", b.id, "Delete", "danger") : ""}
        </td>
      </tr>`).join("");
    box.innerHTML = `<table><thead><tr><th>Brand</th><th>Official domains</th><th>Last scan</th><th>Monitoring</th><th></th></tr></thead><tbody>${rows}</tbody></table><div id="brandEdit"></div><div id="findings"></div>`;
  } catch (e) { $("#brList").textContent = e.message; }
}
async function addBrand() {
  try {
    const domains = $("#brDomains").value.split(",").map(s => s.trim()).filter(Boolean);
    await api("POST", "/brands", { name: $("#brName").value, official_domains: domains });
    $("#brName").value = ""; $("#brDomains").value = "";
    toast("Brand registered"); await loadBrands();
  } catch (e) { toast(e.message, true); }
}
async function scan(id, deep) {
  toast(deep ? "Deep scan running (it can take a few minutes)…" : "Quick scan running…");
  try {
    const r = await api("POST", `/brands/${id}/scan?deep=${deep}`);
    toast(`Scan: ${r.checked} names checked, ${r.new_findings} new findings, ${r.alerts_sent} alerts${r.not_checked ? `. ${r.not_checked} names did not fit in the time limit` : ""}${r.pending ? `. ${r.pending} left for the next scan` : ""}${["ok", "name_too_short"].includes(r.certificates) ? "" : ". Certificate search (crt.sh) was not completed"}`);
    await loadBrands(); await findings(id);
  } catch (e) { toast(e.message, true); }
}
// ---- Real subdomains of the brand ----
async function subdomains(id) {
  let d;
  try { d = await api("GET", `/brands/${id}/subdomains`); } catch (e) { toast(e.message, true); return; }
  const state = (s) => s.at_risk ? `<b style="color:var(--orange)">Abandoned</b><br><span class="muted">points to <code>${esc(defang(s.missing))}</code>, which does not exist</span>`
    : s.missing ? `<span class="muted">Points to <code>${esc(s.missing)}</code>, of the same domain, which does not exist</span>`
    : esc({ live: "Online", registered: "No address", absent: "Offline" }[s.state] || "Not checked");
  const rows = d.subdomains.map(s => `<tr>
      <td><code>${esc(s.host)}</code>${s.status === "ignored" ? ' <span class="muted">(ignored)</span>' : ""}</td>
      <td>${state(s)}</td>
      <td class="muted">${s.alias && !s.missing ? `<code>${esc(s.alias)}</code><br>` : ""}${esc(s.ips.slice(0, 3).join(", "))}</td>
      <td class="muted">${utcShort(s.first_seen)}</td>
      <td class="muted">${utcShort(s.checked_at)}</td>
      <td>${can("analyst") ? `<button class="sm ghost" data-action="subdomainIgnore" data-id="${esc(s.id)}" data-bid="${esc(id)}" data-to="${s.status === "ignored" ? "new" : "ignored"}">${s.status === "ignored" ? "Follow again" : "Ignore"}</button>` : ""}</td></tr>`).join("");
  const searched = d.domains.map(x => `<code>${esc(x.domain)}</code>: ${x.searched_at ? `last complete search ${utcShort(x.searched_at)}` : "not searched yet"}`).join("<br>");
  $("#findings").innerHTML = `<div class="panel" style="margin-top:14px"><b>Subdomains: ${esc(d.subdomains.length)}</b>
    <div class="muted" style="margin:8px 0">Found in public certificates, and included in the domain. One that never had a certificate of its own may not appear.<br>${searched}</div>
    ${can("analyst") ? `<button class="sm" data-action="subdomainScan" data-id="${esc(id)}">Search now</button>` : ""}
    ${rows ? `<div style="overflow-x:auto"><table style="margin-top:8px"><thead><tr><th>Subdomain</th><th>State</th><th>Address</th><th>First seen</th><th>Checked</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : ""}</div>`;
}
async function subdomainScan(id, btn) {
  btn.disabled = true; btn.textContent = "Searching… it can take a few minutes";
  try {
    const r = await api("POST", `/brands/${id}/subdomains/scan`);
    toast(`Subdomains: ${r.subdomains}, ${r.new_subdomains} new, ${r.abandoned} abandoned${r.subdomain_search === "ok" ? "" : ". The search was not completed, try again later"}`);
  } catch (e) { toast(e.message, true); }
  await subdomains(id);
}
async function subdomainIgnore(id, btn) {
  try { await api("PATCH", `/surface/assets/${id}`, { status: btn.dataset.to }); await subdomains(Number(btn.dataset.bid)); }
  catch (e) { toast(e.message, true); }
}
function findingState(f) {
  const ev = f.evidence || {};
  if (ev.resolves) return ev.parked ? "Online, parked" : "Online";
  return ev.registered ? "No address" : "Offline";
}
function findingPage(f, brandId) {
  const page = (f.evidence || {}).page, live = (f.evidence || {}).resolves;
  const pill = !page ? '<span class="muted">Not opened</span>' : page.verdict === "not_opened"
    ? '<span class="muted">Address not allowed</span>' : _phPill(_PH_VERDICT, page.verdict);
  const link = page && page.analysis_id ? actBtn("findingAnalysis", page.analysis_id, "Details") : "";
  const open = live && can("analyst") ? `<button class="sm ghost" data-action="findingOpenPage" data-id="${esc(f.id)}" data-bid="${esc(brandId)}"
    title="The site can see the address of this server">${page ? "Check again" : "Check page"}</button>` : "";
  return `${pill} ${link} ${open}`;
}
async function findingOpenPage(id, btn) {
  btn.disabled = true; btn.textContent = "Opening…";
  try {
    const f = await api("POST", `/brands/findings/${id}/page`);
    const page = f.evidence.page;
    toast(`Page: ${page.verdict === "not_opened" ? "address not allowed" : (_PH_VERDICT[page.verdict] || [page.verdict])[0]}`);
    await findings(Number(btn.dataset.bid));
  } catch (e) { toast(e.message, true); btn.disabled = false; btn.textContent = "Check page"; }
}
async function findings(id) {
  try {
    const items = await api("GET", `/brands/${id}/findings?min_score=20`);
    const box = $("#findings");
    if (!items.length) { box.innerHTML = '<div class="panel" style="margin-top:14px"><span class="muted">No findings with score 20 or higher.</span></div>'; return; }
    const rows = items.map(f => `
      <tr>
        <td><code>${esc(defang(f.domain))}</code></td>
        <td>${scoreBar(f.score)} <span class="muted">${f.score}</span></td>
        <td>${verdictCell(f.verdict)}</td>
        <td class="muted">${findingState(f)}</td>
        <td>${findingPage(f, id)}</td>
        <td class="muted">${esc(f.similarity)}%</td>
        <td><code>${esc(f.source)}</code></td>
        <td class="muted">${esc(f.status)}</td>
        <td>${can("analyst") ? `<button class="sm ghost" data-action="openCase" data-id="${f.id}" data-bid="${id}">Open case</button>` : ""}</td>
      </tr>`).join("");
    box.innerHTML = `<div class="panel" style="margin-top:14px">
      <b>Findings by score</b>
      <table style="margin-top:8px"><thead><tr><th>Domain</th><th>Score</th><th>Verdict</th><th>State</th><th>Page</th><th>Sim.</th><th>Source</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
  } catch (e) { toast(e.message, true); }
}

async function editBrand(id) {
  try {
    const b = await api("GET", `/brands/${id}`);
    const doms = (b.official_domains || "").split(",").map(s => s.trim()).filter(Boolean).join(", ");
    $("#brandEdit").innerHTML = `<div class="panel" style="margin-top:14px;border-left:3px solid var(--accent)">
      <b>Edit brand #${esc(b.id)}</b>
      <label>Name</label><input id="eb_name" style="width:100%">
      <label>Official domains (comma-separated)</label><input id="eb_domains" style="width:100%">
      <label style="display:flex;gap:8px;align-items:center;margin-top:10px">
        <input type="checkbox" id="eb_clear"> Clear existing findings (reprocess after scope change)</label>
      <div style="margin-top:12px;display:flex;gap:10px">
        <button data-action="brandSave" data-id="${esc(b.id)}">Save</button>
        <button class="ghost" data-action="brandCancel" data-id="${esc(b.id)}">Cancel</button>
      </div>
      <div class="err" id="eb_err"></div></div>`;
    $("#eb_name").value = b.name || "";
    $("#eb_domains").value = doms;
  } catch (e) { toast(e.message, true); }
}
async function saveBrand(id) {
  const name = $("#eb_name").value.trim();
  const domains = $("#eb_domains").value.split(",").map(s => s.trim()).filter(Boolean);
  const clear = $("#eb_clear").checked;
  if (!domains.length) { $("#eb_err").textContent = "Provide at least one official domain."; return; }
  try {
    await api("PATCH", `/brands/${id}?clear_findings=${clear}`, { name, official_domains: domains });
    toast("Brand updated");
    $("#brandEdit").innerHTML = "";
    await loadBrands();
  } catch (e) { $("#eb_err").textContent = e.message; }
}
function cancelBrandEdit() { $("#brandEdit").innerHTML = ""; }

async function archiveBrand(id, archive) {
  try {
    await api("POST", `/brands/${id}/${archive ? "archive" : "unarchive"}`);
    toast(archive ? "Brand archived" : "Brand unarchived");
    await loadBrands();
  } catch (e) { toast(e.message, true); }
}
async function deleteBrand(id) {
  let b;
  try { b = await api("GET", `/brands/${id}`); } catch (e) { toast(e.message, true); return; }
  const typed = prompt(`Type the brand name to confirm permanent deletion:\n\n${b.name}`);
  if (typed === null) return;
  if (typed !== b.name) { toast("Name does not match — deletion cancelled.", true); return; }
  const q = `confirm_name=${encodeURIComponent(b.name)}`;
  try {
    await api("DELETE", `/brands/${id}?${q}`);
  } catch (e) {
    if (/findings/i.test(e.message)) {
      if (!confirm(`${e.message}\n\nDelete the brand AND its findings?`)) return;
      try { await api("DELETE", `/brands/${id}?${q}&force=true`); }
      catch (e2) { toast(e2.message, true); return; }
    } else { toast(e.message, true); return; }
  }
  toast("Brand deleted");
  await loadBrands();
}

// ---- Users ----

// ---- Investigation Cases ----
// ---- Phishing analysis & takedown ----
const _PH_VERDICT = {
  phishing_likely: ["Phishing likely", "#c0392b"], suspicious: ["Suspicious", "#d9772e"],
  inconclusive: ["Inconclusive", "#555"], low: ["Low", "#2e7d32"],
  official: ["Official site", "#2f6fab"], unavailable: ["Unavailable", "#555"],
};
const _TD_STATUS = {
  draft: ["Draft", "#555"], notified: ["Notified", "#b8860b"], removed: ["Removed", "#2e7d32"],
  reappeared: ["Back online", "#c0392b"], closed: ["Closed", "#2f6fab"], cancelled: ["Cancelled", "#555"],
};
function _phPill(map, key) {
  const [label, color] = map[key] || [key, "#555"];
  return _pill(label, color, "#fff");
}
function _phWhen(v) { return v ? `${esc(String(v).slice(0, 16).replace("T", " "))} UTC` : "—"; }

async function viewPhishing() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Phishing analysis and takedown</h2>`;
  let brands = [];
  try { brands = (await api("GET", "/brands")).filter(b => b.status !== "archived"); }
  catch (e) { toast(e.message, true); }
  if (can("analyst")) {
    const p = el("div", { class: "panel" });
    if (!brands.length) {
      p.append(el("span", { class: "muted" }, "Add a brand first. Pages are compared with its official site."));
    } else {
      p.innerHTML = `<div class="row">
        <div style="flex:1;min-width:260px"><label for="phUrl">Suspicious URL</label>
          <input id="phUrl" style="width:100%" placeholder="hxxps://example[.]com/login"></div>
        <div><label for="phBrand">Brand</label><select id="phBrand">${brands.map(b =>
          `<option value="${esc(b.id)}">${esc(b.name)}</option>`).join("")}</select></div>
        <button data-action="phishAnalyze" id="phGo">Analyze</button></div>
        <label style="display:flex;gap:8px;align-items:center;margin-top:10px">
          <input type="checkbox" id="phCase"> Open a case and keep the page HTML as evidence</label>
        <div class="muted" style="font-size:12px;margin-top:8px">The server requests this page once, plus its icon and
          your official site for comparison. The page's host will see the server's IP address.</div>`;
    }
    m.append(p);
  }
  m.append(el("div", { id: "phDetail" }));
  m.append(el("div", { class: "panel", id: "tdList" }, "loading…"));
  m.append(el("div", { class: "panel", id: "phList" }, "loading…"));
  await phishReload();
}

async function phishReload() {
  try {
    const [tds, rows] = await Promise.all([
      api("GET", "/phishing/takedowns"), api("GET", "/phishing/analyses")]);
    $("#tdList").innerHTML = `<b>Takedowns</b>` + (tds.length ? `<table style="margin-top:8px"><thead><tr>
      <th>Host</th><th>Status</th><th>Notices</th><th>Last check</th><th></th></tr></thead><tbody>${tds.map(t => `<tr>
      <td><code>${esc(defang(t.host))}</code></td><td>${_phPill(_TD_STATUS, t.status)}</td>
      <td>${esc(t.notify_count)}</td><td class="muted">${_phWhen(t.last_checked_at)} ${esc(t.last_outcome)}</td>
      <td>${actBtn("tdDetail", t.id, "Open")}</td></tr>`).join("")}</tbody></table>`
      : '<div class="muted" style="margin-top:8px">No takedowns yet.</div>');
    $("#phList").innerHTML = `<b>Analyses</b>` + (rows.length ? `<table style="margin-top:8px"><thead><tr>
      <th>Host</th><th>Brand</th><th>Score</th><th>Verdict</th><th>Date (UTC)</th><th></th></tr></thead><tbody>${rows.map(a => `<tr>
      <td><code>${esc(defang(a.host))}</code></td><td>${esc(a.brand_name)}</td>
      <td>${scoreBar(a.score)} <span class="muted">${esc(a.score)}</span></td>
      <td>${_phPill(_PH_VERDICT, a.verdict)}</td><td class="muted">${_phWhen(a.created_at)}</td>
      <td>${actBtn("phishDetail", a.id, "Details")}</td></tr>`).join("")}</tbody></table>`
      : '<div class="muted" style="margin-top:8px">No pages analyzed yet.</div>');
  } catch (e) { $("#phList").textContent = e.message; $("#tdList").textContent = ""; }
}

async function phishAnalyze() {
  const btn = $("#phGo");
  btn.disabled = true; btn.textContent = "Analyzing…";
  try {
    const a = await api("POST", "/phishing/analyses", { url: $("#phUrl").value,
      brand_id: Number($("#phBrand").value), open_case: $("#phCase").checked });
    $("#phUrl").value = "";
    phishShow(a);
    await phishReload();
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = "Analyze"; }
}

async function phishDetail(id) {
  try { phishShow(await api("GET", `/phishing/analyses/${id}`)); } catch (e) { toast(e.message, true); }
}

function phishShow(a) {
  const ev = a.evidence || {};
  const factors = (a.factors || []).map(f => `<div class="factor"><b>+${esc(f.points)}</b> ${esc(f.reason)}
    <span class="muted">(${esc(f.source)})</span></div>`).join("") || '<span class="muted">No risk factors found.</span>';
  let note = "";
  if (ev.needs_render) note = "This page has little text and uses scripts, so some content may not have been read. Review it in an isolated browser.";
  else if (a.verdict === "unavailable") note = `The page did not answer normally (${a.error_code || "HTTP " + a.http_status}).`;
  else if (ev.compared_with_official === false && a.verdict !== "official") note = "The official site could not be read, so there was no comparison.";
  const allow = can("analyst") && ["phishing_likely", "suspicious", "inconclusive"].includes(a.verdict);
  $("#phDetail").innerHTML = `<div class="panel">
    <b>${esc(defang(a.final_url || a.url))}</b>
    <div style="margin:8px 0">${_phPill(_PH_VERDICT, a.verdict)} score ${esc(a.score)}/100 · brand ${esc(a.brand_name)}</div>
    ${note ? `<div class="muted" style="margin-bottom:8px">${esc(note)}</div>` : ""}${factors}
    <div class="muted" style="font-size:12px;margin-top:10px">IP ${esc(a.ip || "—")} · HTTP ${esc(a.http_status || "—")}
      · redirects ${esc((ev.redirects || []).length)} · title “${esc(ev.title || "")}”${ev.collected_from ? ` · seen from ${esc(ev.collected_from)}` : ""}<br>
      SHA-256 <code>${esc(a.content_sha256 || "—")}</code></div>
    <div class="row" style="margin-top:12px">
      ${allow ? `<div><label for="tdLang">Notice language</label><select id="tdLang">
        <option value="en">English</option><option value="pt">Português</option></select></div>
        ${actBtn("phishTakedown", a.id, "Prepare takedown", "")}` : ""}
      ${a.case_id ? actBtn("phishOpenCase", a.case_id, `Open case #${a.case_id}`) : ""}</div></div>`;
}

async function phishTakedown(id) {
  toast("Looking up abuse contacts…");
  try {
    const t = await api("POST", `/phishing/analyses/${id}/takedown`, { language: $("#tdLang").value });
    takedownShow(t); await phishReload();
  } catch (e) {
    if (e.detail && e.detail.existing_takedown_id) await takedownDetail(e.detail.existing_takedown_id);
    toast(e.message, true);
  }
}

async function takedownDetail(id) {
  try { takedownShow(await api("GET", `/phishing/takedowns/${id}`)); } catch (e) { toast(e.message, true); }
}

// Offline from one place is not the same as removed.
const _TD_PROOF = { registry: "the registry suspended the domain", dns: "the name no longer exists in public DNS",
  probes: "other countries cannot open it" };
function tdProof(h) {
  const missing = (h.not_checked || []).length ? ` Could not check: ${esc(h.not_checked.join(", "))}.` : "";
  if ((h.elsewhere || []).length) return `Not removed: it still answers in ${esc(h.elsewhere.map(x => x === "dns" ? "public DNS" : x).join(", "))}.${missing}`;
  if ((h.confirmed_by || []).length) return `Confirmed: ${h.confirmed_by.map(x => esc(_TD_PROOF[x] || x)).join("; ")}.${missing}`;
  return `Offline as seen from one place only. The page may be hiding from this server.${missing}`;
}

async function takedownContacts(id) {
  toast("Asking the registries…");
  try { takedownShow(await api("POST", `/phishing/takedowns/${id}/contacts`)); } catch (e) { toast(e.message, true); }
}

function takedownShow(t) {
  const live = ["draft", "notified", "reappeared"].includes(t.status);
  const asked = (t.history || []).filter(h => h.contacts_failed).pop();
  const failed = (asked && asked.contacts_failed) || [];
  const last = (t.history || []).filter(h => h.kind === "check").pop();
  const contacts = (t.contacts || []).map(c => `<code>${esc(c.email)}</code> <span class="muted">(${esc(c.kind)})</span>`).join(" · ")
    || (failed.length ? "" : '<span class="muted">No abuse address is published. Look for a report form at the hosting provider.</span>');
  const history = (t.history || []).slice().reverse().map(h => `<div class="factor">${_phWhen(h.at)} · ${esc(h.kind)}
    ${esc(h.outcome || h.status || "")} ${esc(h.note || h.reason || "")} <span class="muted">${esc(h.actor)}${h.collected_from ? ` · seen from ${esc(h.collected_from)}` : ""}</span>
    ${h.confirmed_by ? `<div class="muted">${tdProof(h)}</div>` : ""}
    ${(h.redirects || []).length ? `<div class="muted">redirects: ${h.redirects.map(r => esc(defang(r.url))).join(" → ")} → ${esc(defang(h.final_url))}</div>` : ""}</div>`).join("");
  $("#phDetail").innerHTML = `<div class="panel"><b>Takedown #${esc(t.id)} — ${esc(defang(t.host))}</b>
    <div style="margin:8px 0">${_phPill(_TD_STATUS, t.status)} ${t.monitor_until ? `<span class="muted">monitored until ${_phWhen(t.monitor_until)}</span>` : ""}</div>
    ${last && ["removed", "closed"].includes(t.status) && last.outcome === "offline" ? `<div class="muted">${tdProof(last)}</div>` : ""}
    <div>Abuse contacts: ${contacts}${failed.length ? ` <span class="err">Could not ask: ${esc(failed.join(", "))}.</span>` : ""}
      ${can("analyst") && !["closed", "cancelled"].includes(t.status) ? actBtn("tdContacts", t.id, "Look up again") : ""}</div>
    <label for="tdSubject">Subject</label><input id="tdSubject" readonly style="width:100%" value="${esc(t.notice_subject).replace(/"/g, "&quot;")}">
    <label for="tdBody">Notice</label><textarea id="tdBody" readonly rows="14" style="width:100%">${esc(t.notice_body)}</textarea>
    <div class="muted" style="font-size:12px;margin-top:6px">ThreatForge does not send this notice. Review it, add your
      contact details, send it, then record it here.</div>
    <div class="row" style="margin-top:12px"><button class="sm" data-action="tdCopy">Copy notice</button>
      ${can("analyst") ? `${live ? actBtn("tdNotified", t.id, t.status === "draft" ? "I sent the notice" : "I sent another notice") : ""}
      ${["notified", "removed", "reappeared"].includes(t.status) ? actBtn("tdRecheck", t.id, "Check now") : ""}
      ${["notified", "removed", "reappeared"].includes(t.status) ? actBtn("tdClose", t.id, "Close") : ""}
      ${live ? actBtn("tdCancel", t.id, "Cancel takedown") : ""}` : ""}</div>
    <div style="margin-top:12px"><b>History</b>${history}</div></div>`;
}

async function takedownCopy() {
  const text = `${$("#tdSubject").value}\n\n${$("#tdBody").value}`;
  try { await navigator.clipboard.writeText(text); toast("Notice copied"); }
  catch (_) { $("#tdBody").select(); toast("Press Ctrl+C to copy the selected text", true); }
}
async function takedownStatus(id, status) {
  try { takedownShow(await api("PATCH", `/phishing/takedowns/${id}`, { status })); await phishReload(); }
  catch (e) { toast(e.message, true); }
}
async function takedownRecheck(id) {
  toast("Checking the page…");
  try {
    const t = await api("POST", `/phishing/takedowns/${id}/recheck`);
    takedownShow(t); toast(`Result: ${t.check.outcome}`); await phishReload();
  } catch (e) { toast(e.message, true); }
}

const CASE_STATUSES = ["open", "triage", "investigating", "contained", "closed", "false_positive"];
const CASE_ACTIVE = ["open", "triage", "investigating", "contained"];
const SEV_COLOR = { critico: "var(--red)", alto: "var(--orange)", medio: "var(--yellow)", baixo: "var(--gray)" };
const SEV_LABEL = { critico: "critical", alto: "high", medio: "medium", baixo: "low" };

function severityLabel(value) {
  return SEV_LABEL[value] || value || "";
}

function caseIntelligenceSource(value) {
  return String(value || "").replaceAll("_", " ").replace(/\b\w/g, c => c.toUpperCase());
}

function caseIntelligenceCell(summary) {
  if (!summary) return '<span class="muted">—</span>';
  const finding = summary.finding_id ? `finding #${esc(summary.finding_id)}` : "finding —";
  const when = summary.last_activity_at
    ? esc(String(summary.last_activity_at).slice(0, 16).replace("T", " "))
    : "—";
  return `<div><b>${esc(caseIntelligenceSource(summary.source || "intelligence"))}</b></div>
    <div class="muted" style="font-size:11px">${finding} · ${esc(summary.correlated_event_count || 0)} correlated event${Number(summary.correlated_event_count || 0) === 1 ? "" : "s"}</div>
    <div class="muted" style="font-size:11px">last activity ${when}</div>`;
}

function caseIntelligencePanel(summary) {
  if (!summary) return "";
  const eventIds = Array.isArray(summary.event_ids) && summary.event_ids.length
    ? summary.event_ids.map(id => `#${esc(id)}`).join(", ")
    : "—";
  const first = summary.first_event_at
    ? esc(String(summary.first_event_at).slice(0, 19).replace("T", " "))
    : "—";
  const last = summary.last_activity_at
    ? esc(String(summary.last_activity_at).slice(0, 19).replace("T", " "))
    : "—";
  return `<div style="margin-top:10px;background:var(--panel2);border:1px solid var(--line);border-radius:7px;padding:10px">
    <b>Intelligence correlation</b>
    <div class="srow2" style="margin-top:8px">
      <div><span class="muted" style="font-size:11px">Source</span><div>${esc(caseIntelligenceSource(summary.source || "intelligence"))}</div></div>
      <div><span class="muted" style="font-size:11px">Finding</span><div>${summary.finding_id ? `#${esc(summary.finding_id)}` : "—"}</div></div>
      <div><span class="muted" style="font-size:11px">Correlated events</span><div>${esc(summary.correlated_event_count || 0)}</div></div>
      <div><span class="muted" style="font-size:11px">Human review</span><div>${summary.human_review_required ? "required" : "not required"}</div></div>
      <div><span class="muted" style="font-size:11px">Decision</span><div>${esc(summary.decision || "—")}${summary.confidence_score !== null && summary.confidence_score !== undefined ? ` · ${esc(summary.confidence_score)}/100` : ""}</div></div>
      <div><span class="muted" style="font-size:11px">Correlation family</span><div>${esc(summary.correlation_family || "—")}</div></div>
      <div><span class="muted" style="font-size:11px">First event</span><div>${first}</div></div>
      <div><span class="muted" style="font-size:11px">Last activity</span><div>${last}</div></div>
    </div>
    <div class="muted" style="font-size:11px;margin-top:8px">Safe event references: ${eventIds}. Message content and provider identities are not exposed here.</div>
  </div>`;
}

function selectHtml(id, opts, current, disabled) {
  const o = opts.map((opt) => {
    const value = Array.isArray(opt) ? opt[0] : opt;
    const label = Array.isArray(opt) ? opt[1] : (opt || "(any)");
    return `<option value="${esc(value)}" ${String(value) === String(current || "") ? "selected" : ""}>${esc(label)}</option>`;
  }).join("");
  return `<select id="${esc(id)}" style="width:100%" ${disabled ? "disabled" : ""}>${o}</select>`;
}
function selectKV(id, pairs, anyLabel) {
  const sel = el("select", { id });
  if (anyLabel !== undefined) sel.append(el("option", { value: "" }, anyLabel));
  pairs.forEach(([v, label]) => sel.append(el("option", { value: String(v) }, label)));
  return sel;
}

async function viewCases() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Investigation cases</h2>`;
  let brands = [], users = [];
  try { brands = await api("GET", "/brands"); } catch {}
  if (can("admin")) { try { users = await api("GET", "/users"); } catch {} }
  const brandPairs = brands.map(b => [b.id, b.name]);
  const userPairs = users.map(u => [u.id, u.email]);

  if (can("analyst")) {
    const p = el("div", { class: "panel" });
    const grid = el("div", { class: "srow2" });
    grid.append(field("Title", inputEl("cs_title", "Investigation title")));
    grid.append(field("Severity", selectEl("cs_sev", [["baixo", "low"], ["medio", "medium"], ["alto", "high"], ["critico", "critical"]])));
    grid.append(field("Brand (optional)", selectKV("cs_brand", brandPairs, "(none)")));
    if (can("admin")) grid.append(field("Assignee (optional)", selectKV("cs_assignee", userPairs, "(unassigned)")));
    p.append(grid);
    p.append(field("Description", inputEl("cs_desc", "")));
    p.append(el("div", { style: "margin-top:10px" }, el("button", { onclick: createCaseManual }, "Create case")));
    m.append(p);
  }

  const fp = el("div", { class: "panel" });
  const frow = el("div", { class: "row" });
  frow.append(field("Status", selectEl("cs_fstatus", ["", ...CASE_STATUSES])));
  frow.append(field("Severity", selectEl("cs_fsev", [["", ""], ["baixo", "low"], ["medio", "medium"], ["alto", "high"], ["critico", "critical"]])));
  frow.append(field("Brand", selectKV("cs_fbrand", brandPairs, "(any brand)")));
  if (can("admin")) frow.append(field("Assignee", selectKV("cs_fassignee", userPairs, "(any assignee)")));
  else frow.append(field("Assignee id", inputEl("cs_fassignee_num", "")));
  frow.append(field("Search title", inputEl("cs_q", "")));
  frow.append(el("button", { class: "ghost", onclick: loadCases }, "Filter"));
  fp.append(frow);
  m.append(fp);
  m.append(el("div", { class: "panel", id: "caseList" }, "loading…"));
  m.append(el("div", { id: "caseDetail" }));
  await loadCases();
}

async function loadCases() {
  const qp = new URLSearchParams();
  const v = (id) => { const e = $("#" + id); return e ? e.value : ""; };
  if (v("cs_fstatus")) qp.set("status", v("cs_fstatus"));
  if (v("cs_fsev")) qp.set("severity", v("cs_fsev"));
  if (v("cs_fbrand")) qp.set("brand_id", v("cs_fbrand"));
  const asg = v("cs_fassignee") || v("cs_fassignee_num");
  if (asg) qp.set("assignee_user_id", asg);
  const q = (v("cs_q") || "").trim(); if (q) qp.set("q", q);
  try {
    const items = await api("GET", `/cases?${qp.toString()}`);
    const box = $("#caseList");
    if (!items.length) { box.innerHTML = '<span class="muted">No cases.</span>'; return; }
    const rows = items.map(c => `
      <tr>
        <td>#${esc(c.id)}</td>
        <td><b>${esc(c.title)}</b></td>
        <td><span style="color:${SEV_COLOR[c.severity] || "var(--muted)"}">${esc(severityLabel(c.severity))}</span></td>
        <td class="muted">${esc(c.status)}</td>
        <td class="muted">${c.brand_id ?? "—"}</td>
        <td class="muted">${c.assignee_user_id ?? "—"}</td>
        <td>${caseIntelligenceCell(c.intelligence)}</td>
        <td class="muted">${esc((c.created_at || "").slice(0, 16).replace("T", " "))}</td>
        <td>${actBtn("caseView", c.id, "View")}</td>
      </tr>`).join("");
    box.innerHTML = `<table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Brand</th><th>Assignee</th><th>Intelligence</th><th>Created</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (e) { $("#caseList").textContent = e.message; }
}

async function createCaseManual() {
  const title = $("#cs_title").value.trim();
  if (!title) { toast("Title is required", true); return; }
  const body = { title, severity: $("#cs_sev").value };
  const desc = $("#cs_desc").value.trim(); if (desc) body.description = desc;
  const brand = $("#cs_brand") && $("#cs_brand").value; if (brand) body.brand_id = Number(brand);
  const asg = $("#cs_assignee") && $("#cs_assignee").value; if (asg) body.assignee_user_id = Number(asg);
  try {
    await api("POST", "/cases", body);
    $("#cs_title").value = ""; $("#cs_desc").value = "";
    toast("Case created");
    await loadCases();
  } catch (e) { toast(e.message, true); }
}

async function openCaseFromFinding(brandId, findingId) {
  try {
    const c = await api("POST", `/brands/${brandId}/findings/${findingId}/case`);
    toast(`Case #${c.id} opened`);
    navigate("cases");
  } catch (e) {
    const ex = e.detail && e.detail.existing_case_id;
    if (ex) {
      if (confirm(`An active investigation already exists for this finding (case #${ex}). Open it?`)) {
        navigate("cases");
        setTimeout(() => caseDetail(ex), 50);
      }
    } else { toast(e.message, true); }
  }
}

async function caseDetail(id) {
  let c;
  try { c = await api("GET", `/cases/${id}`); } catch (e) { toast(e.message, true); return; }
  const capabilities = await licenseCapabilities();
  const pdfEnabled = capabilityEnabled(capabilities, "export.pdf");
  const pdfLabel = pdfEnabled ? "Export PDF" : "Export PDF 🔒";
  const pdfTitle = pdfEnabled ? "Licensed PDF export" : "ThreatForge Enterprise feature";
  const admin = can("admin");
  const editable = can("analyst");
  const terminal = !CASE_ACTIVE.includes(c.status);

  // status: admin vê todos; analyst ativo vê ativos; analyst terminal -> read-only
  let statusOpts, statusDisabled;
  if (admin) { statusOpts = CASE_STATUSES; statusDisabled = false; }
  else if (!terminal) { statusOpts = CASE_ACTIVE; statusDisabled = !editable; }
  else { statusOpts = [c.status]; statusDisabled = true; }

  let assigneeControl = "";
  if (admin) {
    let users = [];
    try { users = await api("GET", "/users"); } catch {}
    const opts = ['<option value="">(unassigned)</option>'].concat(
      users.map(u => `<option value="${u.id}" ${c.assignee_user_id === u.id ? "selected" : ""}>${esc(u.email)}</option>`)).join("");
    assigneeControl = `<label>Assignee</label><select id="cd_assignee" style="width:100%">${opts}</select>`;
  }

  // botões explícitos de ciclo de vida (admin)
  let lifecycle = "";
  if (admin) {
    if (terminal) {
      lifecycle = `<button class="ghost" data-action="caseReopen" data-id="${esc(c.id)}">Reopen</button>`;
    } else {
      lifecycle = `<button class="ghost" data-action="caseClose" data-id="${esc(c.id)}">Close</button>
                   <button class="ghost" data-action="caseFP" data-id="${esc(c.id)}">Mark false positive</button>`;
    }
  }

  const snap = c.finding_snapshot
    ? `<div class="muted" style="margin-top:8px">Finding snapshot: <code>${esc(defang(c.finding_snapshot.domain || ""))}</code> · score ${esc(c.finding_snapshot.score)} · ${esc(c.finding_snapshot.verdict)} ${c.finding_id == null ? "· <i>(finding removido — contexto preservado)</i>" : ""}</div>`
    : "";

  $("#caseDetail").innerHTML = `<div class="panel" style="margin-top:14px;border-left:3px solid var(--accent)">
    <b>Case #${esc(c.id)}</b> <span class="muted">created ${esc((c.created_at || "").slice(0, 16).replace("T", " "))}${c.closed_at ? " · closed " + esc(c.closed_at.slice(0, 16).replace("T", " ")) : ""} · current status: <b>${esc(c.status)}</b></span>
    ${snap}
    ${caseIntelligencePanel(c.intelligence)}
    <label>Title</label><input id="cd_title" style="width:100%" ${editable ? "" : "disabled"}>
    <label>Description</label><textarea id="cd_desc" style="width:100%;min-height:70px" ${editable ? "" : "disabled"}></textarea>
    <div class="srow2">
      <div><label>Severity</label>${selectHtml("cd_sev", [["baixo", "low"], ["medio", "medium"], ["alto", "high"], ["critico", "critical"]], c.severity, !editable)}</div>
      <div><label>Status</label>${selectHtml("cd_status", statusOpts, c.status, statusDisabled)}</div>
    </div>
    ${assigneeControl}
    <div style="margin-top:12px;display:flex;gap:10px;flex-wrap:wrap">
      ${editable ? `<button data-action="caseSave" data-id="${esc(c.id)}">Save</button>` : '<span class="muted">Read-only.</span>'}
      ${lifecycle}
      <button class="ghost" data-action="caseExportMd" data-id="${esc(c.id)}">Export Markdown</button>
      <button class="ghost" data-action="caseExportStix" data-id="${esc(c.id)}" title="STIX 2.1 bundle">Export STIX</button>
      <button class="ghost" data-action="caseExportPdf" data-id="${esc(c.id)}" title="${esc(pdfTitle)}">${esc(pdfLabel)}</button>
    </div>
    <div class="err" id="cd_err"></div></div>
    <div id="caseNotes"></div>
    <div id="caseEvidence"></div>`;
  $("#cd_title").value = c.title || "";
  $("#cd_desc").value = c.description || "";
  loadNotes(c.id);
  loadEvidence(c.id);
}

async function saveCaseDetail(id) {
  const body = {
    title: $("#cd_title").value.trim(),
    description: $("#cd_desc").value,
    severity: $("#cd_sev").value,
  };
  const stEl = $("#cd_status");
  if (stEl && !stEl.disabled) body.status = stEl.value;
  const asg = $("#cd_assignee");
  if (asg) body.assignee_user_id = asg.value ? Number(asg.value) : null;
  try {
    await api("PATCH", `/cases/${id}`, body);
    toast("Case updated");
    await loadCases();
    await caseDetail(id);
  } catch (e) { $("#cd_err").textContent = e.message; }
}

async function loadNotes(id) {
  const box = $("#caseNotes");
  if (!box) return;
  let notes = [];
  try { notes = await api("GET", `/cases/${id}/notes`); }
  catch (e) { box.innerHTML = `<div class="panel" style="margin-top:14px"><span class="muted">Notes unavailable: ${esc(e.message)}</span></div>`; return; }
  const items = notes.length ? notes.map(n => `
    <div style="background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:8px 10px">
      <div class="muted" style="font-size:12px">user #${esc(n.author_user_id ?? "—")} · ${esc((n.created_at || "").slice(0, 16).replace("T", " "))}${n.is_internal ? " · internal" : ""}</div>
      <div style="white-space:pre-wrap">${esc(n.body)}</div>
    </div>`).join("") : '<span class="muted">No notes yet.</span>';
  const adder = can("analyst") ? `
    <div style="margin-top:10px">
      <textarea id="note_body" style="width:100%;min-height:60px" placeholder="Add an internal note…"></textarea>
      <div style="margin-top:8px"><button data-action="noteAdd" data-id="${esc(id)}">Add note</button></div>
      <div class="err" id="note_err"></div>
    </div>` : "";
  box.innerHTML = `<div class="panel" style="margin-top:14px"><b>Notes</b>
    <div style="margin-top:8px;display:flex;flex-direction:column;gap:8px">${items}</div>${adder}</div>`;
}

async function addNote(id) {
  const t = $("#note_body");
  const body = t ? t.value.trim() : "";
  if (!body) { const e = $("#note_err"); if (e) e.textContent = "Note cannot be empty."; return; }
  try {
    await api("POST", `/cases/${id}/notes`, { body });
    toast("Note added");
    await loadNotes(id);
  } catch (e) { const el = $("#note_err"); if (el) el.textContent = e.message; }
}

// ---------- evidence (chain of custody) ----------
const EVIDENCE_ORIGINS = [
  ["manual_upload", "Manual upload"],
  ["authorized_export", "Authorized export"],
  ["whatsapp_intake", "WhatsApp intake"],
  ["telegram_public", "Telegram (public)"],
  ["email", "E-mail"],
  ["other", "Other"],
];

function humanBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  const u = ["KB", "MB", "GB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return n.toFixed(n < 10 ? 1 : 0) + " " + u[i];
}

async function loadEvidence(id) {
  const box = $("#caseEvidence");
  if (!box) return;
  let rows = [];
  try { rows = await api("GET", `/cases/${id}/evidence`); }
  catch (e) { box.innerHTML = `<div class="panel" style="margin-top:14px"><span class="muted">Evidence unavailable: ${esc(e.message)}</span></div>`; return; }
  const items = rows.length ? rows.map(ev => {
    const when = (ev.created_at || "").slice(0, 16).replace("T", " ");
    const dl = ev.stored
      ? `<button class="sm ghost" data-action="evidenceDownload" data-id="${esc(ev.id)}" data-cid="${esc(id)}" data-fn="${esc(ev.filename)}">Download</button>`
      : `<span class="muted" title="metadata-only (binary not retained)">metadata-only</span>`;
    return `<div style="background:var(--panel2);border:1px solid var(--line);border-radius:6px;padding:8px 10px">
      <div style="display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap">
        <b>${esc(ev.filename)}</b> ${dl}
      </div>
      <div class="muted" style="font-size:12px">${esc(ev.mime_type)} · ${esc(humanBytes(ev.size_bytes))} · origin: ${esc(ev.origin)} · user #${esc(ev.uploaded_by_user_id ?? "—")} · ${esc(when)}</div>
      ${ev.description ? `<div style="white-space:pre-wrap;margin-top:4px">${esc(ev.description)}</div>` : ""}
      <div class="muted" style="font-size:11px;font-family:monospace;margin-top:4px;word-break:break-all">sha256: ${esc(ev.sha256)}</div>
    </div>`;
  }).join("") : '<span class="muted">No evidence attached yet.</span>';
  const originOpts = EVIDENCE_ORIGINS.map(o => `<option value="${o[0]}">${esc(o[1])}</option>`).join("");
  const adder = can("analyst") ? `
    <div style="margin-top:10px;border-top:1px solid var(--line);padding-top:10px">
      <input type="file" id="ev_file" style="width:100%">
      <div class="srow2" style="margin-top:8px">
        <div><label>Origin</label><select id="ev_origin" style="width:100%">${originOpts}</select></div>
        <div><label>Description (optional)</label><input id="ev_desc" style="width:100%" placeholder="context/label"></div>
      </div>
      <div style="margin-top:8px"><button data-action="evidenceAdd" data-id="${esc(id)}">Attach evidence</button></div>
      <div class="err" id="ev_err"></div>
    </div>` : "";
  box.innerHTML = `<div class="panel" style="margin-top:14px"><b>Evidence</b>
    <div class="muted" style="font-size:12px">Append-only · SHA-256 computed server-side · chain of custody</div>
    <div style="margin-top:8px;display:flex;flex-direction:column;gap:8px">${items}</div>${adder}</div>`;
}

async function addEvidence(id) {
  const errEl = $("#ev_err");
  if (errEl) errEl.textContent = "";
  const fileEl = $("#ev_file");
  const f = fileEl && fileEl.files && fileEl.files[0];
  if (!f) { if (errEl) errEl.textContent = "Select a file."; return; }
  const fd = new FormData();
  fd.append("file", f);
  fd.append("origin", $("#ev_origin").value);
  const desc = $("#ev_desc").value.trim();
  if (desc) fd.append("description", desc);
  try {
    await api("POST", `/cases/${id}/evidence`, fd);
    toast("Evidence attached");
    await loadEvidence(id);
  } catch (e) { if (errEl) errEl.textContent = e.message; else toast(e.message, true); }
}

async function downloadEvidence(evId, btn) {
  const caseId = Number(btn.dataset.cid);
  const filename = btn.dataset.fn || "evidence.bin";
  try {
    const headers = SUPPORT_TENANT ? { "X-Tenant-Id": String(SUPPORT_TENANT.id) } : {};
    const res = await fetch(`/cases/${caseId}/evidence/${evId}/download`,
      { method: "GET", credentials: "same-origin", headers });
    if (!res.ok) {
      let msg = `Error ${res.status}`;
      try { const j = await res.json(); if (j && j.detail) msg = typeof j.detail === "string" ? j.detail : msg; } catch {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  } catch (e) { toast(e.message, true); }
}

async function exportCaseMarkdown(id) {
  try {
    const headers = SUPPORT_TENANT ? { "X-Tenant-Id": String(SUPPORT_TENANT.id) } : {};
    const res = await fetch(`/cases/${id}/export.md`, { method: "GET", credentials: "same-origin", headers });
    if (!res.ok) {
      let msg = `Error ${res.status}`;
      try { const j = await res.json(); if (j && typeof j.detail === "string") msg = j.detail; } catch {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `case-${id}.md`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast("Markdown exported");
  } catch (e) { toast(e.message, true); }
}

async function exportCaseStix(id) {
  try {
    const headers = SUPPORT_TENANT ? { "X-Tenant-Id": String(SUPPORT_TENANT.id) } : {};
    const res = await fetch(`/cases/${id}/export.stix.json`, { method: "GET", credentials: "same-origin", headers });
    if (!res.ok) {
      let msg = `Error ${res.status}`;
      try { const j = await res.json(); if (j && typeof j.detail === "string") msg = j.detail; } catch {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `case-${id}.stix.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast("STIX bundle exported");
  } catch (e) { toast(e.message, true); }
}


function enterpriseUpgradeMessage(payload, fallback) {
  const lines = [];

  if (payload && payload.detail) {
    lines.push(payload.detail);
  } else if (fallback) {
    lines.push(fallback);
  } else {
    lines.push("Premium feature requires a ThreatForge Enterprise license.");
  }

  const upgrade = payload && payload.upgrade ? payload.upgrade : {};

  if (upgrade.message) lines.push(upgrade.message);
  if (upgrade.email) lines.push(`Contact: ${upgrade.email}`);
  if (upgrade.url) lines.push(`More information: ${upgrade.url}`);

  return lines.filter(Boolean).join("\n");
}

async function exportCasePdf(id) {
  try {
    const headers = {};
    const supportTenant = (typeof SUPPORT_TENANT !== "undefined") ? SUPPORT_TENANT : null;

    if (supportTenant && supportTenant.id) {
      headers["X-Tenant-Id"] = String(supportTenant.id);
    }

    const fallback = "Premium PDF export requires a ThreatForge Enterprise license.";
    const res = await fetch(`/cases/${id}/export.pdf`, {
      method: "GET",
      credentials: "same-origin",
      headers,
    });

    if (!res.ok) {
      let data = {};
      try {
        data = await res.json();
      } catch (_) {
        data = {};
      }

      toast(enterpriseUpgradeMessage(data, fallback), true);
      return;
    }

    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `case-${id}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast("PDF exported");
  } catch (e) {
    toast(e.message || "PDF export failed", true);
  }
}

async function setCaseStatus(id, status) {
  try {
    await api("PATCH", `/cases/${id}`, { status });
    toast(`Case → ${status}`);
    await loadCases();
    await caseDetail(id);
  } catch (e) { toast(e.message, true); }
}

async function viewUsers() {
  const m = $("#main");
  if (!can("admin")) { m.innerHTML = '<span class="muted">Access restricted to administrators.</span>'; return; }
  m.innerHTML = `<h2 class="title">Users</h2>`;
  const p = el("div", { class: "panel" });
  p.append(el("div", { class: "row" },
    field("E-mail", inputEl("uEmail", "user@example.com")),
    field("Password (min. 8)", inputEl("uPass", "", "password")),
    field("Role", selectEl("uRole", ["viewer", "analyst", "admin"])),
    el("button", { onclick: addUser }, "Create user")));
  m.append(p);
  m.append(el("div", { class: "panel", id: "uList" }, "loading…"));
  await loadUsers();
}
async function loadUsers() {
  try {
    const items = await api("GET", "/users");
    const rows = items.map(u => `
      <tr>
        <td>${esc(u.email)}</td>
        <td><span class="badge role-${esc(u.role)}">${esc(u.role)}</span></td>
        <td>${u.is_active ? '<span style="color:var(--green)">active</span>' : '<span class="muted">inactive</span>'}</td>
        <td>${u.mfa_enabled ? "On" : '<span class="muted">Off</span>'}</td>
        <td class="muted">${u.last_login_at ? esc(u.last_login_at.slice(0, 16).replace("T", " ")) : "—"}</td>
        <td>
          ${actBtn(u.is_active ? "userOff" : "userOn", u.id, u.is_active ? "Deactivate" : "Activate")}
          ${actBtn("userReset", u.id, "Reset password")}
          ${u.mfa_enabled && u.email !== ME.subject ? actBtn("userMfaOff", u.id, "Turn off two-factor") : ""}
          ${actBtn("userDel", u.id, "Delete", "danger")}
        </td>
      </tr>`).join("");
    $("#uList").innerHTML = `<table><thead><tr><th>E-mail</th><th>Role</th><th>Status</th><th>Two-factor</th><th>Last login</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (e) { $("#uList").textContent = e.message; }
}
async function addUser() {
  try {
    await api("POST", "/users", { email: $("#uEmail").value, password: $("#uPass").value, role: $("#uRole").value });
    $("#uEmail").value = ""; $("#uPass").value = "";
    toast("User created"); await loadUsers();
  } catch (e) { toast(e.message, true); }
}
async function toggleUser(id, active) {
  try { await api("PATCH", `/users/${id}`, { is_active: active }); toast("Atualizado"); await loadUsers(); }
  catch (e) { toast(e.message, true); }
}
async function delUser(id) {
  if (!confirm("Delete this user?")) return;
  try { await api("DELETE", `/users/${id}`); toast("Deleted"); await loadUsers(); }
  catch (e) { toast(e.message, true); }
}
async function resetUser(id) {
  if (!confirm("Generate a temporary password for this user? Their current session will be terminated.")) return;
  try {
    const r = await api("POST", `/users/${id}/reset-password`, {});
    alert(`Temporary password for ${r.email}:\n\n${r.temporary_password}\n\nShare it through a secure channel. It will not be displayed again.`);
    await loadUsers();
  } catch (e) { toast(e.message, true); }
}

async function turnOffMfa(path, reload) {
  if (!confirm("Turn off the two-factor sign-in of this person? Do it only after confirming who is asking. Their sessions will end.")) return;
  try { const r = await api("POST", path); toast(`Two-factor turned off for ${r.email}`); await reload(); }
  catch (e) { toast(e.message, true); }
}

// ---- Watchlist (seeds por escopo) ----
const SCOPE_LABEL = {
  global: "Watchlist Global",
  sector: "Watchlist Sectorial (Threat Profile)",
  organization: "Watchlist Organizacional",
};
const SCOPE_HINT = {
  organization: "Items derived from the brand: domain, slug and brand + risk term combinations.",
  sector: "Items derived from the selected sector: typical threats and CVE categories.",
  global: "Indicators relevant to any organization.",
};
const PRIO_COLOR = { high: "var(--red)", medium: "var(--orange)", low: "var(--gray)" };
const TYPE_DESC = {
  domain: "Official domain or monitored base domain",
  slug: "Simplified brand name (search term, not a domain)",
  keyword_combo: "Brand + risk term combination",
  threat: "Typical sector threat",
  cve_tech: "Technology category for CVE watchlist",
};
const PRIO_TOOLTIP = "Priority indicates the seed relevance/urgency for monitoring. It does not represent confirmed severity or a validated IOC.";

async function viewWatchlist() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Watchlist</h2>
    <div class="panel" style="border-left:3px solid var(--accent);margin-bottom:16px">
      <span class="muted">The items on this screen are <b>monitoring seeds</b>. They do not represent
      a confirmed threat, incident or validated IOC. A <b>finding</b> is only created when
      real evidence is collected from a monitored source. Brand-related findings will be
      available in the <b>Brands</b> tab.</span>
    </div>
    <div id="wl">loading…</div>`;
  try {
    const seeds = await api("GET", "/seeds");
    if (!seeds.length) {
      $("#wl").innerHTML = '<span class="muted">No seeds yet. Generate them in the wizard (Threat Profile) or reopen setup.</span>';
      return;
    }
    const groups = {};
    seeds.forEach(s => (groups[s.scope] || (groups[s.scope] = [])).push(s));
    let html = "";
    ["organization", "sector", "global"].forEach(scope => {
      const arr = groups[scope] || [];
      if (!arr.length) return;
      const rows = arr.map(s => `
        <tr>
          <td><code>${esc(s.seed)}</code></td>
          <td class="muted" title="${esc(TYPE_DESC[s.seed_type] || "")}"><code>${esc(s.seed_type)}</code></td>
          <td title="${esc(PRIO_TOOLTIP)}"><span style="color:${PRIO_COLOR[s.confidence] || "var(--muted)"}">${esc(s.confidence)}</span></td>
          <td class="muted">${esc(s.status)}</td>
          <td class="muted"><code>${esc(s.source_type)}</code></td>
        </tr>`).join("");
      html += `<div class="panel">
        <b>${esc(SCOPE_LABEL[scope] || scope)}</b> <span class="muted">· ${arr.length}</span>
        <div class="muted" style="font-size:12px;margin-top:2px">${esc(SCOPE_HINT[scope] || "")}</div>
        <table style="margin-top:10px"><thead><tr>
          <th>Seed</th>
          <th>Type</th>
          <th title="${esc(PRIO_TOOLTIP)}">Priority ⓘ</th>
          <th>Status</th>
          <th>Source</th>
        </tr></thead><tbody>${rows}</tbody></table></div>`;
    });
    // legenda dos tipos
    html += `<div class="panel"><b>Type legend</b>
      <div class="chips" style="margin-top:8px">${Object.entries(TYPE_DESC).map(([k, v]) =>
        `<span class="chip" title="${esc(v)}"><code>${esc(k)}</code> — ${esc(v)}</span>`).join("")}</div></div>`;
    $("#wl").innerHTML = html;
  } catch (e) { $("#wl").textContent = e.message; }
}

// ---- Organization ----
const ORG_FIELDS = [
  ["name", "Name *"], ["trade_name", "Trade name"], ["legal_name", "Legal name"],
  ["tax_id", "CNPJ"], ["sector", "Sector"], ["subsector", "Subsector"],
  ["country", "Country"], ["state", "State"], ["city", "City"],
  ["website", "Website"], ["security_email", "Security e-mail"],
  ["legal_email", "Legal e-mail"], ["phone", "Phone"],
  ["timezone", "Timezone"], ["language", "Language"],
];
async function viewOrg() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Organization</h2>`;
  let org = {};
  try { org = (await api("GET", "/organization")) || {}; } catch (e) { /* sem org ainda */ }
  const editable = can("admin");
  const p = el("div", { class: "panel" });
  p.style.maxWidth = "640px";
  const grid = el("div", { class: "srow2" });
  ORG_FIELDS.forEach(([k, label]) => {
    const inp = inputEl("org_" + k, "");
    inp.value = org[k] || "";
    if (!editable) inp.setAttribute("disabled", "true");
    grid.append(field(label, inp));
  });
  // criticidade como select
  const crit = selectEl("org_criticality", [["baixo", "low"], ["medio", "medium"], ["alto", "high"], ["critico", "critical"]]);
  crit.value = org.criticality || "medio";
  if (!editable) crit.setAttribute("disabled", "true");
  grid.append(field("Criticality", crit));
  p.append(grid);
  if (editable) p.append(el("div", { style: "margin-top:14px;display:flex;gap:10px" },
    el("button", { onclick: saveOrg }, org.id ? "Save changes" : "Create organization"),
    org.id ? el("button", { class: "ghost", onclick: reopenSetup }, "Reopen setup wizard") : null));
  else p.append(el("div", { class: "muted", style: "margin-top:10px" },
    "Only administrators can edit."));
  if (editable && org.monitoring_scope) {
    const labels = org.monitoring_scope.map(k => (SCOPE_SOURCES.find(s => s[0] === k) || [k, k])[1]);
    p.append(el("div", { class: "muted", style: "margin-top:12px", html:
      "<b>Monitoring scope:</b> " + labels.map(esc).join(", ") }));
  }
  m.append(p);
  let d;
  try { d = await api("GET", "/organization/domains"); } catch { return; }
  if (!m.contains(p)) return;
  m.append(el("div", { class: "panel", style: "max-width:640px;margin-top:16px", html:
    `<b>Monitored domains: ${_domainCount(d.used, d.contracted)}</b>` + (_domainList(d)
      || '<div class="muted">None yet. Register them in Brands.</div>') + _extraNote(d) }));
}
async function saveOrg() {
  const body = { criticality: $("#org_criticality").value };
  ORG_FIELDS.forEach(([k]) => { body[k] = $("#org_" + k).value || null; });
  try { await api("PUT", "/organization", body); toast("Organization saved"); }
  catch (e) { toast(e.message, true); }
}
async function reopenSetup() {
  if (!confirm("Reopen the setup wizard? Tabs will remain locked until you complete it again. No data will be deleted.")) return;
  try { await api("POST", "/setup/reopen"); toast("Setup reopened"); await boot(); }
  catch (e) { toast(e.message, true); }
}

// ---- Audit ----
async function viewAudit() {
  const m = $("#main");
  if (!can("admin")) { m.innerHTML = '<span class="muted">Access restricted to administrators.</span>'; return; }
  m.innerHTML = `<h2 class="title">Audit trail</h2><div class="panel" id="auditList">loading…</div>`;
  try {
    const items = await api("GET", "/audit?limit=300");
    if (!items.length) { $("#auditList").innerHTML = '<span class="muted">No events yet.</span>'; return; }
    const rows = items.map(a => `
      <tr>
        <td class="muted">${esc((a.ts || "").slice(0, 19).replace("T", " "))}</td>
        <td>${esc(a.actor)}</td>
        <td><code>${esc(a.action)}</code></td>
        <td class="muted">${esc(a.target_type || "")}${a.target_id ? " #" + esc(a.target_id) : ""}</td>
        <td class="muted">${esc(a.ip || "")}</td>
      </tr>`).join("");
    $("#auditList").innerHTML = `<table><thead><tr><th>When (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (e) { $("#auditList").textContent = e.message; }
}

// ---- Account (password and two-factor sign-in) ----
let MFA_DONE = null, MFA_BOX = null;   // what to do after the setup, and where it is drawn

async function mfaPanel(box, done = null) {
  MFA_DONE = done;
  MFA_BOX = box;
  let s;
  try { s = await api("GET", "/auth/mfa"); } catch (e) { box.textContent = e.message; return; }
  const code = '<label for="mfaCode">Code of the app, or a recovery code</label><input id="mfaCode" autocomplete="one-time-code" spellcheck="false" maxlength="40">';
  box.innerHTML = `<div class="panel" style="max-width:520px"><b>Two-factor sign-in: ${s.enabled ? "on" : "off"}</b>
    <p class="muted" style="margin:6px 0 10px">${s.enabled ? `Recovery codes left: ${esc(s.recovery_codes_left)}.`
      : "Besides the password, you enter a code from an app such as Google Authenticator, Microsoft Authenticator or Aegis."}</p>
    <label for="mfaPass">Current password</label><input id="mfaPass" type="password" autocomplete="current-password">
    ${s.enabled ? code : ""}
    <div class="row" style="margin-top:12px">${s.enabled
      ? `<button class="sm" data-action="mfaCodes">New recovery codes</button>${s.required ? "" : '<button class="sm ghost" data-action="mfaOff">Turn off</button>'}`
      : '<button class="sm" data-action="mfaStart">Set up</button>'}</div></div>`;
}

async function mfaStart() {
  try {
    const r = await api("POST", "/auth/mfa/setup", { password: $("#mfaPass").value });
    MFA_BOX.innerHTML = `<div class="panel" style="max-width:520px"><b>1. Read this code with the app</b>
      <div style="background:#fff;width:200px;padding:4px;border-radius:8px;margin:10px 0"><svg role="img" aria-label="QR code of the two-factor setup" viewBox="0 0 ${Number(r.qr.size)} ${Number(r.qr.size)}" width="192" height="192" shape-rendering="crispEdges"><path fill="#000" d="${esc(r.qr.path)}"/></svg></div>
      <div class="muted">No camera? Type this key in the app:</div><code style="word-break:break-all">${esc(r.secret.match(/.{1,4}/g).join(" "))}</code>
      <div style="margin-top:14px"><b>2. Enter the code that the app shows</b></div>
      <label for="mfaCode">Code</label><input id="mfaCode" autocomplete="one-time-code" inputmode="numeric" maxlength="7">
      <div class="row" style="margin-top:12px"><button class="sm" data-action="mfaEnable">Turn on</button></div></div>`;
    $("#mfaCode").focus();
  } catch (e) { toast(e.message, true); }
}

function mfaShowCodes(codes) {
  MFA_BOX.innerHTML = `<div class="panel" style="max-width:520px"><b>Recovery codes</b>
    <p class="muted" style="margin:6px 0 10px">Each one replaces the app once, if you lose the phone. Keep them in a safe place outside it. They will not be shown again.</p>
    <pre id="mfaList" style="font-size:14px;line-height:1.7">${codes.map(esc).join("\n")}</pre>
    <div class="row"><button class="sm ghost" data-action="mfaCopy">Copy</button><button class="sm" data-action="mfaDone">I saved them</button></div></div>`;
}

async function mfaAct(path, body, after) {
  try { after(await api("POST", `/auth/mfa/${path}`, body)); }
  catch (e) { toast(e.message, true); const c = $("#mfaCode"); if (c) { c.value = ""; c.focus(); } }
}
const _mfaConfirm = () => ({ password: $("#mfaPass").value, code: $("#mfaCode").value.trim() });

async function mfaCopy() {
  try { await navigator.clipboard.writeText($("#mfaList").textContent); toast("Copied"); }
  catch (_) { toast("Select the codes and press Ctrl+C", true); }
}

function mfaDone() {
  if (MFA_DONE) MFA_DONE(); else mfaPanel(MFA_BOX);
}

function viewAccount() {
  document.querySelectorAll("#nav button").forEach(b => b.classList.remove("active"));
  const m = $(ME.is_operator && !SUPPORT_TENANT ? "#opMain" : "#main");
  m.innerHTML = `<h2 class="title">My account</h2>`;
  const second = el("div", {});
  m.append(second);
  mfaPanel(second);
  const p = el("div", { class: "panel" });
  p.style.maxWidth = "420px";
  p.append(
    field("Current password", inputEl("cpCurrent", "", "password")),
    field("New password (min. 10)", inputEl("cpNew", "", "password")),
    field("Confirm new password", inputEl("cpConfirm", "", "password")),
    el("div", { style: "margin-top:14px" }, el("button", { onclick: doChangePassword }, "Change password"))
  );
  m.append(p);
}
async function doChangePassword() {
  const cur = $("#cpCurrent").value, nw = $("#cpNew").value, cf = $("#cpConfirm").value;
  if (nw !== cf) { toast("Password confirmation does not match.", true); return; }
  try {
    await api("POST", "/auth/change-password", { current_password: cur, new_password: nw });
    toast("Password changed successfully");
    if (ME.is_operator && !SUPPORT_TENANT) renderOperator(); else navigate("dashboard");
  } catch (e) { toast(e.message, true); }
}

// ---------- click delegation (CSP-compatible, no inline onclick) ----------
const ACTIONS = {
  mfaStart: () => mfaStart(),
  mfaEnable: () => mfaAct("enable", { code: $("#mfaCode").value.trim() }, r => mfaShowCodes(r.recovery_codes)),
  mfaCodes: () => mfaAct("recovery-codes", _mfaConfirm(), r => mfaShowCodes(r.recovery_codes)),
  mfaOff: () => mfaAct("disable", _mfaConfirm(), () => { toast("Two-factor sign-in turned off"); mfaPanel(MFA_BOX); }),
  mfaCopy: () => mfaCopy(),
  mfaDone: () => mfaDone(),
  userMfaOff: (id) => turnOffMfa(`/users/${id}/reset-mfa`, loadUsers),
  opMfaOff: (id) => turnOffMfa(`/operators/${id}/reset-mfa`, renderOperator),
  enrich: (id) => enrich(id),
  iocDetail: (id) => iocDetail(id),
  iocPage: (offset) => loadIocs(offset),
  intgSync: (_id, btn) => integrationSync(btn.dataset.name),
  pwnedOn: () => pwnedSwitch(true),
  pwnedOff: () => pwnedSwitch(false),
  intgRemove: (_id, btn) => integrationRemove(btn.dataset.name, btn.dataset.title),
  phishAnalyze: () => phishAnalyze(),
  phishDetail: (id) => phishDetail(id),
  phishTakedown: (id) => phishTakedown(id),
  findingOpenPage: (id, btn) => findingOpenPage(id, btn),
  findingAnalysis: async (id) => { await navigate("phishing"); await phishDetail(id); },
  brandMonitor: (id) => brandMonitorForm(id),
  brandMonitorOn: (id) => brandMonitorSave(id, true),
  brandMonitorOff: (id) => brandMonitorSave(id, false),
  tdDetail: (id) => takedownDetail(id),
  tdCopy: () => takedownCopy(),
  emSave: () => emailSave(true),
  emOff: () => emailSave(false),
  emTest: () => emailTest(),
  whNew: () => webhookForm(),
  whEdit: (id) => webhookForm(id),
  whSave: (id) => webhookSave(id),
  whCancel: () => webhookLoad(),
  whTest: (id) => webhookAct("POST", `${id}/test`, null, "Test event queued. The result appears in a few seconds.", id),
  whToggle: (id, btn) => webhookAct("PATCH", id, { enabled: btn.dataset.on !== "1" }, "Webhook updated"),
  whRotate: (id) => webhookRotate(id),
  whDelete: (id) => webhookDelete(id),
  whLog: (id) => webhookDeliveries(id),
  whRetry: (id, btn) => webhookAct("POST", `${btn.dataset.wh}/deliveries/${id}/retry`, null, "Event queued again", btn.dataset.wh),
  whCopySecret: () => webhookCopySecret(),
  tdRecheck: (id) => takedownRecheck(id),
  tdContacts: (id) => takedownContacts(id),
  tdNotified: (id) => takedownStatus(id, "notified"),
  tdClose: (id) => takedownStatus(id, "closed"),
  tdCancel: (id) => takedownStatus(id, "cancelled"),
  phishOpenCase: (id) => { navigate("cases"); setTimeout(() => caseDetail(id), 50); },
  scanFast: (id) => scan(id, false),
  scanDeep: (id) => scan(id, true),
  findings: (id) => findings(id),
  openCase: (id, btn) => openCaseFromFinding(Number(btn.dataset.bid), id),
  caseView: (id) => caseDetail(id),
  caseSave: (id) => saveCaseDetail(id),
  caseClose: (id) => setCaseStatus(id, 'closed'),
  caseFP: (id) => setCaseStatus(id, 'false_positive'),
  caseReopen: (id) => setCaseStatus(id, 'open'),
  noteAdd: (id) => addNote(id),
  editBrand: (id) => editBrand(id),
  brandSave: (id) => saveBrand(id),
  brandCancel: () => cancelBrandEdit(),
  brandArchive: (id) => archiveBrand(id, true),
  brandUnarchive: (id) => archiveBrand(id, false),
  brandDelete: (id) => deleteBrand(id),
  userOn: (id) => toggleUser(id, true),
  userOff: (id) => toggleUser(id, false),
  userReset: (id) => resetUser(id),
  userDel: (id) => delUser(id),
  tenantDomains: (id) => tenantDomains(id),
  contractSave: (id) => saveContract(id),
  subdomains: (id) => subdomains(id),
  subdomainScan: (id, btn) => subdomainScan(id, btn),
  subdomainIgnore: (id, btn) => subdomainIgnore(id, btn),
  tenantLeave: (id) => tenantLeave(id),
  tenantExport: (id, btn) => tenantExport(id, btn),
  tenantDelete: (id) => tenantDelete(id),
  tenantKeep: (id) => tenantKeep(id),
  billingCsv: () => downloadBilling(),
  domainsClose: () => { $("#domainBox").innerHTML = ""; },
  tenantKey: (id) => genTenantKey(id),
  enterTenant: (id) => enterTenant(id),
  tenantSuspend: (id) => setTenantStatus(id, "suspended"),
  tenantActivate: (id) => setTenantStatus(id, "active"),
  opAccess: (id) => manageOpAccess(id),
  opOn: (id) => toggleOperator(id, true),
  opOff: (id) => toggleOperator(id, false),
  opGrant: (id, btn) => grantAccess(id, Number(btn.dataset.tid)),
  opRevoke: (id, btn) => revokeAccess(id, Number(btn.dataset.tid)),
  evidenceAdd: (id) => addEvidence(id),
  evidenceDownload: (id, btn) => downloadEvidence(id, btn),
  caseExportMd: (id) => exportCaseMarkdown(id),
  caseExportStix: (id) => exportCaseStix(id),
  caseExportPdf: (id) => exportCasePdf(id),
  integrationConfigure: (_id, btn) => configureIntegration(btn.dataset.name, btn.dataset.locked === "1"),
  integrationModalSave: (_id, btn) => integrationModalSave(btn.dataset.name),
  integrationModalTest: (_id, btn) => integrationModalTest(btn.dataset.name),
  integrationModalClose: () => integrationModalClose(),
  telegramManage: (_id, btn) => telegramManage(btn.dataset.locked === "1"),
  telegramAddConnection: () => telegramAddConnection(),
  telegramSaveConnection: () => telegramSaveConnection(),
  telegramCancelConnection: () => { $("#tgForm").innerHTML = ""; },
  telegramTestConnection: (id) => telegramTestConnection(id),
  telegramToggleConnection: (id, btn) => telegramToggleConnection(id, btn.dataset.enabled === "1"),
  telegramAddSource: (id) => telegramAddSource(id),
  telegramToggleSource: (id, btn) => telegramToggleSource(id, btn.dataset.enabled === "1"),
  telegramVerifySource: (id, btn) => telegramVerifySource(
    Number(btn.dataset.connectionId), id
  ),
  dashboardMetric: (_id, btn) => dashboardMetric(btn.dataset.metric),
  dashboardMetricAction: (_id, btn) => dashboardMetricAction(btn.dataset.metric),
  intelligenceMetric: (_id, btn) => intelligenceMetric(btn.dataset.metric),
  intelligenceMetricFilter: (_id, btn) => intelligenceMetricFilter(btn.dataset.metric),
  intelligenceClearMetricFilter: () => intelligenceClearMetricFilter(),
  intelligenceApplyFilters: () => intelligenceApplyFilters(),
  intelligenceResetFilters: () => intelligenceResetFilters(),
  intelligenceRefresh: () => intelligenceRefresh(),
  intelligenceLoadOlder: () => intelligenceLoadEvents(false),
  intelligenceEventDetail: (id) => intelligenceEventDetail(id),
  intelligenceOpenFinding: () => { EXPOSURE_TAB = "findings"; navigate("exposure"); },
  intelligenceOpenCase: (id) => { navigate("cases"); setTimeout(() => caseDetail(id), 50); },
  expTab: (_id, btn) => exposureTab(btn.dataset.name),
  expApplyFilters: () => applyExposureFilters(),
  expTriage: (id) => triageExposure(id),
  expOpenCase: (id) => openCaseFromExposure(id),
  expAssetAdd: () => addExposureAsset(),
  expImport: () => importExposure(),
  expRollback: (id) => rollbackIngest(id),
  expRisk: (id) => toggleRiskBreakdown(id),
  expTimeline: (id) => toggleFindingTimeline(id),
  expCorrelate: (id) => toggleCorrelate(id),
  corList: (id) => renderCorList(id),
  corGraph: (id) => renderCorGraph(id),
  tlFilter: (_id, btn) => tlSourceFilter(btn.dataset.name),
  credDossier: (_id, btn) => credDossier(btn.dataset.hash),
  credCase: (_id, btn) => credCase(btn.dataset.hash),
  dashCaseView: (id) => { navigate("cases"); setTimeout(() => caseDetail(id), 50); },
  dashFindingView: () => { EXPOSURE_TAB = "findings"; navigate("exposure"); },
  dashAssetView: () => { EXPOSURE_TAB = "assets"; navigate("exposure"); },
  dashGotoIntegrations: () => navigate("integrations"),
  dashGotoIntelligence: () => navigate("intelligence"),
  dashGotoTelegramSources: async () => {
    await navigate("integrations");
    await telegramManage(false);
    const target = $("#telegramManager");
    if (target) target.scrollIntoView({behavior:"smooth", block:"start"});
  },
};
document.addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const fn = ACTIONS[btn.dataset.action];
  if (fn) fn(Number(btn.dataset.id), btn);
});

// ---------- integrations (premium catalog; configure is Enterprise-gated) ----------
async function viewIntegrations() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Integrations</h2>
    <p class="muted" style="margin-top:-6px">Connect ThreatForge to external intelligence platforms and authorized inbound collection. Telegram Intelligence is separate from outbound Telegram notifications.</p>
    <div id="emailPanel" style="margin-bottom:18px"></div>
    <div id="webhookPanel" style="margin-bottom:18px"></div>
    <div id="intgList">loading…</div>
    <div id="telegramManager" style="margin-top:18px"></div>`;
  emailLoad();
  webhookLoad();
  let integrations = [], collections = [];
  try {
    [integrations, collections] = await Promise.all([
      api("GET", "/integrations"),
      api("GET", "/collection/catalog"),
    ]);
  } catch (e) { $("#intgList").textContent = e.message; return; }
  const items = [
    ...integrations.map(x => ({...x, surface: "integration"})),
    ...collections.map(x => ({...x, surface: "collection"})),
  ];
  if (!items.length) { $("#intgList").innerHTML = '<span class="muted">No integrations available.</span>'; return; }
  const canConfig = can("admin");
  const links = {};
  await Promise.all(items.filter(x => x.available && x.enabled).map(async x => {
    try { links[x.name] = await api("GET", `/integrations/${x.name}/connections`); } catch (_) { /* shown as not configured */ }
  }));
  $("#intgList").innerHTML = `<div class="cards" style="grid-template-columns:repeat(auto-fill,minmax(260px,1fr))">${
    items.map(it => {
      const locked = it.premium && !it.enabled;
      const missing = it.surface === "integration" && (it.planned || (!locked && !it.available));
      const badge = missing
        ? `<span class="muted" style="border:1px solid var(--line);border-radius:10px;padding:1px 8px;font-size:12px">${it.planned ? "Planned" : "Not available in this version"}</span>`
        : locked
        ? '<span class="muted" title="ThreatForge Enterprise" style="border:1px solid var(--line);border-radius:10px;padding:1px 8px;font-size:12px">Enterprise 🔒</span>'
        : '<span class="muted" style="border:1px solid var(--line);border-radius:10px;padding:1px 8px;font-size:12px">Available</span>';
      const caps = (it.capabilities || []).map(c => `<code style="font-size:11px;background:var(--panel2);border:1px solid var(--line);border-radius:4px;padding:1px 5px;margin:0 4px 4px 0;display:inline-block">${esc(c)}</code>`).join("");
      let btn;
      if (missing) btn = '<span class="muted" style="font-size:12px">No data is exchanged yet.</span>';
      else if (!canConfig) btn = '<span class="muted" style="font-size:12px">Admin only</span>';
      else if (it.surface === "collection") {
        btn = `<button class="sm ghost" data-action="telegramManage" data-locked="${locked ? "1" : "0"}">${locked ? "Manage (Enterprise)" : "Manage sources"}</button>`;
      } else {
        if (it.name === "pwned" && !locked) btn = links.pwned
          ? '<button class="sm ghost" data-action="pwnedOff">Turn off</button>'
          : '<button class="sm" data-action="pwnedOn">Turn on</button>';
        else btn = `<button class="sm ghost" data-action="integrationConfigure" data-name="${esc(it.name)}" data-locked="${locked ? "1" : "0"}">${locked ? "Configure (Enterprise)" : "Configure"}</button>`;
        if (links[it.name] && it.name !== "pwned") btn += ` ${links[it.name].ready ? `<button class="sm ghost" data-action="intgSync" data-name="${esc(it.name)}">Sync now</button>` : ""}
          <button class="sm ghost" data-action="intgRemove" data-name="${esc(it.name)}" data-title="${esc(it.title)}">Disconnect</button>`;
      }
      return `<div class="panel" style="display:flex;flex-direction:column;gap:8px">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <b>${esc(it.title)}</b>${badge}
        </div>
        <div class="muted" style="font-size:13px">${esc(it.description || "")}</div>
        <div>${caps}</div>${links[it.name] ? (it.name === "pwned" ? pwnedStatus(links.pwned) : integrationStatus(links[it.name])) : ""}
        <div class="row" style="margin-top:auto;gap:6px">${btn}</div>
      </div>`;
    }).join("")
  }</div>`;
}

const _INTG_ERRORS = { access_denied: "The server refused the key, or its user has no permission.",
  not_an_opencti_server: "The address did not answer as an OpenCTI server.", endpoint_not_found: "The address does not exist on the server.",
  delivery_refused: "The server refused the content.", event_blocked: "The ThreatForge event was deleted in MISP, and MISP blocks its return. Remove it from the event blocklist in MISP to send again.", not_a_misp_server: "The address did not answer as a MISP server.",
  dns_failure: "The server name was not found.", address_not_allowed: "Internal address. The server operator must allow this network.",
  certificate_invalid: "The certificate is not trusted.", connection_failed: "The server did not accept the connection.",
  timeout: "The server took too long to answer.", service_unavailable: "The service is not available now.",
  unexpected_answer: "The service did not answer as expected. A proxy may be changing the answer.", ioc_limit_reached: "The indicator limit of this tenant was reached." };
const _SKIP_LABEL = { warninglist: "known false positives", unsupported_type: "types not imported", invalid_value: "invalid values",
  not_for_detection: "not for detection", low_score: "below the minimum score", no_longer_valid: "no longer valid",
  combined_pattern: "conditions that only work together", without_reference: "without reference", sent_by_threatforge: "sent by ThreatForge" };

function integrationStatus(link) {
  if (!link.ready) return '<div class="muted" style="font-size:13px">Saved without a usable key. Open Configure and enter it.</div>';
  const s = link.sync || {}, r = s.result;
  const lines = [];
  if (s.error_code) lines.push(`<div class="err">${esc(_INTG_ERRORS[s.error_code] || `Synchronization failed (${s.error_code}).`)} ThreatForge will try again.</div>`);
  const sends = Boolean(link.sends);
  if (s.running) lines.push(`<div>${sends ? `Sending: ${esc(s.read)} sent` : `Synchronizing: ${esc(s.read)} read`}</div>`);
  lines.push(s.last_success_at ? `<div>Last ${sends ? "delivery" : "synchronization"}: ${_phWhen(s.last_success_at)}</div>` : '<div class="muted">Not synchronized yet.</div>');
  if (r && "sent" in r) lines.push(`<div class="muted">${esc(r.sent)} sent · ${esc(r.revoked)} revoked in the last delivery · ${esc(r.total)} active on the other side${r.refused ? ` · ${esc(r.refused)} not accepted by the server` : ""}</div>`);
  else if (r && r.full && !r.read) {
    const tags = (link.config || {}).tags || [];
    lines.push(`<div class="muted">Nothing was found on the server.${tags.length ? ` Only attributes tagged ${esc(tags.join(", "))} are imported.` : ""}</div>`);
  } else if (r) {
    const skipped = Object.entries(r.skipped || {}).map(([k, n]) => `${n} ${_SKIP_LABEL[k] || k}`).join(", ");
    lines.push(`<div class="muted">${esc(r.read)} read · ${esc(r.new_iocs)} new indicators · ${esc(r.withdrawn)} no longer listed${skipped ? ` · skipped: ${esc(skipped)}` : ""}</div>`);
  }
  return `<div style="font-size:13px">${lines.join("")}</div>`;
}
function pwnedStatus(link) {
  const s = link.sync || {}, r = s.result;
  const lines = [];
  if (s.error_code) lines.push(`<div class="err">${esc(_INTG_ERRORS[s.error_code] || `The check failed (${s.error_code}).`)} ThreatForge will try again.</div>`);
  if (s.waiting) lines.push(`<div>${esc(s.waiting)} waiting to be checked</div>`);
  if (r) lines.push(`<div>Last check: ${_phWhen(s.last_success_at)}</div><div class="muted">${esc(r.checked)} checked · ${esc(r.seen)} seen in public breaches</div>`);
  else if (!s.waiting && !s.error_code) lines.push('<div class="muted">On. Passwords are checked when you import a leak.</div>');
  return `<div style="font-size:13px">${lines.join("")}</div>`;
}
async function pwnedSwitch(on) {
  if (!on && !confirm("Turn off the breach check? Results already found stay. Passwords waiting for an answer are discarded.")) return;
  try {
    await api(on ? "POST" : "DELETE", "/integrations/pwned/connections", on ? {} : undefined);
    toast(on ? "Breach check turned on" : "Breach check turned off");
    viewIntegrations();
  } catch (e) { toast(e.message, true); }
}
async function integrationSync(name) {
  try {
    const r = await api("POST", `/integrations/${name}/sync`);
    toast(r.message, !r.accepted);
    if (r.accepted) setTimeout(() => { if ($("#intgList") && !$("#intgModal") && !($("#whDetail") && $("#whDetail").innerHTML)) viewIntegrations(); }, 20000);
  } catch (e) { toast(e.message, true); }
}
async function integrationRemove(name, title) {
  if (!confirm(`Disconnect ${title}? The API key and the origin records are deleted. The indicators stay, and what was already sent stays on the other side.`)) return;
  try { await api("DELETE", `/integrations/${name}/connections`); toast(`${title} disconnected`); viewIntegrations(); }
  catch (e) { toast(e.message, true); }
}

// ---------- alerts by e-mail ----------
async function emailLoad() {
  const box = $("#emailPanel");
  if (!box || !can("admin")) return;
  let a;
  try { a = await api("GET", "/email-alerts"); }
  catch (e) { box.innerHTML = `<div class="panel"><b>Alerts by e-mail</b><div class="muted">${esc(e.message)}</div></div>`; return; }
  const check = (cls, value, label, on) => `<label style="display:flex;gap:8px;align-items:center;margin:6px 0">
    <input type="checkbox" class="${cls}" style="width:auto" value="${esc(value)}" ${on ? "checked" : ""}> ${esc(label)}</label>`;
  const blocked = !a.available ? "Available with ThreatForge Enterprise."
    : !a.mail_ready ? "Not available yet: the server operator must configure the mail server (<code>SMTP_HOST</code> and <code>SMTP_FROM</code>)." : "";
  const last = a.last_delivery;
  box.innerHTML = `<div class="panel"><div class="row" style="justify-content:space-between;align-items:center">
      <b>Alerts by e-mail</b><span class="muted">${a.enabled ? "On" : "Off"}</span></div>
    <div class="muted" style="margin:6px 0 10px">Tells people of your team about new alerts. Alerts of the same moment go in one message, at most one every 10 minutes.</div>
    ${blocked ? `<div class="muted">${blocked}</div>` : `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:18px">
      <div><b>Who receives</b>${a.people.map(p => check("emPerson", p.id, p.email, p.selected)).join("")}</div>
      <div><b>Events</b>${Object.entries(a.events).map(([k, label]) => check("emEvent", k, label, a.selected_events.includes(k))).join("")}</div></div>`}
    <div class="row" style="margin-top:12px">${blocked ? "" : `<button class="sm" data-action="emSave">${a.enabled ? "Save" : "Turn on"}</button>`}
      ${a.enabled && !blocked ? '<button class="sm ghost" data-action="emTest">Send test</button>' : ""}
      ${a.enabled ? '<button class="sm ghost" data-action="emOff">Turn off</button>' : ""}
      ${last ? `<span class="muted">Last message: ${_phWhen(last.created_at)}</span> ${_whStatus(last)}` : ""}</div></div>`;
}

async function emailSave(enabled) {
  const picked = (cls) => [...document.querySelectorAll(`.${cls}:checked`)].map(x => x.value);
  const body = { enabled, user_ids: picked("emPerson").map(Number), events: picked("emEvent") };
  if (enabled && (!body.user_ids.length || !body.events.length)) { toast("Choose at least one person and one event", true); return; }
  if (enabled && body.user_ids.length > 20) { toast("Choose up to 20 people", true); return; }
  try { await api("PUT", "/email-alerts", body); toast(enabled ? "Alerts by e-mail saved" : "Alerts by e-mail turned off"); await emailLoad(); }
  catch (e) { toast(e.message, true); }
}

async function emailTest() {
  try { await api("POST", "/email-alerts/test"); toast("Test on its way"); await emailLoad(); setTimeout(emailLoad, 9000); }
  catch (e) { toast(e.message, true); }
}

// ---------- signed webhooks ----------
let WEBHOOKS = { webhooks: [], events: {} };
const _WH_STATUS = { pending: ["Waiting", "#555"], sending: ["Sending", "#555"], delivered: ["Delivered", "#2e7d32"],
  failed: ["Will retry", "#d9772e"], dead_letter: ["Not delivered", "#c0392b"] };
const _whStatus = (d) => _phPill(_WH_STATUS, d.status) + (d.error_code ? ` <span class="muted">${esc(d.error_code)}</span>` : "");

async function webhookLoad(extra = "") {
  const box = $("#webhookPanel");
  if (!box || !can("admin")) return;
  try { WEBHOOKS = await api("GET", "/webhooks"); }
  catch (e) { box.innerHTML = `<div class="panel"><b>Signed webhooks</b><div class="muted">${esc(e.message)}</div></div>`; return; }
  const rows = WEBHOOKS.webhooks.map(w => `<tr><td><b>${esc(w.name)}</b><div class="muted">${esc(w.host)}</div></td>
    <td>${w.events.map(e => `<div>${esc(WEBHOOKS.events[e] || e)}</div>`).join("")}</td>
    <td>${w.enabled ? "On" : '<span class="muted">Off</span>'}</td>
    <td>${w.last_delivery ? `${_whStatus(w.last_delivery)}<div class="muted">${_phWhen(w.last_delivery.created_at)}</div>` : '<span class="muted">none yet</span>'}</td>
    <td><div class="row">${w.enabled ? actBtn("whTest", w.id, "Send test") : ""}${actBtn("whLog", w.id, "Deliveries")}${actBtn("whEdit", w.id, "Edit")}
      <button class="sm ghost" data-action="whToggle" data-id="${esc(w.id)}" data-on="${w.enabled ? "1" : "0"}">${w.enabled ? "Turn off" : "Turn on"}</button>
      ${actBtn("whRotate", w.id, "New secret")}${actBtn("whDelete", w.id, "Delete")}</div></td></tr>`).join("");
  box.innerHTML = `<div class="panel"><div class="row" style="justify-content:space-between;align-items:center">
      <b>Signed webhooks</b>${WEBHOOKS.vault_ready ? '<button class="sm" data-action="whNew">Add webhook</button>' : ""}</div>
    <div class="muted" style="margin:6px 0 10px">Sends alerts to your SIEM, SOAR or ticket system. Each message carries a signature so the receiver can confirm that it came from ThreatForge.</div>
    ${WEBHOOKS.vault_ready ? "" : '<div class="muted" style="margin-bottom:10px">Not available yet: the server operator must configure the secret vault (<code>THREATFORGE_VAULT_KEY_HOST_FILE</code>).</div>'}
    ${rows ? `<div style="overflow-x:auto"><table><thead><tr><th>Destination</th><th>Events</th><th>State</th><th>Last delivery</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
      : (WEBHOOKS.vault_ready ? '<span class="muted">No webhooks yet.</span>' : "")}
    <div id="whDetail">${extra}</div></div>`;
}

function webhookForm(id = 0) {
  const w = WEBHOOKS.webhooks.find(x => x.id === Number(id)) || { name: "", events: Object.keys(WEBHOOKS.events) };
  $("#whDetail").innerHTML = `<div style="border-top:1px solid var(--line);margin-top:14px;padding-top:12px">
    <b>${id ? "Edit webhook" : "Add webhook"}</b>
    <label for="whName">Name</label><input id="whName" maxlength="80" style="width:100%" value="${esc(w.name)}">
    <label for="whUrl">HTTPS address</label><input id="whUrl" autocomplete="off" spellcheck="false" style="width:100%"
      placeholder="${id ? `Leave empty to keep the current address on ${esc(w.host)}` : "https://siem.example.com/hooks/threatforge"}">
    <div style="margin-top:10px">Events</div>
    ${Object.entries(WEBHOOKS.events).map(([k, label]) => `<label style="display:flex;gap:8px;align-items:center;margin:6px 0">
      <input type="checkbox" class="whEvent" style="width:auto" value="${esc(k)}" ${w.events.includes(k) ? "checked" : ""}> ${esc(label)}</label>`).join("")}
    <div class="row" style="margin-top:12px">${actBtn("whSave", id || 0, "Save", "")}<button class="sm ghost" data-action="whCancel">Cancel</button></div></div>`;
  $("#whName").focus();
}

async function webhookSave(id) {
  const body = { name: $("#whName").value.trim(), events: [...document.querySelectorAll(".whEvent:checked")].map(x => x.value) };
  const url = $("#whUrl").value.trim();
  if (url) body.url = url;
  if (!body.name || !body.events.length || (!Number(id) && !url)) { toast("Fill in the name, the address and at least one event", true); return; }
  try {
    if (Number(id)) { await api("PATCH", `/webhooks/${id}`, body); toast("Webhook updated"); await webhookLoad(); }
    else { const w = await api("POST", "/webhooks", body); await webhookLoad(webhookSecretBox(w.signing_secret)); }
  } catch (e) { toast(typeof e.detail === "string" ? e.message : "Check the values and try again", true); }
}

function webhookSecretBox(secret) {
  return `<div style="border-top:1px solid var(--line);margin-top:14px;padding-top:12px"><b>Signing secret</b>
    <div class="muted" style="margin:4px 0">Copy it to the receiving system now. It will not be shown again.</div>
    <div class="row"><input id="whSecret" readonly style="flex:1;min-width:220px" value="${esc(secret)}">
      <button class="sm" data-action="whCopySecret">Copy</button><button class="sm ghost" data-action="whCancel">Done</button></div></div>`;
}

async function webhookCopySecret() {
  try { await navigator.clipboard.writeText($("#whSecret").value); toast("Secret copied"); }
  catch (_) { $("#whSecret").select(); toast("Press Ctrl+C to copy the selected text", true); }
}

async function webhookAct(method, path, body, message, logId) {
  try {
    await api(method, `/webhooks/${path}`, body || undefined);
    toast(message); await webhookLoad();
    if (logId) {
      await webhookDeliveries(logId);
      // the worker runs every few seconds; refresh once so the result shows up
      setTimeout(() => { const log = $("#whLogFor"); if (log && log.dataset.id === String(logId)) webhookDeliveries(logId); }, 9000);
    }
  } catch (e) { toast(e.message, true); }
}

async function webhookRotate(id) {
  if (!confirm("Create a new signing secret? The current one stops working now, and the receiver must be updated.")) return;
  try { const r = await api("POST", `/webhooks/${id}/rotate-secret`); await webhookLoad(webhookSecretBox(r.signing_secret)); }
  catch (e) { toast(e.message, true); }
}

async function webhookDelete(id) {
  const w = WEBHOOKS.webhooks.find(x => x.id === Number(id)) || {};
  if (!confirm(`Delete the webhook "${w.name}"? Events still waiting will not be delivered.`)) return;
  await webhookAct("DELETE", id, null, "Webhook deleted");
}

async function webhookDeliveries(id) {
  const w = WEBHOOKS.webhooks.find(x => x.id === Number(id)) || {};
  try {
    const list = await api("GET", `/webhooks/${id}/deliveries`);
    $("#whDetail").innerHTML = `<div id="whLogFor" data-id="${esc(id)}" style="border-top:1px solid var(--line);margin-top:14px;padding-top:12px">
      <div class="row" style="justify-content:space-between"><b>Deliveries: ${esc(w.name)}</b><span class="row">${actBtn("whLog", id, "Refresh")}<button class="sm ghost" data-action="whCancel">Close</button></span></div>
      ${list.length ? `<div style="overflow-x:auto"><table><thead><tr><th>Created</th><th>Event</th><th>Result</th><th>Attempts</th><th></th></tr></thead><tbody>${list.map(d => `<tr>
        <td>${_phWhen(d.created_at)}</td><td>${esc(WEBHOOKS.events[d.event] || (d.event === "webhook.test" ? "Test event" : d.event))}</td>
        <td>${_whStatus(d)}${d.next_attempt_at ? `<div class="muted">next attempt ${_phWhen(d.next_attempt_at)}</div>` : ""}</td><td>${esc(d.attempts)}</td>
        <td>${["failed", "dead_letter"].includes(d.status) ? `<button class="sm ghost" data-action="whRetry" data-id="${esc(d.id)}" data-wh="${esc(id)}">Send again</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
        : '<div class="muted">Nothing sent yet.</div>'}</div>`;
  } catch (e) { toast(e.message, true); }
}

function _tgHealthBadge(health) {
  const state = String((health && health.state) || "pending");
  return `<span class="muted" style="border:1px solid var(--line);border-radius:10px;padding:1px 8px;font-size:12px">${esc(state)}</span>`;
}

function _tgWhen(value) {
  const ts = String(value || "");
  return ts ? `${esc(ts.slice(0, 10))} ${esc(ts.slice(11, 19))}` : "—";
}

function _tgMetric(value) {
  const number = Number(value || 0);
  return Number.isFinite(number) ? String(number) : "0";
}

function _tgConnectionTelemetry(conn) {
  const health = conn.health || {};
  return `<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:7px;margin-top:10px">
    <div class="panel" style="padding:8px"><span class="muted" style="font-size:11px">Last success</span><div style="font-size:12px">${_tgWhen(health.last_success_at)}</div></div>
    <div class="panel" style="padding:8px"><span class="muted" style="font-size:11px">Last event</span><div style="font-size:12px">${_tgWhen(health.last_event_at)}</div></div>
    <div class="panel" style="padding:8px"><span class="muted" style="font-size:11px">Persisted</span><div>${_tgMetric(health.persisted_events)}</div></div>
    <div class="panel" style="padding:8px"><span class="muted" style="font-size:11px">Ignored</span><div>${_tgMetric(health.ignored_updates)}</div></div>
    <div class="panel" style="padding:8px"><span class="muted" style="font-size:11px">Deduplicated</span><div>${_tgMetric(health.deduplicated_updates)}</div></div>
  </div>`;
}

async function telegramManage(locked) {
  const host = $("#telegramManager");
  if (!host) return;
  if (locked) {
    try { await api("GET", "/collection/connections"); }
    catch (e) { toast(enterpriseUpgradeMessage(e.detail || {}, "Telegram Intelligence requires a ThreatForge Enterprise license."), true); }
    return;
  }
  host.innerHTML = `<div class="panel"><h3 style="margin-top:0">Telegram Intelligence sources</h3><p class="muted">Loading authorized connections…</p></div>`;
  let connections = [], sources = [];
  try {
    [connections, sources] = await Promise.all([
      api("GET", "/collection/connections"),
      api("GET", "/collection/sources"),
    ]);
  } catch (e) {
    host.innerHTML = `<div class="panel"><h3 style="margin-top:0">Telegram Intelligence sources</h3><p class="muted">${esc(e.message || "Unable to load sources.")}</p></div>`;
    return;
  }
  const byConnection = new Map();
  for (const src of sources) {
    if (!byConnection.has(src.connection_id)) byConnection.set(src.connection_id, []);
    byConnection.get(src.connection_id).push(src);
  }
  const rows = connections.length ? connections.map(conn => {
    const srcs = byConnection.get(conn.id) || [];
    const sourceRows = srcs.length ? srcs.map(src => `<tr>
      <td>${esc(src.name || src.source_ref)}</td><td><code>${esc(src.source_ref)}</code></td><td>${esc(src.kind)}</td><td>${esc(src.status)}</td>
      <td>${can("admin") ? `<div style="display:flex;gap:6px;flex-wrap:wrap"><button class="sm ghost" data-action="telegramVerifySource" data-id="${src.id}" data-connection-id="${conn.id}">Generate TF-VERIFY</button><button class="sm ghost" data-action="telegramToggleSource" data-id="${src.id}" data-enabled="${src.enabled ? "1" : "0"}">${src.enabled ? "Pause" : "Enable"}</button></div>` : ""}</td>
    </tr>`).join("") : '<tr><td colspan="5" class="muted">No authorized source configured.</td></tr>';
    return `<div class="panel" style="margin-top:12px">
      <div style="display:flex;justify-content:space-between;gap:8px;align-items:center"><div><b>${esc(conn.name)}</b> <span class="muted">@${esc(conn.bot_username || "unverified")}</span></div>${_tgHealthBadge(conn.health)}</div>
      <div class="muted" style="font-size:12px;margin-top:6px">Token: ${conn.credential_configured ? "configured" : "missing"}; cursor: ${conn.cursor_configured ? "active" : "not started"}</div>
      ${_tgConnectionTelemetry(conn)}
      <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
        <button class="sm ghost" data-action="telegramTestConnection" data-id="${conn.id}">Test connection</button>
        <button class="sm ghost" data-action="telegramToggleConnection" data-id="${conn.id}" data-enabled="${conn.enabled ? "1" : "0"}">${conn.enabled ? "Disable collector" : "Enable collector"}</button>
        <button class="sm ghost" data-action="telegramAddSource" data-id="${conn.id}">Add authorized source</button>
      </div>
      <table style="margin-top:12px"><thead><tr><th>Source</th><th>Chat ID</th><th>Kind</th><th>Status</th><th></th></tr></thead><tbody>${sourceRows}</tbody></table>
    </div>`;
  }).join("") : '<div class="panel"><p class="muted">No Telegram connection configured. Add one with the token that @BotFather gave you.</p></div>';
  host.innerHTML = `<div class="panel"><div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap"><div><h3 style="margin:0">Telegram Intelligence sources</h3><p class="muted" style="margin:4px 0 0">Control plane for authorized Bot API connections and sources. Collected evidence is reviewed in the Intelligence Workspace.</p></div><div style="display:flex;gap:7px;flex-wrap:wrap"><button class="sm ghost" data-action="dashGotoIntelligence">Open Intelligence workspace</button>${can("admin") ? '<button class="sm" data-action="telegramAddConnection">Add connection</button>' : ""}</div></div><div id="tgForm"></div></div>${rows}`;
}

async function telegramAddConnection() {
  let info = {};
  try { [info] = await api("GET", "/collection/catalog"); } catch (e) { toast(e.message, true); return; }
  const box = $("#tgForm");
  if (!box) return;
  box.innerHTML = `<div style="border-top:1px solid var(--line);margin-top:14px;padding-top:12px"><b>Add connection</b>
    <label for="tgName">Name</label><input id="tgName" maxlength="80" style="width:100%" value="Telegram intelligence bot">
    ${info.vault_ready ? `<label for="tgToken">Bot token</label>
      <input id="tgToken" type="password" autocomplete="off" spellcheck="false" style="width:100%">
      <div class="muted" style="font-size:12px;margin-top:4px">Stored encrypted. It is never shown again.</div>`
      : '<div class="muted" style="margin-top:10px">To type the token here, the server operator must configure the secret vault.</div>'}
    ${info.server_secrets ? `<details style="margin-top:10px"${info.vault_ready ? "" : " open"}><summary>Use a token file of the server</summary>
      <label for="tgRef">Reference</label>
      <input id="tgRef" autocomplete="off" spellcheck="false" style="width:100%" placeholder="secretref://file/telegram-collection-bot-token">
      <div class="muted" style="font-size:12px;margin-top:4px">Only while this server has a single customer.</div></details>` : ""}
    <div class="row" style="margin-top:12px"><button class="sm" data-action="telegramSaveConnection">Save</button><button class="sm ghost" data-action="telegramCancelConnection">Cancel</button></div></div>`;
  $("#tgName").focus();
}

async function telegramSaveConnection() {
  const value = (id) => ($(id) ? $(id).value.trim() : "");
  const name = value("#tgName"), token = value("#tgToken"), ref = value("#tgRef");
  if (!name || !token === !ref) { toast(token && ref ? "Use the token or the file, not both" : "Fill in the name and the bot token", true); return; }
  try {
    await api("POST", "/collection/connections", {name, provider:"telegram", poll_timeout_seconds:20, ...(token ? {bot_token:token} : {bot_token_ref:ref})});
    toast("Telegram connection created. Test it before collection.");
    telegramManage(false);
  } catch (e) { toast(typeof e.detail === "string" ? e.message : "Check the values and try again", true); }
}

async function telegramTestConnection(id) {
  try {
    const result = await api("POST", `/collection/connections/${id}/test`, {activate:true});
    toast(result.ok ? "Telegram Bot API connection verified" : `Connection failed: ${(result.diagnostic && result.diagnostic.code) || "provider_error"}`, !result.ok);
    telegramManage(false);
  } catch (e) { toast(e.message || "Connection test failed", true); }
}

async function telegramToggleConnection(id, enabled) {
  try {
    await api("PATCH", `/collection/connections/${id}`, {enabled: !enabled});
    toast(!enabled ? "Collector enabled" : "Collector disabled");
    telegramManage(false);
  } catch (e) { toast(e.message || "Failed to update connection", true); }
}

async function telegramAddSource(connectionId) {
  const source_ref = prompt("Authorized Telegram chat ID (for example -1001234567890)", "");
  if (!source_ref) return;
  const name = prompt("Source display name", "Authorized Telegram source") || "";
  try {
    await api("POST", `/collection/connections/${connectionId}/sources`, {source_ref, name, kind:"group", enabled:true});
    toast("Authorized source added");
    telegramManage(false);
  } catch (e) { toast(e.message || "Failed to add source", true); }
}

async function telegramToggleSource(id, enabled) {
  try {
    await api("PATCH", `/collection/sources/${id}`, {enabled: !enabled});
    toast(!enabled ? "Source enabled" : "Source paused");
    telegramManage(false);
  } catch (e) { toast(e.message || "Failed to update source", true); }
}

async function telegramVerifySource(connectionId, sourceId) {
  try {
    const issued = await api(
      "POST",
      `/collection/connections/${connectionId}/sources/${sourceId}/verify-request`,
      {ttl_minutes: 30}
    );
    window.prompt(
      "Copy this one-time TF-VERIFY message and send it in the authorized Telegram source before it expires. The plaintext nonce is not stored by ThreatForge.",
      issued.message
    );
    toast(`Verification request #${issued.request_id} is awaiting confirmation`);
  } catch (e) {
    toast(e.message || "Failed to create source verification request", true);
  }
}

// -----------------------------------------------------------------------------
// Integration configuration modal (v0.9.3)
//
// Renders a real form from the descriptor's JSON schema plus a small
// secrets_schema (required/optional). Behaviour:
//
// * Locked (Enterprise 🔒) cards go straight to the upgrade CTA — no modal.
// * Unlocked cards open a modal seeded with any previously stored non-secret
//   config (fetched from GET /integrations/{name}/connections). Secret inputs
//   are always blank; the placeholder tells the operator whether a secret is
//   already on file, but the value never leaves the server.
// * Save posts the form to POST /integrations/{name}/connections; missing
//   required fields surface as 422 with a `missing_fields` list which we turn
//   into a "Configuration required: <fields>" toast rather than a generic
//   error. On 200 we show "Integration configuration saved" and close the
//   modal.
// * Test posts to /integrations/{name}/test and reports ready / not_configured
//   without leaking any credential state.
// -----------------------------------------------------------------------------

// Fields matching these lowercased names are always rendered as password
// inputs regardless of the JSON schema, mirroring the server-side
// _SECRET_KEYS list so a config_schema that accidentally exposes a secret
// name is still masked in the UI.
const _INTG_SECRET_LOOKING = new Set([
  "api_key", "api_token", "token", "secret", "password",
  "client_secret", "auth_key", "private_key",
]);

function _intgIsSecretName(name) {
  return _INTG_SECRET_LOOKING.has(String(name || "").toLowerCase());
}

function _intgFieldOrder(descriptor) {
  const props = (descriptor.config_schema && descriptor.config_schema.properties) || {};
  const required = new Set(descriptor.config_schema && descriptor.config_schema.required || []);
  // Render required first, then optional; stable order otherwise.
  const keys = Object.keys(props);
  keys.sort((a, b) => {
    const ra = required.has(a) ? 0 : 1;
    const rb = required.has(b) ? 0 : 1;
    if (ra !== rb) return ra - rb;
    return 0;
  });
  return keys;
}

function _intgRenderInput(fieldName, schema, currentValue, required) {
  const label = `<label style="margin-top:12px">${esc(fieldName)}${required ? ' <span style="color:var(--red)">*</span>' : ""}</label>`;
  const desc = schema.description
    ? `<div class="muted" style="font-size:12px;margin-top:2px">${esc(schema.description)}</div>`
    : "";
  const dataAttr = `data-intg-field="${esc(fieldName)}" data-intg-type="${esc(schema.type || "string")}"`;
  let input;

  // Enum -> select
  if (Array.isArray(schema.enum) && schema.enum.length) {
    const opts = schema.enum.map(v => {
      const sel = String(v) === String(currentValue ?? "") ? " selected" : "";
      return `<option value="${esc(v)}"${sel}>${esc(v)}</option>`;
    }).join("");
    input = `<select ${dataAttr} style="width:100%">${opts}</select>`;
  } else if (schema.type === "boolean") {
    const checked = currentValue === true ? " checked" : "";
    input = `<label style="display:flex;align-items:center;gap:8px;margin-top:6px">
      <input type="checkbox" ${dataAttr}${checked}> ${esc(schema.description || "Enabled")}</label>`;
    // Boolean already carries its own label
    return `${input}${desc && !schema.description ? desc : ""}`;
  } else if (schema.type === "integer" || schema.type === "number") {
    const val = currentValue == null ? "" : String(currentValue);
    input = `<input type="number" ${dataAttr} value="${esc(val)}" style="width:100%">`;
  } else if (schema.type === "array") {
    const val = Array.isArray(currentValue) ? currentValue.join(", ") : "";
    input = `<input type="text" ${dataAttr} value="${esc(val)}" placeholder="Comma-separated" style="width:100%">`;
  } else {
    const val = currentValue == null ? "" : String(currentValue);
    input = `<input type="text" ${dataAttr} value="${esc(val)}" style="width:100%">`;
  }
  return `${label}${desc}${input}`;
}

const _INTG_SECRET_HELP = { token: "Sent as Authorization: Bearer. Leave blank if the address does not ask for one.",
  secret: "Signs each delivery with HMAC-SHA256, as in the webhooks. Optional.",
  api_token: "Token of an OpenCTI user that only reads.", api_key: "Use a read-only key.",
  "misp_push.api_key": "Key of a MISP user that can write. Do not reuse the read-only key of the import." };

function _intgRenderSecret(fieldName, required, alreadyOnFile, integration) {
  const label = `<label style="margin-top:12px">${esc(fieldName)}${required ? ' <span style="color:var(--red)">*</span>' : ""}</label>`;
  const hint = alreadyOnFile
    ? `<div class="muted" style="font-size:12px;margin-top:2px">A secret is already on file. Leave blank to keep it unchanged.</div>`
    : `<div class="muted" style="font-size:12px;margin-top:2px">${esc(_INTG_SECRET_HELP[`${integration}.${fieldName}`] || _INTG_SECRET_HELP[fieldName] || "")} Never displayed after saving.</div>`;
  const ph = alreadyOnFile ? "•••••••• (on file)" : "";
  return `${label}${hint}<input type="password" autocomplete="off" data-intg-secret="${esc(fieldName)}" placeholder="${esc(ph)}" value="" style="width:100%">`;
}

async function configureIntegration(name, locked) {
  // Locked branch: don't render a form the user can't submit.
  // Emit an empty request just to trigger the 402 + upgrade block the same
  // way the previous version did — this preserves the "Configure (Enterprise)"
  // -> upgrade CTA UX for unlicensed Community.
  if (locked) {
    try {
      const headers = SUPPORT_TENANT ? { "X-Tenant-Id": String(SUPPORT_TENANT.id) } : {};
      const fallback = "This premium integration requires a ThreatForge Enterprise license.";
      const res = await fetch(`/integrations/${encodeURIComponent(name)}/connections`, {
        method: "POST", credentials: "same-origin",
        headers: { ...headers, "Content-Type": "application/json" }, body: "{}",
      });
      let data = {};
      try { data = await res.json(); } catch (_) { data = {}; }
      toast(enterpriseUpgradeMessage(data, fallback), true);
    } catch (e) { toast(e.message || "Configuration failed", true); }
    return;
  }

  // Unlocked: fetch descriptor + current stored row (may be null).
  let descriptor, current;
  try {
    descriptor = await api("GET", `/integrations/${encodeURIComponent(name)}`);
  } catch (e) {
    // Descriptor GET is viewer+; 402 means the licence dropped between the
    // catalog fetch and the click — treat like the locked branch.
    if (e.status === 402) { toast(enterpriseUpgradeMessage(e.detail || {}, "This premium integration requires a ThreatForge Enterprise license."), true); return; }
    toast(e.message || "Failed to load integration", true);
    return;
  }
  try {
    current = await api("GET", `/integrations/${encodeURIComponent(name)}/connections`);
  } catch (e) {
    // 402 here means the licence gate rejected the read — treat like locked.
    if (e.status === 402) { toast(enterpriseUpgradeMessage(e.detail || {}, "This premium integration requires a ThreatForge Enterprise license."), true); return; }
    // Any other failure: proceed with an empty prefill; the operator can
    // still configure from scratch.
    current = null;
  }
  _intgRenderModal(descriptor, current);
}

function _intgRenderModal(descriptor, current) {
  const name = descriptor.name;
  const configSchema = descriptor.config_schema || {};
  const props = configSchema.properties || {};
  const required = new Set(configSchema.required || []);
  const secretsSchema = descriptor.secrets_schema || { required: [], optional: [] };
  const storedConfig = (current && current.config) || {};
  const storedSecrets = (current && current.secrets_metadata) || {};
  // Before 0.13.0 a key was marked as saved without being kept: ready tells the truth.
  const onFile = Boolean(current && current.ready);

  const fieldOrder = _intgFieldOrder(descriptor);
  const configHtml = fieldOrder.map(f => {
    // Secret-looking fields inside config_schema get rendered as passwords.
    if (_intgIsSecretName(f)) {
      return _intgRenderSecret(f, required.has(f), Boolean(storedSecrets[f]) && onFile, descriptor.name);
    }
    return _intgRenderInput(f, props[f] || {}, storedConfig[f] ?? (props[f] || {}).default, required.has(f));
  }).join("");

  const allSecrets = [
    ...secretsSchema.required.map(s => [s, true]),
    ...secretsSchema.optional.map(s => [s, false]),
  ];
  const secretsHtml = allSecrets.map(([s, req]) =>
    _intgRenderSecret(s, req, Boolean(storedSecrets[s]) && onFile, descriptor.name)
  ).join("");

  const readyBadge = current && current.ready
    ? '<span style="color:var(--green);font-size:12px;border:1px solid var(--green);border-radius:10px;padding:1px 8px;margin-left:8px">Ready</span>'
    : (current ? '<span class="muted" style="font-size:12px;border:1px solid var(--line);border-radius:10px;padding:1px 8px;margin-left:8px">Not configured</span>' : "");

  const caps = (descriptor.capabilities || []).map(c => `<code style="font-size:11px;background:var(--panel2);border:1px solid var(--line);border-radius:4px;padding:1px 5px;margin:0 4px 4px 0;display:inline-block">${esc(c)}</code>`).join("");

  // Backdrop + centered panel, matching the app's existing dark theme.
  // No inline event handlers — CSP forbids them (script-src 'self'). Backdrop
  // close is wired below in JS by listening for a click whose target IS the
  // backdrop element itself.
  const html = `
    <div id="intgModalBackdrop" style="position:fixed;inset:0;background:rgba(0,0,0,0.55);z-index:10000;display:flex;align-items:center;justify-content:center;padding:20px">
      <div id="intgModal" role="dialog" aria-labelledby="intgModalTitle" style="background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:24px;max-width:520px;width:100%;max-height:90vh;overflow:auto">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <h3 id="intgModalTitle" style="margin:0">Configure ${esc(descriptor.title)}${readyBadge}</h3>
          <button class="sm ghost" data-action="integrationModalClose" aria-label="Close">✕</button>
        </div>
        <div class="muted" style="font-size:13px;margin-top:6px">${esc(descriptor.description || "")}</div>
        <div style="margin-top:6px">${caps}</div>
        <form id="intgModalForm" style="margin-top:8px">
          ${configHtml}
          ${secretsHtml ? `<div style="margin-top:16px;padding-top:12px;border-top:1px solid var(--line)"><b style="font-size:13px">Credentials</b></div>${secretsHtml}` : ""}
          <div id="intgModalError" class="err" style="min-height:18px"></div>
          <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:16px">
            <button type="button" class="sm ghost" data-action="integrationModalClose">Cancel</button>
            <button type="button" class="sm ghost" data-action="integrationModalTest" data-name="${esc(name)}">Test connection</button>
            <button type="button" class="sm" data-action="integrationModalSave" data-name="${esc(name)}">Save</button>
          </div>
        </form>
      </div>
    </div>`;

  const holder = document.createElement("div");
  holder.innerHTML = html;
  const backdrop = holder.firstElementChild;
  document.body.appendChild(backdrop);

  // Backdrop click (target === backdrop, not any descendant) closes the modal.
  // The buttons inside use data-action and go through the delegated click
  // dispatcher above; we don't stop propagation, so their data-action fires
  // first and their handler tears the modal down.
  backdrop.addEventListener("click", (ev) => {
    if (ev.target === backdrop) integrationModalClose();
  });

  // Submit handler on the form so Enter in a text input doesn't reload the
  // page — inline onsubmit is CSP-forbidden.
  const form = backdrop.querySelector("#intgModalForm");
  if (form) form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    integrationModalSave(name);
  });

  // Focus the first non-hidden input so keyboard-first users get a sane entry point.
  const first = document.querySelector('#intgModalForm input:not([type=hidden]), #intgModalForm select');
  if (first) first.focus();
}

function integrationModalClose() {
  const bd = document.getElementById("intgModalBackdrop");
  if (bd) bd.remove();
}

function _intgCollectPayload() {
  const form = document.getElementById("intgModalForm");
  if (!form) return {};
  const payload = {};

  // Non-secret fields.
  form.querySelectorAll("[data-intg-field]").forEach(inp => {
    const field = inp.dataset.intgField;
    const type = inp.dataset.intgType;
    if (inp.type === "checkbox") {
      payload[field] = inp.checked;
      return;
    }
    const raw = (inp.value || "").trim();
    if (raw === "") return;  // omit -> backend treats as missing
    if (type === "integer") { const n = parseInt(raw, 10); if (!Number.isNaN(n)) payload[field] = n; return; }
    if (type === "number")  { const n = parseFloat(raw);  if (!Number.isNaN(n)) payload[field] = n; return; }
    if (type === "array")   { payload[field] = raw.split(",").map(s => s.trim()).filter(Boolean); return; }
    payload[field] = raw;
  });

  // Secret fields — only include when the operator actually typed a value
  // this turn. Blank means "keep whatever is on file server-side."
  form.querySelectorAll("[data-intg-secret]").forEach(inp => {
    const raw = inp.value || "";
    if (raw === "") return;
    payload[inp.dataset.intgSecret] = raw;
  });

  return payload;
}

function _intgSetError(msg) {
  const el = document.getElementById("intgModalError");
  if (el) el.textContent = msg || "";
}

function _intgClearSecretInputs() {
  const form = document.getElementById("intgModalForm");
  if (!form) return;
  // Wipe every value the operator just typed from the DOM so it isn't left
  // in memory beyond the request that used it. New placeholder reflects
  // that a secret is now on file.
  form.querySelectorAll("[data-intg-secret]").forEach(inp => {
    inp.value = "";
    inp.placeholder = "•••••••• (on file)";
  });
}

async function integrationModalSave(name) {
  _intgSetError("");
  const payload = _intgCollectPayload();
  try {
    const headers = SUPPORT_TENANT ? { "X-Tenant-Id": String(SUPPORT_TENANT.id) } : {};
    const res = await fetch(`/integrations/${encodeURIComponent(name)}/connections`, {
      method: "POST", credentials: "same-origin",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    let data = {};
    try { data = await res.json(); } catch (_) { data = {}; }

    if (res.ok) {
      // Discard whatever the operator typed in secret inputs from the DOM
      // and close. The response never contained secret values in the first
      // place — only presence markers — but zeroing the inputs is defence
      // in depth against a mis-configured browser extension reading them.
      _intgClearSecretInputs();
      toast("Integration configuration saved");
      integrationModalClose();
      // Optional: refresh the catalogue in the background if that view is up.
      if (typeof viewIntegrations === "function" && document.querySelector("#intgList")) {
        viewIntegrations();
      }
      return;
    }

    if (res.status === 422) {
      const detail = (data && data.detail) || {};
      const missing = Array.isArray(detail.missing_fields) ? detail.missing_fields : [];
      const msg = missing.length
        ? `Configuration required: ${missing.join(", ")}`
        : (detail.message || "Configuration required.");
      _intgSetError(msg);
      toast(msg, true);
      return;
    }

    if (res.status === 402) {
      const msg = enterpriseUpgradeMessage(data, "This premium integration requires a ThreatForge Enterprise license.");
      _intgSetError(msg);
      toast(msg, true);
      return;
    }

    const fallback = (data && data.detail && (data.detail.message || data.detail)) || `Error ${res.status}`;
    _intgSetError(String(fallback));
    toast(String(fallback), true);
  } catch (e) {
    _intgSetError(e.message || "Save failed");
    toast(e.message || "Save failed", true);
  }
}

async function integrationModalTest(name) {
  _intgSetError("");
  try {
    const headers = SUPPORT_TENANT ? { "X-Tenant-Id": String(SUPPORT_TENANT.id) } : {};
    const res = await fetch(`/integrations/${encodeURIComponent(name)}/test`, {
      method: "POST", credentials: "same-origin",
      headers: { ...headers, "Content-Type": "application/json" }, body: "{}",
    });
    let data = {};
    try { data = await res.json(); } catch (_) { data = {}; }
    if (res.status === 402) {
      toast(enterpriseUpgradeMessage(data, "This premium integration requires a ThreatForge Enterprise license."), true);
      return;
    }
    if (!res.ok) { toast(`Error ${res.status}`, true); return; }
    const ok = data && data.status === "ready";
    if (!ok && data.error_code) _intgSetError(_INTG_ERRORS[data.error_code] || data.message);
    toast(data.message || (ok ? "Connection ready." : "Configuration required."), !ok);
  } catch (e) {
    toast(e.message || "Test failed", true);
  }
}

// ---------- exposure monitoring (DRP) ----------
let EXPOSURE_TAB = "dashboard";
const EXPF = { type: "", status: "" };
let LAST_IMPORT = null;
const ASSET_TYPES_UI = ["identity", "email", "domain", "keyword", "secret_pattern", "repo", "ip_range"];
const CRIT_UI = ["low", "medium", "high", "critical"];
const EXP_TYPES_UI = [["identity_exposure", "Identity"], ["credential_exposure", "Credential"]];
const EXP_STATUS_UI = ["new", "triaging", "confirmed", "mitigated", "closed", "false_positive", "duplicate"];
const PARSERS_UI = [["combolist", "Combolist (email:password)"], ["csv_generic", "Generic CSV"], ["json_findings", "JSON findings"]];

function _svgBars(rows) {
  const w = 280, h = 24, gap = 9, labelW = 66;
  const barW = w - labelW - 44;
  const max = Math.max(1, ...rows.map(r => r[1]));
  const height = rows.length * (h + gap);
  const bars = rows.map((r, i) => {
    const y = i * (h + gap);
    const bw = Math.round(barW * r[1] / max);
    return `<text x="0" y="${y + h / 2 + 4}" font-size="12" fill="#888">${esc(r[0])}</text>`
      + `<rect x="${labelW}" y="${y}" width="${bw}" height="${h}" rx="4" fill="${r[2]}"></rect>`
      + `<text x="${labelW + bw + 6}" y="${y + h / 2 + 4}" font-size="12" fill="currentColor">${esc(r[1])}</text>`;
  }).join("");
  return `<svg viewBox="0 0 ${w} ${height}" width="100%" style="margin-top:8px;max-width:${w}px">${bars}</svg>`;
}

function _riskBandOf(f) {
  const b = f.detail && f.detail.risk_breakdown && f.detail.risk_breakdown.band;
  if (b) return b;
  const s = f.risk_score || 0;
  return s >= 90 ? "critical" : s >= 70 ? "high" : s >= 40 ? "medium" : "low";
}

// ----- lightweight identifier overlap for the dashboard's "Top Exposed
// Assets" widget. Mirrors the email/domain matching used by the backend
// Correlation Engine (app/correlation.py) so that assets linked to a finding
// only through correlation (no direct asset_id FK yet) still show up here,
// matching what the Correlate graph already displays for that finding. -----
function _domainOfEmail(email) {
  const e = String(email || "").trim().toLowerCase();
  const at = e.indexOf("@");
  return at >= 0 ? e.slice(at + 1) : null;
}

function _findingIdentifiers(f) {
  const d = (f && f.detail) || {};
  const emails = new Set(), domains = new Set();
  if (d.email) {
    emails.add(String(d.email).trim().toLowerCase());
    const dom = _domainOfEmail(d.email);
    if (dom) domains.add(dom);
  }
  if (d.domain) domains.add(String(d.domain).trim().toLowerCase());
  for (const k of ["subdomain", "host"]) {
    if (d[k]) domains.add(String(d[k]).trim().toLowerCase());
  }
  if (d.url) {
    try { domains.add(new URL(d.url).hostname.toLowerCase()); } catch (_) { /* malformed URL, ignore */ }
  }
  return { emails, domains };
}

function _assetIdentifiers(a) {
  const v = String((a && a.value) || "").trim().toLowerCase();
  const emails = new Set(), domains = new Set();
  if (v.includes("@")) {
    emails.add(v);
    const dom = _domainOfEmail(v);
    if (dom) domains.add(dom);
  } else if (a.asset_type === "domain" || v.includes(".")) {
    domains.add(v);
  }
  return { emails, domains };
}

function _hasOverlap(idsA, idsB) {
  for (const e of idsA.emails) if (idsB.emails.has(e)) return true;
  for (const d of idsA.domains) if (idsB.domains.has(d)) return true;
  return false;
}

async function loadExposureDashboard() {
  const box = $("#expBody");
  if (!box) return;
  box.innerHTML = '<span class="muted">loading…</span>';
  let findings = [], assets = [], cases = [];
  try {
    [findings, assets, cases] = await Promise.all([
      api("GET", "/exposure/findings"),
      api("GET", "/exposure/assets"),
      api("GET", "/cases").catch(() => []),
    ]);
  } catch (e) { box.innerHTML = `<span class="muted">${esc(e.message)}</span>`; return; }

  const today = new Date().toISOString().slice(0, 10);
  const total = findings.length;
  const highRisk = findings.filter(f => ["high", "critical"].includes(_riskBandOf(f))).length;
  const creds = findings.filter(f => f.exposure_type === "credential_exposure").length;
  const newToday = findings.filter(f => (f.created_at || "").slice(0, 10) === today).length;
  const openCases = cases.filter(c => !["closed", "false_positive"].includes(c.status)).length;

  // Precompute asset identifiers once (skip keyword/secret_pattern/etc — they
  // don't have an email/domain shape to match against).
  const assetIds = assets.map(a => ({ asset: a, ids: _assetIdentifiers(a) }));

  const byAsset = {};
  const bump = (assetId, riskScore) => {
    const a = byAsset[assetId] || { count: 0, max: 0 };
    a.count++; a.max = Math.max(a.max, riskScore || 0);
    byAsset[assetId] = a;
  };
  findings.forEach(f => {
    const linkedAssetIds = new Set();
    if (f.asset_id) linkedAssetIds.add(f.asset_id);
    // Correlation-based link: same email/domain as a monitored asset, even
    // without a direct asset_id FK on the finding — matches what the
    // Correlate graph already shows for this finding.
    const fIds = _findingIdentifiers(f);
    if (fIds.emails.size || fIds.domains.size) {
      for (const { asset, ids } of assetIds) {
        if (!linkedAssetIds.has(asset.id) && _hasOverlap(fIds, ids)) linkedAssetIds.add(asset.id);
      }
    }
    linkedAssetIds.forEach(assetId => bump(assetId, f.risk_score));
  });
  const label = {}; assets.forEach(a => { label[a.id] = a.label; });
  const topAssets = Object.entries(byAsset)
    .map(([id, v]) => ({ id, label: label[id] || ("asset #" + id), count: v.count, max: v.max }))
    .sort((a, b) => b.count - a.count || b.max - a.max).slice(0, 5);

  const bands = { low: 0, medium: 0, high: 0, critical: 0 };
  findings.forEach(f => { bands[_riskBandOf(f)]++; });

  const card = (n, lbl, color) => `<div class="panel" style="text-align:center;min-width:130px;flex:1">
    <div style="font-size:30px;font-weight:800;color:${color || "var(--txt)"}">${esc(n)}</div>
    <div class="muted" style="font-size:12px">${esc(lbl)}</div></div>`;
  const bars = _svgBars([
    ["low", bands.low, "#2e7d32"], ["medium", bands.medium, "#b8860b"],
    ["high", bands.high, "#d9772e"], ["critical", bands.critical, "#c0392b"],
  ]);
  const topHtml = topAssets.length ? topAssets.map(a =>
    `<div style="display:flex;justify-content:space-between;gap:10px;padding:5px 0;border-bottom:1px solid var(--line)">
      <span>${esc(a.label)}</span>
      <span class="muted" style="font-size:12px">${esc(a.count)} findings · max risk ${esc(a.max)}</span></div>`).join("")
    : '<span class="muted">No asset-linked findings yet.</span>';

  box.innerHTML = `
    <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px">
      ${card(total, "Total Findings")}
      ${card(highRisk, "Critical / High Risk", "#c0392b")}
      ${card(creds, "Credential Leaks", "#d9772e")}
      ${card(newToday, "New Today", "#2f6fb0")}
      ${card(openCases, "Open Cases", "#b8860b")}
    </div>
    <div style="display:flex;gap:14px;flex-wrap:wrap">
      <div class="panel" style="flex:1;min-width:280px"><b>Findings by risk band</b>${bars}</div>
      <div class="panel" style="flex:1;min-width:280px"><b>Top Exposed Assets</b>
        <div style="margin-top:8px">${topHtml}</div></div>
    </div>`;
}

function viewExposure() {
  const m = $("#main");
  const tab = (t, label) => `<button class="sm ${EXPOSURE_TAB === t ? "" : "ghost"}" data-action="expTab" data-name="${t}">${esc(label)}</button>`;
  m.innerHTML = `<h2 class="title">Exposure Monitoring</h2>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px">
      ${tab("dashboard", "Dashboard")}${tab("findings", "Findings")}${tab("assets", "Monitored Assets")}${tab("imports", "Imports")}${tab("timeline", "Timeline")}
    </div>
    <div id="expBody">loading…</div>`;
  renderExposureTab();
}

function renderExposureTab() {
  if (EXPOSURE_TAB === "dashboard") return loadExposureDashboard();
  if (EXPOSURE_TAB === "assets") return loadExposureAssets();
  if (EXPOSURE_TAB === "imports") return loadExposureImports();
  if (EXPOSURE_TAB === "timeline") return loadTenantTimeline();
  return loadExposureFindings();
}

function exposureTab(name) { EXPOSURE_TAB = name; viewExposure(); }

function _pill(text, bg, fg, title) {
  return `<span${title ? ` title="${esc(title)}"` : ""} style="display:inline-block;background:${bg};color:${fg};border-radius:10px;padding:1px 8px;font-size:12px;font-weight:600;line-height:1.5">${esc(text)}</span>`;
}

const _SEV_COLOR = { low: "#2e7d32", medium: "#b8860b", high: "#d9772e", critical: "#c0392b" };
const _STATUS_COLOR = {
  new: "#2f6fb0", triaging: "#b8860b", confirmed: "#c0392b", mitigated: "#2e7d32",
  closed: "#555", false_positive: "#555", duplicate: "#555",
};

function sevBadge(sev) { return _pill(sev, _SEV_COLOR[sev] || "#555", "#fff", "Severity"); }
function statusBadge(st) { return _pill(st, _STATUS_COLOR[st] || "#555", "#fff", "Status"); }

// ----- risk score (explainable) -----
const _RISK_COLOR = { low: "#2e7d32", medium: "#b8860b", high: "#d9772e", critical: "#c0392b" };

function _hasBreakdown(f) {
  return !!(f.detail && f.detail.risk_breakdown && f.detail.risk_breakdown.factors);
}

function riskBadgeMarkup(id, score, band) {
  const c = _RISK_COLOR[band] || "#555";
  return `<button id="riskbadge_${esc(id)}" data-action="expRisk" data-id="${esc(id)}" title="Risk score — click for breakdown"
      style="border:none;cursor:pointer;background:${c};color:#fff;border-radius:8px;padding:5px 12px;text-align:center;min-width:66px">
      <div style="font-size:22px;font-weight:800;line-height:1">${esc(score)}</div>
      <div style="font-size:10px;letter-spacing:.5px">${esc((band || "").toUpperCase())}</div></button>`;
}

function riskBadge(f) {
  if (_hasBreakdown(f)) {
    const bd = f.detail.risk_breakdown;
    return riskBadgeMarkup(f.id, bd.score != null ? bd.score : f.risk_score, bd.band || "");
  }
  // sem breakdown embutido (finding antigo): placeholder; hidratado via /risk
  return riskBadgeMarkup(f.id, "\u2026", "");
}

async function hydrateRisk(id) {
  try {
    const bd = await api("GET", `/exposure/findings/${id}/risk`);
    const badge = $("#riskbadge_" + id);
    if (badge) {
      badge.style.background = _RISK_COLOR[bd.band] || "#555";
      badge.innerHTML = `<div style="font-size:22px;font-weight:800;line-height:1">${esc(bd.score)}</div>`
        + `<div style="font-size:10px;letter-spacing:.5px">${esc((bd.band || "").toUpperCase())}</div>`;
    }
    const el = $("#riskbd_" + id);
    if (el) el.innerHTML = riskBreakdownHtml(bd);
  } catch (_) { /* silencioso */ }
}

function riskBreakdownHtml(bd) {
  if (!bd || !bd.factors || !bd.factors.length) return '<span class="muted">No risk factors available.</span>';
  const rows = bd.factors.map(x => `<div style="display:flex;justify-content:space-between;gap:12px;font-size:13px">
      <span><b>+${esc(x.points)}</b> ${esc(x.value || x.label)}${x.reason ? ` <span class="muted">(${esc(x.reason)})</span>` : ""}</span>
      <span class="muted" style="font-size:11px">${esc(x.label)}</span></div>`).join("");
  return `<div style="margin-top:8px;border-top:1px solid var(--line);padding-top:6px">
    <b>Risk breakdown</b><div style="margin-top:4px;display:flex;flex-direction:column;gap:2px">${rows}</div>
    <div style="border-top:1px solid var(--line);margin-top:6px;padding-top:4px;text-align:right;font-size:15px"><b>${esc(bd.score)}</b> <span class="muted" style="font-size:12px">${esc((bd.band || "").toUpperCase())}</span></div></div>`;
}

function toggleRiskBreakdown(id) {
  const el = $("#riskbd_" + id);
  if (el) el.style.display = el.style.display === "none" ? "block" : "none";
}

// ----- timeline -----
const _TL_ICON = { exposure: "\ud83d\udd11", case: "\ud83d\udcc1", brand: "\ud83d\udee1\ufe0f", integration: "\ud83d\udd0c", audit: "\u2022" };
let TL_SOURCE = "";

function renderTimeline(evs) {
  if (!evs || !evs.length) return '<span class="muted">No events.</span>';
  return `<div style="display:flex;flex-direction:column;gap:5px;margin-top:6px">` + evs.map(e => {
    const ts = e.ts || "";
    const when = ts.slice(0, 10) + " " + ts.slice(11, 16);
    const sev = e.severity ? " " + sevBadge(e.severity) : "";
    return `<div style="display:flex;gap:8px;align-items:baseline">
      <span class="muted" style="font-size:11px;min-width:104px">${esc(when)}</span>
      <span>${_TL_ICON[e.source] || "\u2022"}</span>
      <span style="font-size:13px">${esc(e.title)}</span>${sev}
      <span class="muted" style="font-size:11px">${esc(e.actor)}</span></div>`;
  }).join("") + `</div>`;
}

async function toggleFindingTimeline(id) {
  const box = $("#tl_" + id);
  if (!box) return;
  if (box.style.display === "block") { box.style.display = "none"; return; }
  box.style.display = "block";
  box.innerHTML = '<span class="muted">loading…</span>';
  try { box.innerHTML = renderTimeline(await api("GET", `/timeline?scope=finding:${id}`)); }
  catch (e) { box.innerHTML = `<span class="muted">${esc(e.message)}</span>`; }
}

async function loadTenantTimeline() {
  const box = $("#expBody");
  if (!box) return;
  let evs = [], srcs = [];
  try { evs = await api("GET", "/timeline?scope=tenant&limit=200"); }
  catch (e) { box.innerHTML = `<span class="muted">${esc(e.message)}</span>`; return; }
  try { srcs = await api("GET", "/timeline/sources"); } catch (_) { srcs = []; }
  const chips = [""].concat(srcs).map(sn =>
    `<button class="sm ${TL_SOURCE === sn ? "" : "ghost"}" data-action="tlFilter" data-name="${esc(sn)}">${sn ? esc(sn) : "all"}</button>`).join(" ");
  const filtered = TL_SOURCE ? evs.filter(e => e.source === TL_SOURCE) : evs;
  box.innerHTML = `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px">${chips}</div>
    <div class="panel">${renderTimeline(filtered)}</div>`;
}

function tlSourceFilter(name) { TL_SOURCE = name; loadTenantTimeline(); }

function admiraltyBadge(f) {
  const relRank = "ABCDEF".indexOf(f.source_reliability) + 1 || 6;
  const credRank = Number(f.info_credibility) || 6;
  let bg = "#8a4b4b";  // weak (E/F, 5/6)
  if (relRank <= 2 && credRank <= 2) bg = "#2e7d32";        // strong
  else if (relRank <= 4 && credRank <= 4) bg = "#b8860b";   // medium
  return _pill(`${f.source_reliability}${f.info_credibility}`, bg, "#fff",
    "Admiralty Code — source reliability (A–F) / info credibility (1–6)");
}

// rótulos amigáveis + ícones para os campos do detail
const _FIELD_META = {
  email: ["\u2709\ufe0f", "Email"], domain: ["\ud83c\udf10", "Domain"],
  url: ["\ud83d\udd17", "URL"], url_defanged: ["\ud83d\udd17", "URL"],
  person_label: ["\ud83d\udc64", "Person"], platform: ["\ud83d\udccd", "Platform"],
  exposure_kind: ["\ud83c\udff7\ufe0f", "Kind"],
  password_masked: ["\ud83d\udd11", "Password (masked)"],
  password_ref: ["#\ufe0f\u20e3", "Password reference"],
  password_seen: ["\ud83d\udd13", "Public breaches"],
  secret_masked: ["\ud83d\udd11", "Secret (masked)"],
  fingerprint: ["#\ufe0f\u20e3", "Secret fingerprint"],
  stealer_family: ["\ud83e\udda0", "Stealer"], breach_name: ["\ud83d\udca5", "Breach"],
  line_source: ["\ud83d\udcc4", "Source line"], sightings: ["\ud83d\udc41\ufe0f", "Sightings"],
};
const _FIELD_ORDER = ["person_label", "email", "domain", "url", "url_defanged", "platform",
  "exposure_kind", "password_masked", "password_seen", "password_ref", "secret_masked", "fingerprint",
  "stealer_family", "breach_name", "line_source", "sightings"];

// Fields that already have a dedicated, richer renderer elsewhere and must
// never be dumped as a raw string here (that's how "[object Object]" leaked
// into Exposure > Findings: risk_breakdown is {score, band, factors}).
const _DETAIL_HIDDEN_FIELDS = new Set(["risk_breakdown", "password_checked_at"]);

function passwordSeenText(count) {
  const n = Number(count) || 0;
  return n ? `password seen ${n.toLocaleString("en-US")} time${n === 1 ? "" : "s"}` : "password not found";
}

// Safe scalar/object/array formatter used by prettyDetail. Never returns
// "[object Object]": objects are rendered as "key: value" pairs, arrays as
// comma-joined items, empty/null as an explicit placeholder.
function formatDetailValue(value) {
  if (value === null || value === undefined) return "—";
  if (Array.isArray(value)) {
    if (!value.length) return "—";
    return value.map(v => (v !== null && typeof v === "object") ? formatDetailValue(v) : String(v)).join(", ");
  }
  if (typeof value === "object") {
    const entries = Object.entries(value);
    if (!entries.length) return "—";
    return entries.map(([k, v]) =>
      `${k}: ${(v !== null && typeof v === "object") ? formatDetailValue(v) : String(v)}`).join(", ");
  }
  return String(value);
}

function prettyDetail(detail) {
  const d = detail || {};
  if (d.origin === "intelligence_analysis") return intelFindingDetail(d);
  const keys = Object.keys(d).filter(k => !_DETAIL_HIDDEN_FIELDS.has(k));
  const ordered = _FIELD_ORDER.filter(k => k in d && keys.includes(k))
    .concat(keys.filter(k => !_FIELD_ORDER.includes(k)));
  if (!ordered.length) return '<span class="muted">no detail</span>';
  const items = ordered.map(k => {
    const meta = _FIELD_META[k] || ["\u2022", _words(k)];
    const mono = (k.includes("hash") || k.includes("sha") || k === "fingerprint" || k === "password_ref")
      ? "font-family:monospace;font-size:11px" : "";
    return `<div style="display:flex;gap:6px;align-items:baseline;min-width:210px">
      <span>${meta[0]}</span>
      <span class="muted" style="font-size:12px">${esc(meta[1])}</span>
      <span style="${mono}">${esc(k === "password_seen" ? passwordSeenText(d[k]) : formatDetailValue(d[k]))}</span></div>`;
  }).join("");
  return `<div style="display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:4px">${items}</div>`;
}

async function loadExposureFindings() {
  const box = $("#expBody");
  if (!box) return;
  const qs = [];
  if (EXPF.type) qs.push(`exposure_type=${encodeURIComponent(EXPF.type)}`);
  if (EXPF.status) qs.push(`status=${encodeURIComponent(EXPF.status)}`);
  let rows = [];
  try { rows = await api("GET", `/exposure/findings${qs.length ? "?" + qs.join("&") : ""}`); }
  catch (e) { box.innerHTML = `<span class="muted">${esc(e.message)}</span>`; return; }
  const typeOpts = ['<option value="">all types</option>']
    .concat(EXP_TYPES_UI.map(t => `<option value="${t[0]}" ${EXPF.type === t[0] ? "selected" : ""}>${esc(t[1])}</option>`)).join("");
  const statusOpts = ['<option value="">all status</option>']
    .concat(EXP_STATUS_UI.map(st => `<option value="${st}" ${EXPF.status === st ? "selected" : ""}>${esc(st)}</option>`)).join("");
  const filters = `<div style="display:flex;gap:8px;align-items:end;flex-wrap:wrap;margin-bottom:10px">
    <div><label>Type</label><select id="expf_type" style="min-width:150px">${typeOpts}</select></div>
    <div><label>Status</label><select id="expf_status" style="min-width:140px">${statusOpts}</select></div>
    <button class="sm" data-action="expApplyFilters">Apply</button>
  </div>`;
  const canTri = can("analyst");
  rows.sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
  const cards = rows.length ? rows.map(f => {
    const triage = canTri && !["closed", "false_positive", "duplicate"].includes(f.status) ? `
      <div style="display:flex;gap:6px;align-items:end;flex-wrap:wrap;margin-top:8px">
        <div><label>Status</label>${selectHtml("tri_status_" + f.id, EXP_STATUS_UI, f.status, false)}</div>
        <div><label>Severity</label>${selectHtml("tri_sev_" + f.id, CRIT_UI, f.severity, false)}</div>
        <button class="sm" data-action="expTriage" data-id="${esc(f.id)}">Save</button>
        <button class="sm ghost" data-action="expOpenCase" data-id="${esc(f.id)}">Open case</button>
      </div>` : (canTri ? `<div style="margin-top:8px"><button class="sm ghost" data-action="expOpenCase" data-id="${esc(f.id)}">Open case</button></div>` : "");
    const bd = (f.detail && f.detail.risk_breakdown) || null;
    return `<div class="panel" style="margin-bottom:8px">
      <div style="display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap">
        <div style="flex:1;min-width:200px">
          <b>${esc(f.title)}</b>
          <div style="display:flex;gap:6px;align-items:center;margin-top:4px;flex-wrap:wrap">${admiraltyBadge(f)} ${sevBadge(f.severity)} ${statusBadge(f.status)} <span class="muted" style="font-size:12px">${esc(f.exposure_type)}</span></div>
        </div>
        ${riskBadge(f)}
      </div>
      <div id="riskbd_${esc(f.id)}" style="display:none">${riskBreakdownHtml(bd)}</div>
      <div style="margin-top:6px">${prettyDetail(f.detail)}</div>
      <div class="muted" style="font-size:11px;margin-top:4px">source: ${esc(f.source)} · ${esc((f.created_at || "").slice(0, 16).replace("T", " "))}${f.ingest_id ? " · ingest #" + esc(f.ingest_id) : ""}</div>
      <div style="margin-top:6px;display:flex;gap:6px;flex-wrap:wrap">
        <button class="sm ghost" data-action="expTimeline" data-id="${esc(f.id)}">Timeline</button>
        <button class="sm ghost" data-action="expCorrelate" data-id="${esc(f.id)}">Correlate</button>
      </div>
      <div id="tl_${esc(f.id)}" style="display:none"></div>
      <div id="cor_${esc(f.id)}" style="display:none"></div>
      ${triage}
    </div>`;
  }).join("") : '<span class="muted">No exposure findings.</span>';
  box.innerHTML = filters + cards;
  rows.forEach(f => { if (!_hasBreakdown(f)) hydrateRisk(f.id); });
}

function applyExposureFilters() {
  const t = $("#expf_type"); const st = $("#expf_status");
  EXPF.type = t ? t.value : ""; EXPF.status = st ? st.value : "";
  loadExposureFindings();
}

async function triageExposure(id) {
  const st = $("#tri_status_" + id); const sv = $("#tri_sev_" + id);
  const body = {};
  if (st) body.status = st.value;
  if (sv) body.severity = sv.value;
  try { await api("PATCH", `/exposure/findings/${id}`, body); toast("Finding updated"); loadExposureFindings(); }
  catch (e) { toast(e.message, true); }
}

async function openCaseFromExposure(id) {
  try {
    const r = await api("POST", `/exposure/findings/${id}/case`);
    toast(`Case #${r.case_id} opened`);
    navigate("cases");
  } catch (e) { toast(e.message, true); }
}

async function loadExposureAssets() {
  const box = $("#expBody");
  if (!box) return;
  let rows = [];
  try { rows = await api("GET", "/exposure/assets"); }
  catch (e) { box.innerHTML = `<span class="muted">${esc(e.message)}</span>`; return; }
  const cards = rows.length ? rows.map(a => `<div class="panel" style="margin-bottom:8px">
      <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;flex-wrap:wrap">
        <b>${esc(a.label)}</b>
        <span class="muted" style="font-size:12px">${esc(a.asset_type)} · ${esc(a.criticality)}${a.active ? "" : " · inactive"}</span>
      </div>
      <div style="margin-top:4px">${esc(a.value)} <span class="muted" style="font-size:11px">(hash ${esc((a.value_hash || "").slice(0, 12))}…)</span></div>
      ${a.consent_ref ? `<div class="muted" style="font-size:11px;margin-top:2px">consent: ${esc(a.consent_ref)}</div>` : ""}
    </div>`).join("") : '<span class="muted">No monitored assets yet.</span>';
  const form = can("admin") ? `<div class="panel" style="margin-bottom:12px">
      <b>Add monitored asset</b>
      <div class="srow2" style="margin-top:8px">
        <div><label>Type</label>${selectHtml("ma_type", ASSET_TYPES_UI, "identity", false)}</div>
        <div><label>Criticality</label>${selectHtml("ma_crit", CRIT_UI, "medium", false)}</div>
      </div>
      <label>Label</label><input id="ma_label" style="width:100%" placeholder="e.g. CEO – Jane Doe">
      <label>Value</label><input id="ma_value" style="width:100%" placeholder="email / domain / handle">
      <label>Consent reference (LGPD/GDPR, for identities)</label><input id="ma_consent" style="width:100%" placeholder="e.g. DPA-2026-001">
      <div style="margin-top:8px"><button data-action="expAssetAdd">Add asset</button></div>
      <div class="err" id="ma_err"></div>
    </div>` : "";
  box.innerHTML = form + cards;
}

async function addExposureAsset() {
  const errEl = $("#ma_err");
  if (errEl) errEl.textContent = "";
  const body = {
    asset_type: $("#ma_type").value, criticality: $("#ma_crit").value,
    label: $("#ma_label").value.trim(), value: $("#ma_value").value.trim(),
    consent_ref: ($("#ma_consent").value.trim() || null),
  };
  if (!body.label || !body.value) { if (errEl) errEl.textContent = "Label and value are required."; return; }
  try { await api("POST", "/exposure/assets", body); toast("Asset added"); loadExposureAssets(); }
  catch (e) { if (errEl) errEl.textContent = e.message; }
}

function importSummaryPanel() {
  const b = LAST_IMPORT;
  if (!b) return "";
  const stat = (n, label, color) => `<div style="text-align:center;min-width:74px">
    <div style="font-size:22px;font-weight:700;color:${color}">${esc(n)}</div>
    <div class="muted" style="font-size:11px">${esc(label)}</div></div>`;
  return `<div class="panel" style="margin-bottom:12px;border-left:3px solid var(--accent)">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
      <b>Last import — batch #${esc(b.id)} (${esc(b.parser)} v${esc(b.parser_version)})</b>
      <span class="muted" style="font-size:11px">sha256 ${esc((b.source_file_hash || "").slice(0, 16))}…</span>
    </div>
    <div style="display:flex;gap:18px;margin-top:8px;flex-wrap:wrap">
      ${stat(b.created_count, "created", "#2e7d32")}
      ${stat(b.deduped_count, "deduped", "#b8860b")}
      ${stat(b.error_count, "errors", b.error_count ? "#c0392b" : "#888")}
      ${stat(b.record_count, "records", "#888")}
    </div></div>`;
}

async function loadExposureImports() {
  const box = $("#expBody");
  if (!box) return;
  let rows = [];
  try { rows = await api("GET", "/exposure/ingests"); }
  catch (e) { box.innerHTML = `<span class="muted">${esc(e.message)}</span>`; return; }
  const isAdmin = can("admin");
  const th = (t) => `<th style="text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);font-size:12px;color:var(--muted)">${t}</th>`;
  const td = (v, extra) => `<td style="padding:6px 10px;border-bottom:1px solid var(--line);${extra || ""}">${v}</td>`;
  const statusChip = (st) => _pill(st, st === "rolled_back" ? "#8a4b4b" : "#2e7d32", "#fff");
  const body = rows.length ? rows.map(b => {
    const rb = (isAdmin && b.status !== "rolled_back")
      ? `<button class="sm ghost" data-action="expRollback" data-id="${esc(b.id)}">Rollback</button>`
      : (b.status === "rolled_back" ? '<span class="muted" style="font-size:11px">—</span>' : "");
    return `<tr>
      ${td("#" + esc(b.id))}
      ${td(esc(b.original_filename || b.source))}
      ${td(esc(b.parser) + " <span class='muted' style='font-size:11px'>v" + esc(b.parser_version) + "</span>")}
      ${td("<b style='color:#2e7d32'>" + esc(b.created_count) + "</b>")}
      ${td("<span style='color:#b8860b'>" + esc(b.deduped_count) + "</span>")}
      ${td((b.error_count ? "<span style='color:#c0392b'>" : "<span class='muted'>") + esc(b.error_count) + "</span>")}
      ${td(statusChip(b.status))}
      ${td("<span class='muted' style='font-size:11px'>" + esc((b.created_at || "").slice(0, 16).replace("T", " ")) + "</span>")}
      ${td(rb)}
    </tr>`;
  }).join("") : `<tr><td colspan="9" class="muted" style="padding:10px">No imports yet.</td></tr>`;
  const table = `<div class="panel" style="overflow-x:auto">
    <table style="width:100%;border-collapse:collapse">
      <thead><tr>${["#", "File", "Parser", "Created", "Deduped", "Errors", "Status", "Date", ""].map(th).join("")}</tr></thead>
      <tbody>${body}</tbody>
    </table></div>`;
  const parserOpts = PARSERS_UI.map(p2 => `<option value="${p2[0]}">${esc(p2[1])}</option>`).join("");
  const form = can("analyst") ? `<div class="panel" style="margin-bottom:12px">
      <b>Import file</b> <span class="muted" style="font-size:12px">authorized/manual intake only · secrets redacted server-side</span>
      <input type="file" id="imp_file" style="width:100%;margin-top:8px">
      <div style="margin-top:8px"><label>Parser</label><select id="imp_parser" style="min-width:220px">${parserOpts}</select></div>
      <div style="margin-top:8px"><button data-action="expImport">Import</button></div>
      <div class="err" id="imp_err"></div>
    </div>` : "";
  box.innerHTML = form + importSummaryPanel() + table;
}

async function importExposure() {
  const errEl = $("#imp_err");
  if (errEl) errEl.textContent = "";
  const fileEl = $("#imp_file");
  const f = fileEl && fileEl.files && fileEl.files[0];
  if (!f) { if (errEl) errEl.textContent = "Select a file."; return; }
  const fd = new FormData();
  fd.append("file", f);
  fd.append("parser", $("#imp_parser").value);
  try {
    const r = await api("POST", "/exposure/import", fd);
    LAST_IMPORT = r;
    toast(`Imported: ${r.created_count} created, ${r.deduped_count} deduped, ${r.error_count} errors`);
    loadExposureImports();
  } catch (e) { if (errEl) errEl.textContent = e.message; else toast(e.message, true); }
}

async function rollbackIngest(id) {
  if (!window.confirm(`Rollback import #${id}? This permanently deletes its findings and updates Credentials.`)) return;
  try {
    const r = await api("DELETE", `/exposure/ingests/${id}`);
    toast(`Rolled back: ${r.removed} findings removed · Credentials: ${r.identities_removed} removed, ${r.identities_updated} updated`);
    loadExposureImports();
  } catch (e) { toast(e.message, true); }
}

// ----- correlation engine -----
const _COR_META = {
  exposure_finding: ["\ud83d\udd11", "Exposure finding"],
  monitored_asset: ["\ud83c\udfaf", "Monitored asset"],
  observable: ["\ud83e\uddec", "IOC"],
  brand: ["\ud83d\udee1\ufe0f", "Brand"],
  brand_finding: ["\ud83c\udf10", "Brand finding"],
  case: ["\ud83d\udcc1", "Case"],
  identifier: ["\ud83d\udd17", "Identifier"],
};

function _corGroup(kind, nodes) {
  const meta = _COR_META[kind] || ["\u2022", kind];
  const items = nodes.map(n => {
    const via = (n._via ? ` <span class="muted" style="font-size:11px">via ${esc(n._via)}</span>` : "");
    const risk = (n.risk != null ? ` <span class="muted" style="font-size:11px">risk ${esc(n.risk)}</span>` : "");
    return `<div style="padding:3px 0;border-bottom:1px solid var(--line)">${esc(n.label)}${risk}${via}</div>`;
  }).join("");
  return `<div style="min-width:220px;flex:1">
    <div class="muted" style="font-size:12px;margin-bottom:4px">${meta[0]} ${esc(meta[1])} (${nodes.length})</div>${items}</div>`;
}

const COR_CACHE = {};
const COR_EXPAND = {};
const _COR_COLOR = {
  exposure_finding: "#c0392b", monitored_asset: "#2f6fb0", observable: "#2e7d32",
  brand: "#8e44ad", brand_finding: "#b8860b", case: "#16a085", identifier: "#888",
};
const _COR_CAP = 3;  // agrupa quando um tipo tem mais que isso

function _viaColor(via) {
  const p = String(via || "").split(":")[0];
  return { email: "#2f6fb0", domain: "#2e7d32", hash: "#8e44ad",
    "case-of-finding": "#d4a017", case: "#d4a017" }[p] || "#5a6b80";
}

async function toggleCorrelate(id) {
  const box = $("#cor_" + id);
  if (!box) return;
  if (box.style.display === "block") { box.style.display = "none"; return; }
  box.style.display = "block";
  box.innerHTML = '<span class="muted">correlating…</span>';
  let g;
  try { g = await api("GET", `/correlation?entity=finding:${id}`); }
  catch (e) { box.innerHTML = `<span class="muted">${esc(e.message)}</span>`; return; }
  COR_CACHE[id] = g; COR_EXPAND[id] = new Set();
  if ((g.nodes || []).length) renderCorGraph(id); else renderCorList(id);
}

function _corHeader(id, title, otherBtn) {
  return `<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
    <b>${esc(title)}</b>
    <span style="display:flex;gap:6px">${otherBtn}
      ${can("analyst") ? `<button class="sm" data-action="expOpenCase" data-id="${esc(id)}">Open investigation</button>` : ""}
    </span></div>`;
}

function renderCorList(id) {
  const box = $("#cor_" + id); const g = COR_CACHE[id];
  if (!box || !g) return;
  const viaOf = {}; (g.edges || []).forEach(e => { viaOf[e.target] = e.via; });
  const nodes = (g.nodes || []).map(n => ({ ...n, _via: viaOf[n.id] }));
  if (!nodes.length) { box.innerHTML = '<div class="panel" style="margin-top:6px"><span class="muted">No related entities found.</span></div>'; return; }
  const groups = {};
  nodes.forEach(n => { (groups[n.kind] = groups[n.kind] || []).push(n); });
  const order = ["monitored_asset", "brand", "brand_finding", "observable", "exposure_finding", "case", "identifier"];
  const cols = order.filter(k => groups[k]).map(k => _corGroup(k, groups[k])).join("");
  const idents = g.identifiers ? Object.entries(g.identifiers).map(([k, vs]) =>
    `<span class="muted" style="font-size:11px;margin-right:8px"><b>${esc(k)}</b>: ${esc(vs.join(", "))}</span>`).join("") : "";
  box.innerHTML = `<div class="panel" style="margin-top:6px;border-left:3px solid var(--accent)">
    ${_corHeader(id, `Correlated entities (${nodes.length})`, `<button class="sm ghost" data-action="corGraph" data-id="${esc(id)}">Graph view</button>`)}
    <div style="margin-top:4px">${idents}</div>
    <div style="display:flex;gap:18px;flex-wrap:wrap;margin-top:8px">${cols}</div>
  </div>`;
}

function _corLegend(kinds) {
  return `<div style="display:flex;gap:12px;flex-wrap:wrap;margin:6px 0">` + kinds.map(k => {
    const meta = _COR_META[k] || ["\u2022", k];
    return `<span class="muted" style="font-size:11px;display:inline-flex;align-items:center;gap:4px">
      <span style="width:10px;height:10px;border-radius:50%;background:${_COR_COLOR[k] || "#555"};display:inline-block"></span>${esc(meta[1])}</span>`;
  }).join("") + `</div>`;
}

function renderCorGraph(id) {
  const box = $("#cor_" + id); const g = COR_CACHE[id];
  if (!box || !g) return;
  const nodes = g.nodes || [];
  if (!nodes.length) return renderCorList(id);
  const viaOf = {}; (g.edges || []).forEach(e => { viaOf[e.target] = e.via; });
  const meta = (k) => _COR_META[k] || ["\u2022", k];
  const trunc = (t, n) => { t = String(t || ""); return t.length > n ? esc(t.slice(0, n - 1)) + "\u2026" : esc(t); };
  const expanded = COR_EXPAND[id] || new Set();

  // agrupa por tipo; tipos volumosos viram um nó agregado "+N"
  const byKind = {};
  nodes.forEach(n => { (byKind[n.kind] = byKind[n.kind] || []).push(n); });
  const kindsPresent = Object.keys(byKind);
  const items = [];
  kindsPresent.forEach(k => {
    const arr = byKind[k];
    if (arr.length > _COR_CAP && !expanded.has(k)) {
      items.push({ agg: true, kind: k, count: arr.length, via: viaOf[arr[0].id] });
    } else {
      arr.forEach(n => items.push({ agg: false, node: n, via: viaOf[n.id] }));
    }
  });

  const W = 760, H = 540, cx = W / 2, cy = H / 2;
  const R = Math.min(230, Math.max(175, 130 + items.length * 8));
  let edges = "", gnodes = "";
  items.forEach((it, i) => {
    const ang = (i / items.length) * 2 * Math.PI - Math.PI / 2;
    const x = cx + R * Math.cos(ang), y = cy + R * Math.sin(ang);
    const via = it.via || "";
    const mx = cx + (x - cx) * 0.55, my = cy + (y - cy) * 0.55;
    edges += `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(0)}" y2="${y.toFixed(0)}" stroke="${_viaColor(via)}" stroke-width="2"/>`;
    if (via) edges += `<text x="${mx.toFixed(0)}" y="${my.toFixed(0)}" font-size="10" fill="${_viaColor(via)}" text-anchor="middle">${esc(via)}</text>`;
    if (it.agg) {
      gnodes += `<g data-agg="1" data-kind="${esc(it.kind)}" style="cursor:pointer">
        <title>Click to expand ${esc(it.count)} ${esc(meta(it.kind)[1])}</title>
        <circle cx="${x.toFixed(0)}" cy="${y.toFixed(0)}" r="30" fill="${_COR_COLOR[it.kind] || "#555"}" stroke="#fff" stroke-width="1.5" stroke-dasharray="4 3"/>
        <text x="${x.toFixed(0)}" y="${(y + 6).toFixed(0)}" font-size="17" text-anchor="middle" fill="#fff" font-weight="700">+${esc(it.count)}</text>
        <text x="${x.toFixed(0)}" y="${(y + 48).toFixed(0)}" font-size="11" text-anchor="middle" fill="currentColor">${esc(meta(it.kind)[1])}s</text>
      </g>`;
    } else {
      const n = it.node;
      const risk = (n.risk != null ? ` \u00b7 risk ${n.risk}` : "");
      gnodes += `<g data-node="1" data-kind="${esc(n.kind)}" data-refid="${esc(n.ref && n.ref.id)}" style="cursor:pointer">
        <title>${esc(meta(n.kind)[1])}: ${esc(n.label)}${via ? " \u00b7 via " + esc(via) : ""}${esc(risk)}</title>
        <circle cx="${x.toFixed(0)}" cy="${y.toFixed(0)}" r="30" fill="${_COR_COLOR[n.kind] || "#555"}"/>
        <text x="${x.toFixed(0)}" y="${(y + 6).toFixed(0)}" font-size="18" text-anchor="middle">${meta(n.kind)[0]}</text>
        <text x="${x.toFixed(0)}" y="${(y + 48).toFixed(0)}" font-size="11" text-anchor="middle" fill="currentColor">${trunc(n.label, 24)}</text>
      </g>`;
    }
  });
  const seed = `<g><title>${esc(g.seed.label)}</title>
    <circle cx="${cx}" cy="${cy}" r="38" fill="#c0392b" stroke="#fff" stroke-width="2"/>
    <text x="${cx}" y="${cy + 6}" font-size="20" text-anchor="middle">\ud83d\udd11</text>
    <text x="${cx}" y="${cy + 58}" font-size="12" text-anchor="middle" fill="currentColor" font-weight="700">${trunc(g.seed.label, 28)}</text></g>`;
  const svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px;color:var(--txt)">${edges}${seed}${gnodes}</svg>`;
  box.innerHTML = `<div class="panel" style="margin-top:6px;border-left:3px solid var(--accent)">
    ${_corHeader(id, `Correlation graph (${nodes.length})`, `<button class="sm ghost" data-action="corList" data-id="${esc(id)}">List view</button>`)}
    ${_corLegend(kindsPresent)}
    <div style="overflow-x:auto">${svg}</div>
    <div class="muted" style="font-size:11px">Hover a node for details \u00b7 click to open the module \u00b7 click "+N" to expand.</div>
  </div>`;
  const svgEl = box.querySelector("svg");
  if (svgEl) svgEl.addEventListener("click", (e) => {
    const ag = e.target.closest("[data-agg]");
    if (ag) { (COR_EXPAND[id] = COR_EXPAND[id] || new Set()).add(ag.dataset.kind); renderCorGraph(id); return; }
    const gg = e.target.closest("[data-node]");
    if (gg) corNodeClick(gg.dataset.kind, gg.dataset.refid);
  });
}

function corNodeClick(kind, refid) {
  if (kind === "observable") navigate("iocs");
  else if (kind === "brand" || kind === "brand_finding") navigate("brands");
  else if (kind === "case") navigate("cases");
  else if (kind === "monitored_asset") { EXPOSURE_TAB = "assets"; navigate("exposure"); }
  else if (kind === "exposure_finding") { EXPOSURE_TAB = "findings"; navigate("exposure"); }
  else toast(`${kind}: ${refid}`);
}

// ---------- credential intelligence ----------
function _credBand(score) { score = score || 0; return score >= 90 ? "critical" : score >= 70 ? "high" : score >= 40 ? "medium" : "low"; }

async function viewCredentials() {
  const m = $("#main");
  m.innerHTML = `<h2 class="title">Credential Intelligence</h2>
    <p class="muted" style="margin-top:-6px">Identity dossiers from credential leaks. Passwords are never stored — only hashes/masks.</p>
    <div id="credList">loading…</div><div id="credDetail"></div>`;
  let rows = [];
  try { rows = await api("GET", "/credentials/identities"); }
  catch (e) { $("#credList").textContent = e.message; return; }
  if (!rows.length) { $("#credList").innerHTML = '<span class="muted">No credential identities yet.</span>'; return; }
  const th = (t) => `<th style="text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);font-size:12px;color:var(--muted)">${t}</th>`;
  const td = (v) => `<td style="padding:6px 10px;border-bottom:1px solid var(--line)">${v}</td>`;
  const body = rows.map(r => {
    const band = _credBand(r.max_risk);
    const vip = r.vip_asset_id ? _pill("VIP", "#c0392b", "#fff", "VIP identity") : "";
    const reuse = (r.reuse_count > 0) ? _pill("reuse " + r.reuse_count, "#8e44ad", "#fff", "Password reuse") : "";
    const risk = _pill(String(r.max_risk || 0), _RISK_COLOR[band], "#fff", "Max risk");
    return `<tr>
      ${td("<b>" + esc(r.email) + "</b>")}
      ${td('<span class="muted" style="font-size:12px">' + esc(r.domain || "") + "</span>")}
      ${td(risk + " " + vip + " " + reuse)}
      ${td('<span class="muted" style="font-size:12px">leaks ' + esc(r.leak_count) + " · uniq " + esc(r.unique_passwords) + "</span>")}
      ${td('<button class="sm ghost" data-action="credDossier" data-hash="' + esc(r.identity_hash) + '">Dossier</button>')}
    </tr>`;
  }).join("");
  $("#credList").innerHTML = `<div class="panel" style="overflow-x:auto"><table style="width:100%;border-collapse:collapse">
    <thead><tr>${["Email", "Domain", "Risk / flags", "Leaks", ""].map(th).join("")}</tr></thead>
    <tbody>${body}</tbody></table></div>`;
}

function _credReuseGraph(ident, related) {
  const W = 320, H = Math.max(190, 90 + related.length * 26), cx = W / 2, cy = H / 2;
  const R = Math.min(125, 55 + related.length * 12);
  let edges = "", nodes = "";
  related.forEach((r, i) => {
    const ang = (i / related.length) * 2 * Math.PI - Math.PI / 2;
    const x = cx + R * Math.cos(ang), y = cy + R * Math.sin(ang);
    edges += `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(0)}" y2="${y.toFixed(0)}" stroke="#8e44ad" stroke-width="1.6"/>`;
    const lbl = (r.email || "").split("@")[0];
    nodes += `<g data-hash="${esc(r.identity_hash)}" style="cursor:pointer"><title>${esc(r.email)}</title>
      <circle cx="${x.toFixed(0)}" cy="${y.toFixed(0)}" r="16" fill="#2f6fb0"></circle>
      <text x="${x.toFixed(0)}" y="${(y + 30).toFixed(0)}" font-size="10" text-anchor="middle" fill="currentColor">${esc(lbl.slice(0, 12))}</text></g>`;
  });
  const seed = `<g><title>${esc(ident.email)}</title>
    <circle cx="${cx}" cy="${cy}" r="20" fill="#c0392b" stroke="#fff" stroke-width="2"></circle>
    <text x="${cx}" y="${cy + 5}" font-size="13" text-anchor="middle">🔑</text></g>`;
  return `<svg data-credgraph="1" viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px;color:var(--txt);margin-top:6px">${edges}${seed}${nodes}</svg>`;
}

async function credDossier(hash) {
  const box = $("#credDetail");
  if (!box) return;
  box.innerHTML = '<div class="panel" style="margin-top:12px"><span class="muted">loading dossier…</span></div>';
  let ident, findings, related, tl;
  try {
    [ident, findings, related, tl] = await Promise.all([
      api("GET", `/credentials/identities/${hash}`),
      api("GET", `/credentials/identities/${hash}/findings`).catch(() => []),
      api("GET", `/credentials/identities/${hash}/related`).catch(() => []),
      api("GET", `/timeline?scope=identity:${hash}`).catch(() => []),
    ]);
  } catch (e) { box.innerHTML = `<div class="panel" style="margin-top:12px"><span class="muted">${esc(e.message)}</span></div>`; return; }
  const band = _credBand(ident.max_risk);
  const vip = ident.vip_asset_id ? _pill("VIP", "#c0392b", "#fff") : "";
  const reuse = (ident.reuse_count > 0) ? _pill("reuse " + ident.reuse_count + " (+" + ident.reuse_risk + ")", "#8e44ad", "#fff") : "";
  const risk = _pill("risk " + (ident.max_risk || 0), _RISK_COLOR[band], "#fff");
  const fHtml = findings.length ? findings.map(f => {
    const det = Object.entries(f.detail || {}).filter(([k]) => !_DETAIL_HIDDEN_FIELDS.has(k))
      .map(([k, v]) => `<span class="muted" style="font-size:12px;margin-right:10px"><b>${esc(k)}</b>: ${esc(k === "password_seen" ? passwordSeenText(v) : formatDetailValue(v))}</span>`).join("");
    return `<div style="padding:5px 0;border-bottom:1px solid var(--line)">
      <span class="muted" style="font-size:11px">${esc((f.created_at || "").slice(0, 16).replace("T", " "))} · ${esc(f.source)} · risk ${esc(f.risk_score)}</span>
      <div style="margin-top:2px">${det}</div></div>`;
  }).join("") : '<span class="muted">No leaks.</span>';
  const rHtml = related.length ? related.map(r =>
    `<div style="display:flex;justify-content:space-between;gap:10px;padding:4px 0;border-bottom:1px solid var(--line)">
      <span>${esc(r.email)}</span>
      <button class="sm ghost" data-action="credDossier" data-hash="${esc(r.identity_hash)}">open</button></div>`).join("")
    : '<span class="muted">No related identities.</span>';
  box.innerHTML = `<div class="panel" style="margin-top:12px;border-left:3px solid var(--accent)">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
      <div><b>${esc(ident.email)}</b> <span class="muted" style="font-size:12px">${esc(ident.domain || "")}</span></div>
      <span style="display:flex;gap:6px;align-items:center">${risk} ${vip} ${reuse}
        ${can("analyst") ? `<button class="sm" data-action="credCase" data-hash="${esc(hash)}">Open investigation</button>` : ""}</span>
    </div>
    <div class="muted" style="font-size:12px;margin-top:6px">leaks ${esc(ident.leak_count)} · unique passwords ${esc(ident.unique_passwords)} · sources: ${esc((ident.sources || []).join(", ") || "—")}${(ident.stealer_families || []).length ? " · stealers: " + esc(ident.stealer_families.join(", ")) : ""}</div>
    <div style="display:flex;gap:16px;flex-wrap:wrap;margin-top:10px">
      <div style="flex:1;min-width:280px"><b>Leaks (${findings.length})</b><div style="margin-top:6px">${fHtml}</div></div>
      <div style="flex:1;min-width:240px"><b>Related by password reuse (${related.length})</b><div style="margin-top:6px">${rHtml}</div>
        ${related.length ? `<div style="margin-top:8px"><b>Reuse graph</b>${_credReuseGraph(ident, related)}</div>` : ""}</div>
    </div>
    <div style="margin-top:12px"><b>Timeline</b>${renderTimeline(tl)}</div>
  </div>`;
  const svg = box.querySelector("svg[data-credgraph]");
  if (svg) svg.addEventListener("click", (e) => {
    const g = e.target.closest("[data-hash]");
    if (g) credDossier(g.dataset.hash);
  });
}

async function credCase(hash) {
  try {
    const r = await api("POST", `/credentials/identities/${hash}/case`);
    toast(`Case #${r.case_id} opened`);
    navigate("cases");
  } catch (e) { toast(e.message, true); }
}

// ---------- form helpers ----------
function field(label, control) { return el("div", {}, el("label", {}, label), control); }
function inputEl(id, ph, type = "text") { return el("input", { id, placeholder: ph || "", type }); }
function selectEl(id, opts) {
  const s = el("select", { id });
  opts.forEach(o => {
    const value = Array.isArray(o) ? o[0] : o;
    const label = Array.isArray(o) ? o[1] : o;
    s.append(el("option", { value }, label));
  });
  return s;
}

// ---------- init ----------
$("#loginForm").addEventListener("submit", doLogin);
$("#adminForm").addEventListener("submit", doCreateAdmin);
$("#inviteForm").addEventListener("submit", doInviteAccept);
$("#wizNext").addEventListener("click", wizNext);
$("#wizBack").addEventListener("click", wizBack);
$("#wizLogout").addEventListener("click", logout);
$("#opLogout").addEventListener("click", logout);
$("#opAccount").addEventListener("click", viewAccount);
$("#secondFactorOut").addEventListener("click", logout);
$("#forgot").addEventListener("click", () => { $("#fgEmail").value = $("#email").value; showRecover(null); });
$("#recoverBack").addEventListener("click", showLogin);
$("#forgotForm").addEventListener("submit", doForgot);
$("#resetForm").addEventListener("submit", doReset);
$("#exitTenant").addEventListener("click", exitTenant);
$("#logout").addEventListener("click", logout);
$("#changePw").addEventListener("click", viewAccount);
document.querySelectorAll("#nav button").forEach(b =>
  b.addEventListener("click", () => navigate(b.dataset.view)));
boot();
