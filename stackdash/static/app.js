"use strict";
// Text from the feeds is untrusted: it is only ever set as text, and links must be https.
const $ = (id) => document.getElementById(id);
const filters = { tab: "affected", tool: "", env: "", q: "", severity: "", sort: "", limit: "50" };
const SOURCES = { nvd: "NVD", github: "GitHub advisory", cisa_kev: "CISA exploited list", cvemon: "Trending on cvemon" };
let state = null, editing = null, timer = 0, asked = 0;
const open = new Set();

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((c) => c !== null && c !== ""));
  return node;
}
function link(url, text) {
  return /^https:\/\//i.test(url) ? el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text) : null;
}
const count = (n, one, many) => `${n} ${n === 1 ? one : many || one}`;
const day = (s) => new Date(/Z$|T/.test(s) && !/Z$/.test(s) ? s + "Z" : s)
  .toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
function ago(s) {
  const min = Math.round((Date.now() - new Date(s)) / 60000);
  if (min < 2) return "just now";
  if (min < 60) return `${min} minutes ago`;
  return min < 2880 ? count(Math.round(min / 60), "hour", "hours") + " ago" : count(Math.round(min / 1440), "day", "days") + " ago";
}

async function send(method, path, data) {
  const res = await fetch(path, { method, headers: { "Content-Type": "application/json", "X-Stackdash": "1" }, body: JSON.stringify(data || {}) });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || "That did not work. Try again.");
  return out;
}

async function getState() {
  const res = await fetch("/api/state?" + new URLSearchParams(filters));
  if (!res.ok) throw new Error();
  return res.json();
}

async function load() {
  clearTimeout(timer);
  const mine = ++asked;
  try {
    const next = window.stackDemo ? await window.stackDemo(filters) : await getState();
    if (mine !== asked) return; // a newer request is on its way
    state = next;
    draw();
  } catch {
    if (mine !== asked) return;
    $("status").textContent = window.stackDemo ? "The findings could not be loaded. Reload the page to try again."
      : "The dashboard is not answering. Is it still running?";
  }
  timer = setTimeout(load, state && state.pending ? 2000 : 60000);
}

function draw() {
  const busy = state.pending > 0;
  $("status").textContent = busy
    ? (state.checking ? `Checking ${state.checking}, ` : "Checking, ") + count(state.pending, "tool", "tools") + " to go"
    : (state.last_full ? `Checked ${ago(state.last_full)}. ` : "") + (state.slack === null ? "" : state.slack ? "Slack alerts on" : "Slack alerts off");
  $("check").disabled = busy || !state.tools.length;
  $("problems").hidden = !state.problems.length;
  $("problems").textContent = state.problems.join(" ");
  drawTools();
  drawFilters();
  drawFindings();
}

function drawTools() {
  const focus = document.activeElement?.dataset?.focus;
  $("tools").replaceChildren(...state.tools.map((t) => {
    const lines = [];
    if (t.pending && !t.checked) lines.push(el("span", {}, "Checking…"));
    else if (t.checked) {
      const parts = [t.affected && `${t.affected} affect you`, t.check && `${t.check} to check`, !t.version && "no version set"].filter(Boolean);
      if (!parts.length) parts.push("Nothing known affects it");
      lines.push(el("span", {}, parts.join(", ")));
      const worst = [t.exploited && `${t.exploited} exploited`, t.critical && `${t.critical} critical`].filter(Boolean);
      if (worst.length) lines.push(el("span", { className: "bad" }, worst.join(", ")));
    }
    if (t.error) lines.push(el("span", { className: "bad" }, `Last check failed: ${t.error}`));
    if (t.note) lines.push(el("span", {}, t.note));
    const pick = el("button", { type: "button", className: "pick", onclick: () => { filters.tool = filters.tool === String(t.id) ? "" : String(t.id); filters.env = ""; reset(); } },
      el("strong", {}, [t.name, t.version].filter(Boolean).join(" ")), t.env ? el("span", {}, t.env) : null, ...lines);
    pick.setAttribute("aria-pressed", filters.tool === String(t.id));
    pick.dataset.focus = `pick${t.id}`;
    const edit = el("button", { type: "button", className: "edit", onclick: () => openForm(t) }, "Edit");
    edit.setAttribute("aria-label", `Edit ${t.name} ${t.version} ${t.env}`);
    edit.dataset.focus = `edit${t.id}`;
    return el("li", { className: filters.tool === String(t.id) ? "on" : "" }, pick, edit);
  }));
  if (focus) document.querySelector(`[data-focus="${focus}"]`)?.focus();
}

function drawFilters() {
  for (const b of document.querySelectorAll("[data-tab]")) {
    b.setAttribute("aria-pressed", b.dataset.tab === state.tab);
    b.querySelector("b").textContent = state.tabs[b.dataset.tab];
  }
  $("clear").hidden = !filters.tool;
  const envs = [...new Set(state.tools.map((t) => t.env).filter(Boolean))].sort();
  $("env").hidden = !envs.length;
  $("env").replaceChildren(new Option("All environments", ""), ...envs.map((e) => new Option(e, e)));
  $("env").value = filters.env;
  $("names").replaceChildren(...state.names.map((n) => el("option", { value: n })));
  $("envs").replaceChildren(...[...new Set([...envs, "production", "staging", "development"])].map((n) => el("option", { value: n })));
}

const WHY = {
  no_version: "add its version to know if it is affected",
  text: "mentioned by name only, so read the details",
  version: "the advisory is not clear about this version",
};
function hitLine(h) {
  const t = state.tools.find((x) => x.id === h.tool);
  if (!t) return null;
  const name = [t.name, t.version, t.env && `(${t.env})`].filter(Boolean).join(" ");
  const line = el("li", {}, name + ": ");
  if (h.fixed) line.append(el("span", { className: "fix" }, `fixed in ${h.fixed}`));
  else line.append(h.status === "affected" ? "affected, no fixed version stated yet" : WHY[h.why]);
  if (h.fixed && h.status !== "affected") line.append(`, ${WHY[h.why]}`);
  return line;
}

function drawFindings() {
  const filtered = filters.q || filters.severity || filters.tool || filters.env;
  let hint = "";
  if (!state.tools.length) hint = "Add the tools you run, such as Python, Grafana or Prometheus, to see the security findings that affect them.";
  else if (!state.total) hint = state.pending ? "Findings appear here as each tool is checked."
    : filtered ? "No findings match these filters."
    : { affected: "No known findings affect the versions you run.", check: "Nothing needs a closer look.", handled: "Findings you mark as handled are kept here." }[state.tab];
  else if (state.tab === "check") hint = "These name a tool you run, but it is not certain that your version is affected.";
  $("hint").textContent = hint;
  const focus = document.activeElement?.dataset?.focus;
  $("list").replaceChildren(...state.findings.map((f) => {
    const sev = f.severity || "none";
    const flags = [];
    if (f.exploited) flags.push(el("span", { className: "flag" }, f.ransomware ? "Exploited, used in ransomware" : "Exploited"));
    if (f.hype !== null) flags.push(el("span", { className: "flag trend" }, "Trending"));
    const names = [...new Set(f.hits.flatMap((h) => h.names))];
    const more = el("details", { open: open.has(f.key) }, el("summary", {}, "Details"), el("p", {}, f.summary),
      names.length ? el("p", { className: "meta" }, "Listed product: " + names.join(", ")) : null,
      el("div", { className: "links" }, ...Object.entries(f.links).map(([s, u]) => link(u, SOURCES[s] || s)),
        f.advisory ? link(f.advisory, "Vendor advisory") : null));
    more.ontoggle = () => (more.open ? open.add(f.key) : open.delete(f.key));
    const done = el("button", { type: "button", className: "done", onclick: () => handle(f) }, f.handled ? "Not handled" : "Mark handled");
    done.setAttribute("aria-label", `${done.textContent}: ${f.key}`);
    done.dataset.focus = `done${f.key}`;
    return el("li", {},
      el("div", { className: `sev ${sev}` }, sev === "none" ? "Not rated" : sev[0].toUpperCase() + sev.slice(1), f.cvss ? el("small", {}, `CVSS ${f.cvss.toFixed(1)}`) : null),
      el("div", { className: "body" }, el("h3", {}, f.title),
        el("p", { className: "meta" }, ...flags, [f.key, f.published && day(f.published)].filter(Boolean).join(", ")),
        el("ul", { className: "hits" }, ...f.hits.map(hitLine)), more),
      done);
  }));
  if (focus) document.querySelector(`[data-focus="${CSS.escape(focus)}"]`)?.focus();
  $("more").hidden = state.findings.length >= state.total;
  $("more").textContent = `Show more (${state.total - state.findings.length} left)`;
}

async function handle(f) {
  try { await send("POST", "/api/handled", { key: f.key, handled: !f.handled }); } catch (e) { alertLine(e); }
  load();
}
function alertLine(e) { $("problems").hidden = false; $("problems").textContent = e.message; }
function reset() { filters.limit = "50"; load(); }

function openForm(tool) {
  editing = tool || null;
  const form = $("form");
  form.reset();
  $("form-h").textContent = tool ? "Edit tool" : "Add tool";
  $("form-error").textContent = "";
  $("remove").hidden = !tool;
  $("remove").textContent = "Remove";
  form.querySelector("details").open = Boolean(tool && tool.cpe);
  if (tool) for (const k of ["name", "version", "env", "cpe"]) form.elements[k].value = tool[k];
  $("dialog").showModal();
}
$("form").onsubmit = async (e) => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  try {
    await send(editing ? "PUT" : "POST", editing ? `/api/tools/${editing.id}` : "/api/tools", data);
    $("dialog").close();
    load();
  } catch (err) { $("form-error").textContent = err.message; }
};
$("remove").onclick = async () => {
  if ($("remove").textContent === "Remove") { $("remove").textContent = "Yes, remove it"; return; }
  try {
    await send("DELETE", `/api/tools/${editing.id}`);
    if (filters.tool === String(editing.id)) filters.tool = "";
    $("dialog").close();
    load();
  } catch (err) { $("form-error").textContent = err.message; }
};
$("cancel").onclick = () => $("dialog").close();
$("add").onclick = () => openForm(null);
$("clear").onclick = () => { filters.tool = ""; reset(); };
$("check").onclick = async () => { $("check").disabled = true; try { await send("POST", "/api/check"); } catch (e) { alertLine(e); } load(); };
$("more").onclick = () => { filters.limit = String(state.findings.length + 100); load(); };
for (const b of document.querySelectorAll("[data-tab]")) b.onclick = () => { filters.tab = b.dataset.tab; reset(); };
for (const id of ["env", "severity", "sort"]) $(id).onchange = () => { filters[id] = $(id).value; if (id === "env") filters.tool = ""; reset(); };
let typing = 0;
$("q").oninput = () => { clearTimeout(typing); typing = setTimeout(() => { filters.q = $("q").value; reset(); }, 250); };
load();
