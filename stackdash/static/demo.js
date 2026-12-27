"use strict";
// The published demo has no server, so this answers the page's filters from data.json.
// It mirrors view() in server.py.
document.body.classList.add("demo");
let demoData = null;
window.stackDemo = async (filters) => {
  if (!demoData) {
    const res = await fetch("data.json");
    if (!res.ok) throw new Error();
    demoData = await res.json();
  }
  const rank = { low: 1, medium: 2, high: 3, critical: 4 };
  const text = filters.q.toLowerCase().trim();
  const ids = new Set(demoData.tools
    .filter((t) => (!filters.tool || String(t.id) === filters.tool) && (!filters.env || t.env === filters.env)).map((t) => t.id));
  const tabs = { affected: 0, check: 0, handled: 0 };
  const rows = [];
  for (const f of demoData.findings) {
    const hits = f.hits.filter((h) => ids.has(h.tool));
    if (!hits.length || (rank[f.severity] || 0) < (rank[filters.severity] || 0)) continue;
    if (text && !`${f.key} ${f.title} ${f.summary}`.toLowerCase().includes(text)) continue;
    const tab = hits.some((h) => h.status === "affected") ? "affected" : "check";
    tabs[tab] += 1;
    if (tab === filters.tab) rows.push({ ...f, hits });
  }
  if (filters.sort === "new") rows.sort((a, b) => (b.published || "").localeCompare(a.published || ""));
  return { ...demoData, tabs, tab: filters.tab, total: rows.length, findings: rows.slice(0, Number(filters.limit)),
    checking: "", pending: 0, names: [], slack: null };
};
