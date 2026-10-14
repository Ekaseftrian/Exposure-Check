const MAX_ROWS = 2000;
const inspectedTabId = chrome.devtools.inspectedWindow.tabId;
const ui = {
  scope: document.querySelector("#scopeLabel"),
  filter: document.querySelector("#filter"),
  apiOnly: document.querySelector("#apiOnly"),
  exportButton: document.querySelector("#exportButton"),
  clearButton: document.querySelector("#clearButton"),
  rows: document.querySelector("#requestRows"),
  empty: document.querySelector("#emptyState"),
  count: document.querySelector("#rowCount"),
  status: document.querySelector("#captureStatus")
};

let entries = [];
let pending = [];
let flushTimer;
const seenEntryKeys = new Set();

init();

async function init() {
  const state = await chrome.runtime.sendMessage({ type: "get-devtools-state", tabId: inspectedTabId });
  if (state?.ok) ui.scope.textContent = state.profile ? `${state.profile.name} · ${state.scopeRoot}` : `Default scope · ${state.scopeRoot}`;
  else ui.scope.textContent = "Scope unavailable";

  chrome.devtools.network.getHAR((har) => {
    for (const entry of har?.entries || []) ingest(entry);
    render();
  });
  chrome.devtools.network.onRequestFinished.addListener((entry) => { ingest(entry); render(); });
}

function sanitizeUrl(rawUrl) {
  try {
    const url = new URL(rawUrl);
    const path = url.pathname.split("/").map((rawSegment) => {
      let segment = rawSegment;
      try { segment = decodeURIComponent(rawSegment); } catch { /* Keep malformed path text. */ }
      if (/^\d{2,}$/.test(segment)) return "{id}";
      if (/^\d{4}-\d{2}-\d{2}(?:t.*)?$/i.test(segment)) return "{date}";
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(segment)) return "{uuid}";
      if (/^[0-9a-f]{16,}$/i.test(segment)) return "{hash}";
      if (segment.length >= 24 && /^[A-Za-z0-9_-]+$/.test(segment)) return "{token}";
      return segment;
    }).join("/");
    const names = [...new Set([...url.searchParams.keys()])].sort();
    const query = names.length ? `?${names.map((name) => `${encodeURIComponent(name)}=<redacted>`).join("&")}` : "";
    return `${url.protocol}//${url.host}${path}${query}`;
  } catch { return ""; }
}

function resourceType(entry) {
  return String(entry._resourceType || entry.response?.content?.mimeType || "other").toLowerCase();
}

function isApiLike(item) {
  try {
    const url = new URL(item.url);
    return ["xhr", "fetch", "websocket"].includes(item.resourceType) || /(?:json|graphql|xml)/i.test(item.mimeType) || /\/(?:api|v\d+|graphql|auth|internal)(?:\/|$)/i.test(url.pathname);
  } catch { return false; }
}

function ingest(entry) {
  const rawUrl = entry?.request?.url;
  const url = sanitizeUrl(rawUrl);
  if (!url || !/^https?:/i.test(url)) return;
  const entryKey = `${entry.startedDateTime || ""}|${entry.request?.method || "GET"}|${rawUrl}|${entry.response?.status || 0}`;
  if (entry.startedDateTime && seenEntryKeys.has(entryKey)) return;
  if (entry.startedDateTime) {
    seenEntryKeys.add(entryKey);
    if (seenEntryKeys.size > MAX_ROWS * 2) seenEntryKeys.delete(seenEntryKeys.values().next().value);
  }
  const item = {
    url,
    method: String(entry.request?.method || "GET").toUpperCase().slice(0, 12),
    status: Number(entry.response?.status) || 0,
    mimeType: String(entry.response?.content?.mimeType || "").slice(0, 100),
    resourceType: resourceType(entry),
    duration: Math.max(0, Math.round(Number(entry.time) || 0))
  };
  entries.push(item);
  if (entries.length > MAX_ROWS) entries.splice(0, entries.length - MAX_ROWS);
  if (isApiLike(item)) queueImport(item);
}

function queueImport(item) {
  pending.push(item);
  clearTimeout(flushTimer);
  flushTimer = setTimeout(flushImports, 350);
}

async function flushImports() {
  const batch = pending.splice(0, 1000);
  if (!batch.length) return;
  const result = await chrome.runtime.sendMessage({ type: "ingest-devtools-endpoints", tabId: inspectedTabId, entries: batch });
  ui.status.textContent = result?.ok ? `${result.imported} API-like request${result.imported === 1 ? "" : "s"} saved to catalog` : "Capture active; catalog import failed";
}

function visibleEntries() {
  const query = ui.filter.value.trim().toLowerCase();
  return entries.filter((item) => (!ui.apiOnly.checked || isApiLike(item)) && (!query || `${item.method} ${item.status} ${item.mimeType} ${item.url}`.toLowerCase().includes(query)));
}

function render() {
  const visible = visibleEntries();
  const fragment = document.createDocumentFragment();
  for (const item of visible.slice(-1000).reverse()) {
    const row = document.createElement("tr");
    const method = cell(item.method, "method");
    const statusClass = item.status >= 400 ? "status-error" : item.status >= 300 ? "status-warn" : "status-ok";
    row.append(method, cell(item.status || "-", statusClass), cell(item.resourceType || item.mimeType || "other"), cell(item.url, "endpoint"), cell(`${item.duration} ms`));
    fragment.append(row);
  }
  ui.rows.replaceChildren(fragment);
  ui.empty.hidden = visible.length > 0;
  ui.count.textContent = `${visible.length} shown · ${entries.length} captured`;
}

function cell(value, className = "") {
  const td = document.createElement("td"); td.textContent = String(value); td.title = String(value); td.className = className; return td;
}

ui.filter.addEventListener("input", render);
ui.apiOnly.addEventListener("change", render);
ui.clearButton.addEventListener("click", () => { entries = []; pending = []; clearTimeout(flushTimer); render(); ui.status.textContent = "Panel view cleared; catalog remains stored"; });
ui.exportButton.addEventListener("click", () => {
  const payload = { exportedAt: new Date().toISOString(), inspectedTabId, requests: visibleEntries() };
  const url = URL.createObjectURL(new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }));
  const link = document.createElement("a"); link.href = url; link.download = "exposure-check-network.json"; link.click(); URL.revokeObjectURL(url);
});
