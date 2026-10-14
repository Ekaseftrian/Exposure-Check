const elements = {
  origin: document.querySelector("#origin"),
  profileButton: document.querySelector("#profileButton"),
  profileName: document.querySelector("#profileName"),
  autoScan: document.querySelector("#autoScan"),
  scanSubdomains: document.querySelector("#scanSubdomains"),
  scopeRoot: document.querySelector("#scopeRoot"),
  summary: document.querySelector("#summary"),
  summaryTitle: document.querySelector("#summaryTitle"),
  summaryText: document.querySelector("#summaryText"),
  scanButton: document.querySelector("#scanButton"),
  exportJson: document.querySelector("#exportJson"),
  exportMarkdown: document.querySelector("#exportMarkdown"),
  resetIgnored: document.querySelector("#resetIgnored"),
  historySection: document.querySelector("#historySection"),
  historyCount: document.querySelector("#historyCount"),
  comparison: document.querySelector("#comparison"),
  historyList: document.querySelector("#historyList"),
  checkedCount: document.querySelector("#checkedCount"),
  resultList: document.querySelector("#resultList"),
  endpointCount: document.querySelector("#endpointCount"),
  endpointScope: document.querySelector("#endpointScope"),
  endpointList: document.querySelector("#endpointList"),
  downloadEndpoints: document.querySelector("#downloadEndpoints"),
  clearEndpoints: document.querySelector("#clearEndpoints"),
  toast: document.querySelector("#toast"),
  settingsButton: document.querySelector("#settingsButton")
};

let currentTab;
let currentResult;
let currentScopeRoot = "";
let currentEndpoints = [];
let toastTimer;

init();

async function init() {
  [currentTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!currentTab || !/^https?:\/\//i.test(currentTab.url || "")) {
    elements.origin.textContent = "Chrome internal page";
    elements.scanButton.disabled = true;
    setSummary("idle", "Cannot scan this page", "Open an HTTP or HTTPS page to run a scan.");
    return;
  }

  const origin = new URL(currentTab.url).origin;
  elements.origin.textContent = origin;
  elements.origin.title = origin;
  const response = await chrome.runtime.sendMessage({ type: "get-state", url: currentTab.url });
  if (!response?.ok) {
    setSummary("risk", "Failed to load status", response?.error || "Reopen the popup and try again.");
    return;
  }
  elements.autoScan.checked = response.autoScan;
  elements.scanSubdomains.checked = response.scanSubdomains;
  elements.profileName.textContent = response.activeProfile?.name || "Default domain scope";
  elements.scanSubdomains.disabled = Boolean(response.activeProfile);
  if (response.activeProfile) elements.scanSubdomains.closest(".scan-options").title = "Controlled by the active scope profile. Open Settings to change it.";
  currentScopeRoot = response.scopeRoot || new URL(currentTab.url).hostname;
  elements.scopeRoot.textContent = currentScopeRoot;
  elements.endpointScope.textContent = `Stored locally for ${currentScopeRoot}; query strings and token-like paths are redacted.`;
  renderEndpointCatalog(response.endpoints || []);
  response.result ? renderResult(response.result) : setSummary("idle", "Not scanned yet", "Use the button below to scan this domain.");
}

elements.scanButton.addEventListener("click", async () => {
  if (!currentTab) return;
  setLoading(true);
  const response = await chrome.runtime.sendMessage({ type: "scan", tabId: currentTab.id, url: currentTab.url });
  setLoading(false);
  if (response?.ok) {
    renderResult(response.result);
    renderEndpointCatalog(response.result.endpointCatalog || currentEndpoints);
    if (response.result.storageWarning) showToast(response.result.storageWarning, true);
  }
  else setSummary("risk", "Scan failed", response?.error || "Check the connection and try again.");
});

elements.autoScan.addEventListener("change", async () => {
  await chrome.runtime.sendMessage({ type: "set-auto-scan", value: elements.autoScan.checked });
});

elements.scanSubdomains.addEventListener("change", async () => {
  await chrome.runtime.sendMessage({ type: "set-scan-subdomains", value: elements.scanSubdomains.checked });
  showToast(elements.scanSubdomains.checked
    ? "Discovered related subdomains will be included in the next scan."
    : "Subdomain scanning is disabled; the active origin will still be scanned.");
});

elements.exportJson.addEventListener("click", () => exportReport("json"));
elements.exportMarkdown.addEventListener("click", () => exportReport("markdown"));
elements.resetIgnored.addEventListener("click", resetIgnoredFindings);
elements.downloadEndpoints.addEventListener("click", downloadEndpointCatalog);
elements.clearEndpoints.addEventListener("click", clearEndpointCatalog);
elements.profileButton.addEventListener("click", () => chrome.runtime.openOptionsPage());
elements.settingsButton.addEventListener("click", () => chrome.runtime.openOptionsPage());

function setLoading(loading) {
  elements.scanButton.disabled = loading;
  elements.scanButton.classList.toggle("loading", loading);
  elements.scanButton.querySelector("span").textContent = loading ? "Scanning paths and JavaScript..." : "Scan now";
  if (loading) setSummary("loading", "Scan in progress", "Checking the active origin, discovered subdomains, JavaScript, and APIs within scope.");
}

function renderResult(result) {
  currentResult = result;
  elements.exportJson.disabled = false;
  elements.exportMarkdown.disabled = false;
  elements.resetIgnored.hidden = !result.ignoredCount;
  elements.resetIgnored.textContent = `Restore ${result.ignoredCount || 0} ignored finding${result.ignoredCount === 1 ? "" : "s"}`;

  const risks = result.findings.filter((item) => ["critical", "high", "medium", "low"].includes(item.severity));
  const time = formatDate(result.scannedAt, { hour: "2-digit", minute: "2-digit" });
  const ignoredText = result.ignoredCount ? ` ${result.ignoredCount} false positive${result.ignoredCount === 1 ? " is" : "s are"} hidden.` : "";
  if (risks.length) {
    setSummary("risk", `${risks.length} potential exposure${risks.length === 1 ? "" : "s"}`, `Verified across ${1 + (result.subdomainsScanned || 0)} origin${result.subdomainsScanned ? "s" : ""}. Scanned at ${time}.${ignoredText}`);
  } else {
    setSummary("safe", "No verified exposure found", `${result.checked} requests across ${1 + (result.subdomainsScanned || 0)} origin${result.subdomainsScanned ? "s" : ""} at ${time}.${ignoredText} This does not guarantee that the site is vulnerability-free.`);
  }
  elements.checkedCount.textContent = `${result.pathChecks || 0} paths • ${result.scriptsScanned || 0} JS`;

  renderHistory(result);
  if (!result.findings.length) {
    elements.resultList.innerHTML = '<div class="empty">No endpoint matched a verified scan signature.</div>';
    return;
  }
  elements.resultList.replaceChildren(...result.findings.map(createFinding));
}

function renderEndpointCatalog(endpoints) {
  currentEndpoints = Array.isArray(endpoints) ? endpoints : [];
  elements.endpointCount.textContent = `${currentEndpoints.length} saved`;
  elements.downloadEndpoints.disabled = !currentEndpoints.length;
  elements.clearEndpoints.disabled = !currentEndpoints.length;
  if (!currentEndpoints.length) {
    elements.endpointList.innerHTML = '<div class="empty">No API or endpoint has been saved for this scope.</div>';
    return;
  }

  const visible = currentEndpoints.slice(0, 100).map((endpoint) => {
    const item = document.createElement("article");
    item.className = "endpoint-item";
    const path = document.createElement("span");
    path.className = "endpoint-path";
    path.textContent = `${endpoint.host}${endpoint.path}`;
    const meta = document.createElement("span");
    meta.className = "endpoint-meta";
    for (const method of endpoint.methods || []) {
      const methodBadge = document.createElement("span");
      methodBadge.className = "endpoint-method";
      methodBadge.textContent = method;
      meta.append(methodBadge);
    }
    for (const status of (endpoint.statusCodes || []).slice(0, 3)) {
      const statusBadge = document.createElement("span");
      statusBadge.className = "endpoint-status";
      statusBadge.textContent = String(status);
      meta.append(statusBadge);
    }
    for (const source of endpoint.sources || []) {
      const sourceBadge = document.createElement("span");
      sourceBadge.className = "endpoint-source";
      sourceBadge.textContent = source;
      meta.append(sourceBadge);
    }
    const seen = document.createElement("span");
    seen.textContent = `seen ${endpoint.seenCount || 1}x`;
    meta.append(seen);
    item.append(path, meta);
    return item;
  });
  if (currentEndpoints.length > visible.length) {
    const note = document.createElement("div");
    note.className = "empty";
    note.textContent = `Showing the latest ${visible.length} of ${currentEndpoints.length}. Download JSON for the complete catalog.`;
    visible.push(note);
  }
  elements.endpointList.replaceChildren(...visible);
}

function createFinding(finding, index) {
  const item = document.createElement("article");
  item.className = "finding";
  item.dataset.severity = finding.severity;

  const panelId = `finding-detail-${index}`;
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "finding-toggle";
  toggle.setAttribute("aria-expanded", "false");
  toggle.setAttribute("aria-controls", panelId);
  toggle.setAttribute("aria-label", `Open details for ${finding.title}, ${severityLabel(finding.severity)}, ${finding.confidence || "medium"} confidence`);

  const marker = document.createElement("span");
  marker.className = "marker";
  marker.setAttribute("aria-hidden", "true");

  const body = document.createElement("span");
  body.className = "finding-summary";
  const title = document.createElement("span");
  title.className = "finding-title";
  title.textContent = finding.title;
  const path = document.createElement("span");
  path.className = "finding-path";
  path.textContent = finding.path;
  const badges = document.createElement("span");
  badges.className = "finding-badges";
  badges.append(
    badge(severityLabel(finding.severity), "severity"),
    badge(`${confidenceLabel(finding.confidence)} confidence`, `confidence confidence-${finding.confidence || "medium"}`)
  );
  if (finding.changeStatus) badges.append(badge(changeLabel(finding.changeStatus), `change change-${finding.changeStatus}`));
  body.append(title, path, badges);

  const chevron = document.createElement("span");
  chevron.className = "chevron";
  chevron.setAttribute("aria-hidden", "true");
  chevron.textContent = "›";
  toggle.append(marker, body, chevron);

  const panel = document.createElement("div");
  panel.id = panelId;
  panel.className = "finding-panel";
  panel.hidden = true;
  panel.append(
    detailRow("Location", finding.location),
    detailRow("Impact", finding.impact),
    detailRow("Sanitized evidence", finding.evidence || finding.detail),
    detailRow("Confidence rationale", finding.confidenceReason)
  );

  if (finding.url) {
    const linkRow = document.createElement("div");
    linkRow.className = "detail-row";
    const label = document.createElement("strong");
    label.textContent = "Verified link";
    const link = document.createElement("a");
    link.href = finding.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = finding.url;
    link.title = "Open link in a new tab";
    linkRow.append(label, link);
    panel.append(linkRow);
  }

  if (finding.severity !== "positive") {
    const ignoreButton = document.createElement("button");
    ignoreButton.type = "button";
    ignoreButton.className = "ignore-button";
    ignoreButton.textContent = "Mark as false positive";
    ignoreButton.addEventListener("click", () => markFalsePositive(finding));
    panel.append(ignoreButton);
  }

  toggle.addEventListener("click", () => {
    const expanded = toggle.getAttribute("aria-expanded") === "true";
    toggle.setAttribute("aria-expanded", String(!expanded));
    panel.hidden = expanded;
  });
  item.append(toggle, panel);
  return item;
}

function renderHistory(result) {
  const history = Array.isArray(result.history) ? result.history : [];
  const comparison = result.comparison || { new: result.findings.length, unchanged: 0, resolved: 0 };
  elements.historySection.hidden = false;
  elements.historyCount.textContent = `${history.length} saved scan${history.length === 1 ? "" : "s"}`;
  elements.comparison.replaceChildren(
    metric(comparison.new, "new", "new"),
    metric(comparison.unchanged, "unchanged", "unchanged"),
    metric(comparison.resolved, "no longer found", "resolved")
  );

  const entries = history.slice(0, 3).map((entry, index) => {
    const row = document.createElement("div");
    row.className = "history-entry";
    const label = document.createElement("span");
    label.textContent = index === 0 ? "Current scan" : formatDate(entry.scannedAt, { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
    const count = document.createElement("strong");
    count.textContent = `${entry.findingCount} finding${entry.findingCount === 1 ? "" : "s"}`;
    row.append(label, count);
    return row;
  });
  if (Array.isArray(comparison.resolvedFindings) && comparison.resolvedFindings.length) {
    const resolved = document.createElement("div");
    resolved.className = "resolved-list";
    resolved.textContent = `No longer detected: ${comparison.resolvedFindings.map((finding) => finding.path).join(", ")}`;
    entries.unshift(resolved);
  }
  elements.historyList.replaceChildren(...entries);
}

async function markFalsePositive(finding) {
  const confirmed = confirm(`Ignore "${finding.title}" for this domain in future scans?`);
  if (!confirmed) return;
  const response = await chrome.runtime.sendMessage({
    type: "ignore-finding",
    origin: currentResult.origin,
    fingerprint: finding.fingerprint,
    tabId: currentTab?.id
  });
  if (response?.ok) {
    renderResult(response.result);
    showToast("The finding was marked as a false positive for this domain.");
  } else {
    showToast(response?.error || "Failed to save the false positive.", true);
  }
}

async function resetIgnoredFindings() {
  if (!currentResult?.ignoredCount) return;
  if (!confirm(`Restore ${currentResult.ignoredCount} ignored finding${currentResult.ignoredCount === 1 ? "" : "s"} for this domain?`)) return;
  const response = await chrome.runtime.sendMessage({
    type: "clear-ignored",
    origin: currentResult.origin,
    tabId: currentTab?.id
  });
  if (response?.ok) {
    renderResult(response.result);
    showToast("The domain allowlist was reset and ignored findings were restored.");
  } else {
    showToast(response?.error || "Failed to reset ignored findings.", true);
  }
}

function exportReport(format) {
  if (!currentResult || !globalThis.ExposureReport) return;
  const markdown = format === "markdown";
  const content = markdown
    ? ExposureReport.buildMarkdownReport(currentResult)
    : ExposureReport.buildJsonReport(currentResult);
  const blob = new Blob([content], { type: markdown ? "text/markdown;charset=utf-8" : "application/json;charset=utf-8" });
  const blobUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const host = new URL(currentResult.origin).hostname.replace(/[^a-z0-9.-]+/gi, "-");
  link.href = blobUrl;
  link.download = `exposure-check-${host}-${new Date(currentResult.scannedAt).toISOString().slice(0, 10)}.${markdown ? "md" : "json"}`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  showToast(`The sanitized ${markdown ? "Markdown" : "JSON"} report was downloaded.`);
}

function downloadEndpointCatalog() {
  if (!currentEndpoints.length) return;
  const payload = {
    report: "Exposure Check Endpoint Catalog",
    schemaVersion: 1,
    scopeRoot: currentScopeRoot,
    exportedAt: new Date().toISOString(),
    endpointCount: currentEndpoints.length,
    endpoints: currentEndpoints
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8" });
  const blobUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = `exposure-check-endpoints-${currentScopeRoot.replace(/[^a-z0-9.-]+/gi, "-")}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  showToast(`Downloaded ${currentEndpoints.length} sanitized endpoints.`);
}

async function clearEndpointCatalog() {
  if (!currentEndpoints.length || !currentScopeRoot) return;
  if (!confirm(`Clear all ${currentEndpoints.length} saved endpoints for ${currentScopeRoot}?`)) return;
  const response = await chrome.runtime.sendMessage({ type: "clear-endpoint-catalog", scopeRoot: currentScopeRoot });
  if (response?.ok) {
    renderEndpointCatalog([]);
    showToast("The endpoint catalog was cleared.");
  } else {
    showToast(response?.error || "Failed to clear the endpoint catalog.", true);
  }
}

function detailRow(labelText, value) {
  const row = document.createElement("div");
  row.className = "detail-row";
  const label = document.createElement("strong");
  label.textContent = labelText;
  const text = document.createElement("p");
  text.textContent = value || "Not available";
  row.append(label, text);
  return row;
}

function badge(text, className) {
  const element = document.createElement("span");
  element.className = className;
  element.textContent = text;
  return element;
}

function metric(value, label, state) {
  const element = document.createElement("span");
  element.className = `metric metric-${state}`;
  element.innerHTML = `<strong>${Number(value) || 0}</strong> ${label}`;
  return element;
}

function severityLabel(value) {
  return ({ critical: "critical", high: "high", medium: "medium", low: "low", info: "info", positive: "positive" })[value] || value;
}

function confidenceLabel(value) {
  return ({ high: "High", medium: "Medium", low: "Low" })[value] || "Medium";
}

function changeLabel(value) {
  return ({ new: "new", unchanged: "unchanged", resolved: "no longer found" })[value] || value;
}

function formatDate(timestamp, options) {
  return new Intl.DateTimeFormat("en-US", options).format(timestamp);
}

function showToast(message, isError = false) {
  clearTimeout(toastTimer);
  elements.toast.textContent = message;
  elements.toast.dataset.state = isError ? "error" : "success";
  elements.toast.hidden = false;
  toastTimer = setTimeout(() => { elements.toast.hidden = true; }, 4000);
}

function setSummary(state, title, text) {
  elements.summary.dataset.state = state;
  elements.summaryTitle.textContent = title;
  elements.summaryText.textContent = text;
}
