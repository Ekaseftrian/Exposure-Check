const elements = {
  origin: document.querySelector("#origin"),
  autoScan: document.querySelector("#autoScan"),
  summary: document.querySelector("#summary"),
  summaryTitle: document.querySelector("#summaryTitle"),
  summaryText: document.querySelector("#summaryText"),
  scanButton: document.querySelector("#scanButton"),
  checkedCount: document.querySelector("#checkedCount"),
  resultList: document.querySelector("#resultList")
};

let currentTab;

init();

async function init() {
  [currentTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!currentTab || !/^https?:\/\//i.test(currentTab.url || "")) {
    elements.origin.textContent = "Halaman internal Chrome";
    elements.scanButton.disabled = true;
    setSummary("idle", "Tidak dapat dipindai", "Buka halaman HTTP atau HTTPS untuk menjalankan pemeriksaan.");
    return;
  }

  elements.origin.textContent = new URL(currentTab.url).origin;
  elements.origin.title = new URL(currentTab.url).origin;
  const response = await chrome.runtime.sendMessage({ type: "get-state", url: currentTab.url });
  if (!response?.ok) {
    setSummary("risk", "Gagal memuat status", response?.error || "Coba buka ulang popup.");
    return;
  }
  elements.autoScan.checked = response.autoScan;
  response.result ? renderResult(response.result) : setSummary("idle", "Belum dipindai", "Tekan tombol di bawah untuk memeriksa domain ini.");
}

elements.scanButton.addEventListener("click", async () => {
  if (!currentTab) return;
  setLoading(true);
  const response = await chrome.runtime.sendMessage({ type: "scan", tabId: currentTab.id, url: currentTab.url });
  setLoading(false);
  if (response?.ok) renderResult(response.result);
  else setSummary("risk", "Pemindaian gagal", response?.error || "Periksa koneksi lalu coba lagi.");
});

elements.autoScan.addEventListener("change", async () => {
  await chrome.runtime.sendMessage({ type: "set-auto-scan", value: elements.autoScan.checked });
});

function setLoading(loading) {
  elements.scanButton.disabled = loading;
  elements.scanButton.classList.toggle("loading", loading);
  elements.scanButton.querySelector("span").textContent = loading ? "Memindai path dan JavaScript…" : "Pindai sekarang";
  if (loading) setSummary("loading", "Pemeriksaan berjalan", "Membuat baseline soft-404 lalu memeriksa path dan bundle same-origin.");
}

function renderResult(result) {
  const risks = result.findings.filter((item) => ["critical", "high", "medium", "low"].includes(item.severity));
  const time = new Intl.DateTimeFormat("id-ID", { hour: "2-digit", minute: "2-digit" }).format(result.scannedAt);
  if (risks.length) {
    setSummary("risk", `${risks.length} potensi exposure`, `Terverifikasi dari pola konten, dipindai pukul ${time}.`);
  } else {
    setSummary("safe", "Tidak ada exposure terverifikasi", `${result.checked} request aman diperiksa pukul ${time}. Ini bukan jaminan situs bebas celah.`);
  }
  elements.checkedCount.textContent = `${result.pathChecks || 19} path • ${result.scriptsScanned || 0} JS`;

  if (!result.findings.length) {
    elements.resultList.innerHTML = '<div class="empty">Tidak ada endpoint yang cocok dengan signature pemeriksaan.</div>';
    return;
  }
  elements.resultList.replaceChildren(...result.findings.map(createFinding));
}

function createFinding(finding) {
  const item = document.createElement("article");
  item.className = "finding";
  item.dataset.severity = finding.severity;

  const marker = document.createElement("span");
  marker.className = "marker";
  marker.setAttribute("aria-hidden", "true");

  const body = document.createElement("div");
  const title = document.createElement("div");
  title.className = "finding-title";
  title.textContent = finding.title;
  const path = document.createElement("div");
  path.className = "finding-path";
  path.textContent = finding.path;
  body.append(title, path);
  if (finding.detail) {
    const detail = document.createElement("div");
    detail.className = "finding-detail";
    detail.textContent = finding.detail;
    body.append(detail);
  }

  const severity = document.createElement("span");
  severity.className = "severity";
  severity.textContent = severityLabel(finding.severity);
  item.setAttribute("aria-label", `${finding.title}, ${severity.textContent}, ${finding.path}`);
  item.append(marker, body, severity);
  return item;
}

function severityLabel(value) {
  return ({ critical: "kritis", high: "tinggi", medium: "sedang", low: "rendah", info: "info", positive: "baik" })[value] || value;
}

function setSummary(state, title, text) {
  elements.summary.dataset.state = state;
  elements.summaryTitle.textContent = title;
  elements.summaryText.textContent = text;
}
