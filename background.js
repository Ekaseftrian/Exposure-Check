const CHECKS = [
  {
    id: "git-head",
    path: "/.git/HEAD",
    title: "Git repository metadata",
    severity: "critical",
    checkpoint: "source-control",
    test: ({ text }) => /^(ref:\s+refs\/|[a-f0-9]{40}\s*$)/im.test(text)
  },
  {
    id: "git-config",
    path: "/.git/config",
    title: "Git configuration",
    severity: "critical",
    checkpoint: "source-control",
    test: ({ text }) => /^\s*\[core\]/im.test(text) && /repositoryformatversion/im.test(text)
  },
  {
    id: "env",
    path: "/.env",
    title: "Environment configuration",
    severity: "critical",
    checkpoint: "secrets",
    test: ({ text }) => /^(APP_|DB_|DATABASE_|AWS_|MAIL_|REDIS_|SECRET_|API_KEY|JWT_)[A-Z0-9_]*\s*=/m.test(text)
  },
  {
    id: "env-backup",
    path: "/.env.backup",
    title: "Environment backup",
    severity: "critical",
    checkpoint: "secrets",
    test: ({ text }) => /^(APP_|DB_|DATABASE_|AWS_|MAIL_|SECRET_)[A-Z0-9_]*\s*=/m.test(text)
  },
  {
    id: "svn",
    path: "/.svn/entries",
    title: "Subversion metadata",
    severity: "high",
    checkpoint: "source-control",
    test: ({ text }) => /^\s*(8|9|10|12)\s*$/m.test(text) || /svn:/i.test(text)
  },
  {
    id: "hg",
    path: "/.hg/requires",
    title: "Mercurial metadata",
    severity: "high",
    checkpoint: "source-control",
    test: ({ text }) => /(revlogv1|store|fncache)/i.test(text)
  },
  {
    id: "wp-config-backup",
    path: "/wp-config.php.bak",
    title: "WordPress config backup",
    severity: "critical",
    checkpoint: "backup",
    test: ({ text }) => /DB_(NAME|USER|PASSWORD|HOST)/.test(text) || /table_prefix/.test(text)
  },
  {
    id: "config-backup",
    path: "/config.php.bak",
    title: "PHP config backup",
    severity: "high",
    checkpoint: "backup",
    test: ({ text }) => /<\?php/i.test(text) && /(password|database|secret|api.?key)/i.test(text)
  },
  {
    id: "database-sql",
    path: "/database.sql",
    title: "Database dump",
    severity: "critical",
    checkpoint: "backup",
    test: ({ text }) => /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(text)
  },
  {
    id: "backup-zip",
    path: "/backup.zip",
    title: "Public backup archive",
    severity: "high",
    checkpoint: "backup",
    test: ({ bytes }) => bytes[0] === 0x50 && bytes[1] === 0x4b
  },
  {
    id: "phpinfo",
    path: "/phpinfo.php",
    title: "PHP information page",
    severity: "high",
    checkpoint: "debug",
    test: ({ text }) => /<title>phpinfo\(\)<\/title>|PHP Version/i.test(text)
  },
  {
    id: "server-status",
    path: "/server-status?auto",
    title: "Apache server status",
    severity: "medium",
    checkpoint: "debug",
    test: ({ text }) => /(Total Accesses:|ServerVersion:|Scoreboard:)/i.test(text)
  },
  {
    id: "idea-workspace",
    path: "/.idea/workspace.xml",
    title: "IDE workspace metadata",
    severity: "medium",
    checkpoint: "metadata",
    test: ({ text }) => /<project[\s>]/i.test(text) && /<component/i.test(text)
  },
  {
    id: "vscode-settings",
    path: "/.vscode/settings.json",
    title: "Editor workspace settings",
    severity: "low",
    checkpoint: "metadata",
    test: ({ text }) => /^\s*\{[\s\S]*\}\s*$/.test(text) && /"[\w.-]+"\s*:/.test(text)
  },
  {
    id: "gitignore",
    path: "/.gitignore",
    title: "Public .gitignore",
    severity: "info",
    checkpoint: "discovery",
    test: ({ text }) => /(^|\n)\s*(node_modules|vendor|\.env|dist|storage)(\/|\s|$)/im.test(text)
  },
  {
    id: "composer",
    path: "/composer.json",
    title: "Composer manifest",
    severity: "info",
    checkpoint: "fingerprint",
    test: ({ text }) => /"require"\s*:\s*\{/i.test(text) && /"(php|laravel\/framework|symfony\/)/i.test(text)
  },
  {
    id: "package-json",
    path: "/package.json",
    title: "Node package manifest",
    severity: "info",
    checkpoint: "fingerprint",
    test: ({ text }) => /"(dependencies|devDependencies)"\s*:\s*\{/i.test(text)
  },
  {
    id: "robots",
    path: "/robots.txt",
    title: "Robots discovery hints",
    severity: "info",
    checkpoint: "discovery",
    test: ({ text }) => /^(User-agent|Disallow|Allow|Sitemap):/im.test(text)
  },
  {
    id: "security-txt",
    path: "/.well-known/security.txt",
    title: "Security contact published",
    severity: "positive",
    checkpoint: "responsible-disclosure",
    test: ({ text }) => /^(Contact|Expires):/im.test(text)
  }
];

const CACHE_TTL = 10 * 60 * 1000;
const REQUEST_TIMEOUT = 6000;
const MAX_BYTES = 8192;
const CONCURRENCY = 4;
const MAX_SCRIPT_BYTES = 512 * 1024;
const MAX_SCRIPTS = 15;
const SCRIPT_CONCURRENCY = 3;
const MAX_ENDPOINTS_PER_SCRIPT = 12;

const SECRET_PATTERNS = [
  { id: "private-key", title: "Private key tertanam", severity: "critical", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { id: "aws-key", title: "AWS access key ID", severity: "high", regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { id: "github-token", title: "GitHub access token", severity: "critical", regex: /\bgh[pousr]_[A-Za-z0-9_]{20,255}\b/ },
  { id: "stripe-live", title: "Stripe live secret key", severity: "critical", regex: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
  { id: "slack-token", title: "Slack token", severity: "critical", regex: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/ },
  { id: "google-api", title: "Google API key (cek restriction)", severity: "medium", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: "jwt", title: "JWT tertanam", severity: "high", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: "basic-auth", title: "Credential pada URL", severity: "high", regex: /https?:\/\/[^\s/'"<>:@]{2,64}:[^\s/'"<>@]{4,128}@/i }
];

chrome.runtime.onInstalled.addListener(async () => {
  const { autoScan } = await chrome.storage.local.get("autoScan");
  if (typeof autoScan !== "boolean") await chrome.storage.local.set({ autoScan: true });
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete" || !isWebUrl(tab.url)) return;
  const { autoScan = true } = await chrome.storage.local.get("autoScan");
  if (autoScan) await scanTab(tabId, tab.url, false);
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab || !isWebUrl(tab.url)) return;
  const cached = await getCached(new URL(tab.url).origin);
  if (cached) await updateBadge(tabId, cached);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "scan") {
    scanTab(message.tabId, message.url, true)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "get-state") {
    getState(message.url)
      .then((state) => sendResponse({ ok: true, ...state }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "set-auto-scan") {
    chrome.storage.local.set({ autoScan: Boolean(message.value) })
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
});

async function getState(url) {
  const { autoScan = true } = await chrome.storage.local.get("autoScan");
  if (!isWebUrl(url)) return { autoScan, result: null };
  return { autoScan, result: await getCached(new URL(url).origin) };
}

async function scanTab(tabId, url, force) {
  if (!isWebUrl(url)) throw new Error("Halaman ini tidak dapat dipindai.");
  const origin = new URL(url).origin;
  if (!force) {
    const cached = await getCached(origin);
    if (cached) {
      await updateBadge(tabId, cached);
      return cached;
    }
  }

  await chrome.action.setBadgeText({ tabId, text: "…" }).catch(() => {});
  await chrome.action.setBadgeBackgroundColor({ tabId, color: "#475569" }).catch(() => {});

  const findings = [];
  const soft404 = await getSoft404Baseline(origin);
  let cursor = 0;
  const workers = Array.from({ length: CONCURRENCY }, async () => {
    while (cursor < CHECKS.length) {
      const check = CHECKS[cursor++];
      const finding = await runCheck(origin, check, soft404);
      if (finding) findings.push(finding);
    }
  });
  await Promise.all(workers);

  const scriptUrls = await collectScriptUrls(tabId, origin);
  const scriptScan = await scanScripts(origin, scriptUrls, soft404);
  findings.push(...scriptScan.findings);

  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, positive: 5 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);
  const result = {
    origin,
    scannedAt: Date.now(),
    checked: CHECKS.length + 1 + scriptScan.scriptsScanned + scriptScan.mapsChecked,
    pathChecks: CHECKS.length,
    soft404Checked: true,
    scriptsFound: scriptUrls.length,
    scriptsScanned: scriptScan.scriptsScanned,
    sourceMapsChecked: scriptScan.mapsChecked,
    findings
  };
  await chrome.storage.local.set({ [cacheKey(origin)]: result });
  await updateBadge(tabId, result);
  return result;
}

async function runCheck(origin, check, soft404) {
  const candidate = await fetchLimited(origin + check.path, MAX_BYTES);
  if (!candidate || !(candidate.status === 200 || candidate.status === 206)) return null;
  if (new URL(candidate.finalUrl).origin !== origin) return null;
  if (!check.test({ text: candidate.text, bytes: candidate.bytes, response: candidate.response })) return null;
  if (looksLikeSoft404(candidate, soft404)) return null;

  return {
    id: check.id,
    path: check.path,
    title: check.title,
    severity: check.severity,
    checkpoint: check.checkpoint,
    status: candidate.status,
    contentType: candidate.contentType
  };
}

async function getSoft404Baseline(origin) {
  const token = crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return fetchLimited(`${origin}/exposure-check-${token}`, MAX_BYTES);
}

function looksLikeSoft404(candidate, baseline) {
  if (!baseline || !(baseline.status === 200 || baseline.status === 206)) return false;
  if (candidate.contentType !== baseline.contentType) return false;
  const candidateText = normalizeSoft404(candidate.text);
  const baselineText = normalizeSoft404(baseline.text);
  if (candidateText.length < 40 || baselineText.length < 40) return false;
  if (candidateText === baselineText) return true;

  const sizeRatio = Math.min(candidateText.length, baselineText.length) / Math.max(candidateText.length, baselineText.length);
  return sizeRatio > 0.88 && tokenSimilarity(candidateText, baselineText) > 0.86;
}

function normalizeSoft404(text) {
  return text
    .slice(0, 6000)
    .toLowerCase()
    .replace(/\b(requested|request|path|url)\s+["']?[^\s<"']+/g, "$1 <path>")
    .replace(/exposure-check-[a-f0-9-]+/g, "<path>")
    .replace(/\b[0-9a-f]{8,}\b/g, "<id>")
    .replace(/\b\d{2,}\b/g, "<n>")
    .replace(/\s+/g, " ")
    .trim();
}

function tokenSimilarity(left, right) {
  const a = new Set(left.split(/[^a-z0-9_<>&/-]+/).filter((token) => token.length > 2));
  const b = new Set(right.split(/[^a-z0-9_<>&/-]+/).filter((token) => token.length > 2));
  if (!a.size || !b.size) return 0;
  let intersection = 0;
  for (const token of a) if (b.has(token)) intersection++;
  return intersection / (a.size + b.size - intersection);
}

async function collectScriptUrls(tabId, origin) {
  const response = await chrome.tabs.sendMessage(tabId, { type: "collect-script-assets" }).catch(() => null);
  if (!response?.urls) return [];

  const urls = [];
  const seen = new Set();
  for (const rawUrl of response.urls) {
    try {
      const url = new URL(rawUrl);
      url.hash = "";
      if (url.origin !== origin || !/^https?:$/.test(url.protocol) || seen.has(url.href)) continue;
      seen.add(url.href);
      urls.push(url.href);
      if (urls.length >= MAX_SCRIPTS) break;
    } catch {
      // Ignore malformed, blob, and data URLs.
    }
  }
  return urls;
}

async function scanScripts(origin, scriptUrls, soft404) {
  const findings = [];
  let cursor = 0;
  let scriptsScanned = 0;
  let mapsChecked = 0;

  const workers = Array.from({ length: SCRIPT_CONCURRENCY }, async () => {
    while (cursor < scriptUrls.length) {
      const scriptUrl = scriptUrls[cursor++];
      const result = await scanScript(origin, scriptUrl, soft404);
      if (!result) continue;
      scriptsScanned++;
      mapsChecked += result.mapsChecked;
      findings.push(...result.findings);
    }
  });
  await Promise.all(workers);
  return { findings, scriptsScanned, mapsChecked };
}

async function scanScript(origin, scriptUrl, soft404) {
  const asset = await fetchLimited(scriptUrl, MAX_SCRIPT_BYTES);
  if (!asset || !(asset.status === 200 || asset.status === 206)) return null;
  if (new URL(asset.finalUrl).origin !== origin) return null;
  if (looksLikeSoft404(asset, soft404)) return null;

  const scriptPath = safePath(scriptUrl);
  const findings = [];
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.regex.test(asset.text)) {
      findings.push({
        id: `js-${pattern.id}`,
        path: scriptPath,
        title: pattern.title,
        severity: pattern.severity,
        checkpoint: "javascript-secret",
        detail: "Nilai disembunyikan; periksa bundle dan rotasi credential bila valid."
      });
    }
  }

  if (hasGenericHardcodedSecret(asset.text)) {
    findings.push({
      id: "js-generic-secret",
      path: scriptPath,
      title: "Kemungkinan secret hardcoded",
      severity: "high",
      checkpoint: "javascript-secret",
      detail: "Assignment credential literal terdeteksi; nilai tidak disimpan."
    });
  }

  const endpoints = extractHiddenEndpoints(asset.text, origin);
  if (endpoints.length) {
    findings.push({
      id: "js-hidden-endpoints",
      path: scriptPath,
      title: `${endpoints.length} hidden endpoint ditemukan`,
      severity: "info",
      checkpoint: "javascript-endpoint",
      detail: endpoints.join(", ")
    });
  }

  const sourceMap = await detectSourceMap(origin, scriptUrl, asset.text, soft404);
  if (sourceMap.finding) findings.push(sourceMap.finding);
  return { findings, mapsChecked: sourceMap.checked };
}

function hasGenericHardcodedSecret(text) {
  const regex = /(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password)\s*[:=]\s*["'`]([^"'`\r\n]{12,})["'`]/gi;
  let match;
  while ((match = regex.exec(text))) {
    const value = match[1].trim();
    if (/\$\{|process\.env|import\.meta|example|placeholder|changeme|your[_-]|dummy|sample|xxxx|test[_-]?key/i.test(value)) continue;
    if (new Set(value.toLowerCase()).size >= 7) return true;
  }
  return false;
}

function extractHiddenEndpoints(text, origin) {
  const output = new Set();
  const regex = /["'`]((?:https?:\/\/[^\s"'`<>]+)|(?:\/(?:api|v\d+|graphql|admin|internal|private|debug|auth)(?:\/[^\s"'`<>?#]*)?)(?:[?#][^\s"'`<>]*)?)["'`]/gi;
  let match;
  while ((match = regex.exec(text)) && output.size < MAX_ENDPOINTS_PER_SCRIPT) {
    try {
      const url = new URL(match[1], origin);
      if (url.origin !== origin) continue;
      const path = url.pathname
        .replace(/[^\x20-\x7E]/g, "")
        .replace(/(^|\/)[A-Za-z0-9_-]{24,}(?=\/|$)/g, "$1<redacted>")
        .slice(0, 180);
      if (path.length > 1) output.add(path);
    } catch {
      // Ignore dynamic template fragments and malformed URLs.
    }
  }
  return [...output];
}

async function detectSourceMap(origin, scriptUrl, text, soft404) {
  const match = [...text.matchAll(/[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/g)].at(-1);
  if (match && /^data:application\/json/i.test(match[1])) {
    return {
      checked: 0,
      finding: {
        id: "inline-source-map",
        path: safePath(scriptUrl),
        title: "Inline source map tersedia",
        severity: "medium",
        checkpoint: "source-map",
        detail: "Source map ditanam langsung di bundle JavaScript."
      }
    };
  }

  let mapUrl;
  try {
    if (match) {
      mapUrl = new URL(match[1].replace(/["']/g, ""), scriptUrl);
    } else {
      const inferred = new URL(scriptUrl);
      inferred.hash = "";
      inferred.search = "";
      inferred.pathname += ".map";
      mapUrl = inferred;
    }
  } catch {
    return { checked: 0, finding: null };
  }
  if (mapUrl.origin !== origin || !/^https?:$/.test(mapUrl.protocol)) return { checked: 0, finding: null };

  const map = await fetchLimited(mapUrl.href, 128 * 1024);
  if (!map || !(map.status === 200 || map.status === 206) || new URL(map.finalUrl).origin !== origin) {
    return { checked: 1, finding: null };
  }
  if (looksLikeSoft404(map, soft404)) return { checked: 1, finding: null };
  if (!/"version"\s*:\s*3/.test(map.text) || !/"sources"\s*:/.test(map.text)) {
    return { checked: 1, finding: null };
  }

  const embedded = /"sourcesContent"\s*:/.test(map.text);
  return {
    checked: 1,
    finding: {
      id: "exposed-source-map",
      path: safePath(mapUrl.href),
      title: embedded ? "Source map dengan source code" : "Source map publik",
      severity: embedded ? "high" : "medium",
      checkpoint: "source-map",
      detail: embedded ? "sourcesContent terdeteksi; isi source tidak disimpan." : "Daftar file sumber dapat diakses publik."
    }
  };
}

function safePath(url) {
  try {
    return new URL(url).pathname.slice(0, 220);
  } catch {
    return "JavaScript asset";
  }
}

async function fetchLimited(url, limit) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT);
  try {
    const response = await fetch(url, {
      method: "GET",
      cache: "no-store",
      credentials: "omit",
      redirect: "follow",
      headers: { Range: `bytes=0-${limit - 1}` },
      signal: controller.signal
    });
    const bytes = await readLimitedBody(response, limit);
    return {
      response,
      status: response.status,
      finalUrl: response.url,
      contentType: (response.headers.get("content-type") || "unknown").split(";")[0],
      bytes,
      text: new TextDecoder("utf-8", { fatal: false }).decode(bytes)
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function readLimitedBody(response, limit) {
  if (!response.body) return new Uint8Array();
  const reader = response.body.getReader();
  const output = new Uint8Array(limit);
  let written = 0;
  try {
    while (written < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      const length = Math.min(value.length, limit - written);
      output.set(value.subarray(0, length), written);
      written += length;
      if (written >= limit) await reader.cancel();
    }
  } finally {
    reader.releaseLock();
  }
  return output.subarray(0, written);
}

async function updateBadge(tabId, result) {
  const risks = result.findings.filter((item) => ["critical", "high", "medium", "low"].includes(item.severity));
  const text = risks.length ? String(Math.min(risks.length, 99)) : "✓";
  const color = risks.some((item) => item.severity === "critical") ? "#b91c1c" : risks.length ? "#b45309" : "#15803d";
  await chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  await chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  await chrome.action.setTitle({ tabId, title: risks.length ? `${risks.length} potensi exposure ditemukan` : "Tidak ada exposure terverifikasi" }).catch(() => {});
}

async function getCached(origin) {
  const stored = await chrome.storage.local.get(cacheKey(origin));
  const result = stored[cacheKey(origin)];
  return result && Date.now() - result.scannedAt < CACHE_TTL ? result : null;
}

function cacheKey(origin) {
  return `scan:${origin}`;
}

function isWebUrl(url) {
  return typeof url === "string" && /^https?:\/\//i.test(url);
}
