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
    id: "directory-listing",
    path: "/",
    title: "Directory listing enabled",
    severity: "medium",
    checkpoint: "directory-listing",
    test: ({ text }) => isDirectoryListing(text)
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
const MAX_ENDPOINTS_PER_SCRIPT = 250;
const MAX_ENDPOINT_CATALOG = 2000;
const MAX_SUBDOMAINS = 5;
const HISTORY_LIMIT = 10;

const MULTI_LEVEL_SUFFIXES = new Set([
  "co.id", "or.id", "ac.id", "go.id", "web.id", "sch.id",
  "co.uk", "org.uk", "ac.uk", "gov.uk",
  "com.au", "net.au", "org.au", "co.nz", "com.sg", "com.my",
  "co.jp", "co.kr", "com.br", "com.mx", "co.za",
  "github.io", "pages.dev", "vercel.app", "netlify.app", "appspot.com",
  "herokuapp.com", "cloudfront.net"
]);

const SECRET_PATTERNS = [
  { id: "private-key", title: "Embedded private key", severity: "critical", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { id: "aws-key", title: "AWS access key ID", severity: "high", regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/ },
  { id: "github-token", title: "GitHub access token", severity: "critical", regex: /\bgh[pousr]_[A-Za-z0-9_]{20,255}\b/ },
  { id: "stripe-live", title: "Stripe live secret key", severity: "critical", regex: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
  { id: "slack-token", title: "Slack token", severity: "critical", regex: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/ },
  { id: "google-api", title: "Google API key (review restrictions)", severity: "medium", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: "jwt", title: "Embedded JWT", severity: "high", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { id: "basic-auth", title: "Credentials embedded in URL", severity: "high", regex: /https?:\/\/[^\s/'"<>:@]{2,64}:[^\s/'"<>@]{4,128}@/i }
];

chrome.runtime.onInstalled.addListener(async () => {
  const { autoScan, scanSubdomains } = await chrome.storage.local.get(["autoScan", "scanSubdomains"]);
  if (typeof autoScan !== "boolean") await chrome.storage.local.set({ autoScan: true });
  if (typeof scanSubdomains !== "boolean") await chrome.storage.local.set({ scanSubdomains: false });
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
  if (message?.type === "set-scan-subdomains") {
    chrome.storage.local.set({ scanSubdomains: Boolean(message.value) })
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "clear-endpoint-catalog") {
    clearEndpointCatalog(message.scopeRoot)
      .then(() => sendResponse({ ok: true, endpoints: [] }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "ignore-finding") {
    ignoreFinding(message.origin, message.fingerprint, message.tabId)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "clear-ignored") {
    clearIgnored(message.origin, message.tabId)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
});

async function getState(url) {
  const { autoScan = true, scanSubdomains = false } = await chrome.storage.local.get(["autoScan", "scanSubdomains"]);
  if (!isWebUrl(url)) return { autoScan, scanSubdomains, result: null, endpoints: [] };
  const parsed = new URL(url);
  const scopeRoot = getScopeRoot(parsed.hostname);
  return {
    autoScan,
    scanSubdomains,
    scopeRoot,
    result: await getStoredResult(parsed.origin),
    endpoints: await getEndpointCatalog(scopeRoot)
  };
}

async function scanTab(tabId, url, force) {
  if (!isWebUrl(url)) throw new Error("This page cannot be scanned.");
  const parsedUrl = new URL(url);
  const origin = parsedUrl.origin;
  const scopeRoot = getScopeRoot(parsedUrl.hostname);
  const previous = await getStoredResult(origin);
  if (!force) {
    const cached = await getCached(origin);
    if (cached) {
      await updateBadge(tabId, cached);
      return cached;
    }
  }

  await chrome.action.setBadgeText({ tabId, text: "…" }).catch(() => {});
  await chrome.action.setBadgeBackgroundColor({ tabId, color: "#475569" }).catch(() => {});

  const { scanSubdomains = false } = await chrome.storage.local.get("scanSubdomains");
  const pageAssets = await collectPageAssets(tabId);
  const targetOrigins = buildTargetOrigins(origin, pageAssets.discoveredUrls, scopeRoot, scanSubdomains);
  const originScans = await mapWithConcurrency(
    targetOrigins,
    2,
    async (targetOrigin) => {
      const soft404 = await getSoft404Baseline(targetOrigin);
      if (!soft404 && targetOrigin !== origin) {
        return { targetOrigin, soft404: null, reachable: false, findings: [] };
      }
      const pathFindings = await mapWithConcurrency(
        CHECKS,
        CONCURRENCY,
        (check) => runCheck(targetOrigin, check, soft404)
      );
      return { targetOrigin, soft404, reachable: true, findings: pathFindings.filter(Boolean) };
    }
  );
  const findings = originScans.flatMap((scan) => scan.findings);
  const soft404ByOrigin = new Map(originScans.map((scan) => [scan.targetOrigin, scan.soft404]));
  const scannedOrigins = originScans.filter((scan) => scan.reachable).map((scan) => scan.targetOrigin);

  const scriptUrls = collectScriptUrls(pageAssets, origin, scopeRoot, scanSubdomains);
  const scriptScan = await scanScripts(scopeRoot, scriptUrls, soft404ByOrigin);
  findings.push(...scriptScan.findings);
  const runtimeEndpoints = endpointRecordsFromUrls(pageAssets.runtimeEndpoints, scopeRoot, "runtime");
  const endpointCatalog = await mergeEndpointCatalog(scopeRoot, [...runtimeEndpoints, ...scriptScan.endpoints]);

  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, positive: 5 };
  const allFindings = findings
    .map((finding) => enrichFinding(origin, finding))
    .sort((a, b) => order[a.severity] - order[b.severity]);
  const ignored = await getIgnoreRules(origin);
  const visibleFindings = allFindings.filter((finding) => !ignored.has(finding.fingerprint));
  const comparison = compareFindings(visibleFindings, previous?.findings || []);
  for (const finding of visibleFindings) {
    finding.changeStatus = comparison.newFingerprints.includes(finding.fingerprint) ? "new" : "unchanged";
  }
  const result = {
    origin,
    scopeRoot,
    scannedAt: Date.now(),
    checked: targetOrigins.length + scannedOrigins.length * CHECKS.length + scriptScan.scriptsScanned + scriptScan.mapsChecked,
    pathChecks: scannedOrigins.length * CHECKS.length,
    soft404Checked: true,
    subdomainScanEnabled: Boolean(scanSubdomains),
    subdomainsDiscovered: discoveredOrigins(pageAssets.discoveredUrls, scopeRoot, origin).length,
    subdomainsScanned: scannedOrigins.filter((targetOrigin) => targetOrigin !== origin).length,
    scannedOrigins,
    scriptsFound: scriptUrls.length,
    scriptsScanned: scriptScan.scriptsScanned,
    sourceMapsChecked: scriptScan.mapsChecked,
    endpointCount: endpointCatalog.length,
    endpointsDiscoveredThisScan: runtimeEndpoints.length + scriptScan.endpoints.length,
    ignoredCount: allFindings.length - visibleFindings.length,
    comparison: publicComparison(comparison),
    findings: visibleFindings,
    allFindings
  };
  result.history = await appendHistory(origin, result);
  await chrome.storage.local.set({ [cacheKey(origin)]: result });
  await updateBadge(tabId, result);
  return { ...result, endpointCatalog };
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
    targetOrigin: origin,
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

function isDirectoryListing(text) {
  const sample = String(text || "").slice(0, 12000);
  const hasHeading = /<(?:title|h1)>\s*(?:Index of|Directory listing for)\s+\/[^<]*<\/(?:title|h1)>/i.test(sample);
  if (!hasHeading) return false;

  const linkCount = (sample.match(/<a\s+[^>]*href\s*=/gi) || []).length;
  const signatureCount = [
    /Parent Directory|\[To Parent Directory\]/i,
    /[?&]C=[NMSD];O=[AD]/i,
    /<address>\s*(?:Apache|nginx)[^<]*Server/i,
    /<hr>\s*<center>nginx<\/center>/i,
    /Directory listing for\s+\//i
  ].filter((pattern) => pattern.test(sample)).length;

  return linkCount >= 2 && signatureCount >= 1;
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

async function collectPageAssets(tabId) {
  const response = await chrome.tabs.sendMessage(tabId, { type: "collect-script-assets" }).catch(() => null);
  return {
    urls: Array.isArray(response?.urls) ? response.urls : [],
    discoveredUrls: Array.isArray(response?.discoveredUrls) ? response.discoveredUrls : [],
    runtimeEndpoints: Array.isArray(response?.runtimeEndpoints) ? response.runtimeEndpoints : []
  };
}

function collectScriptUrls(pageAssets, origin, scopeRoot, includeSubdomains) {
  const urls = [];
  const seen = new Set();
  for (const rawUrl of pageAssets.urls) {
    try {
      const url = new URL(rawUrl);
      url.hash = "";
      const allowed = includeSubdomains ? isHostInScope(url.hostname, scopeRoot) : url.origin === origin;
      if (!allowed || !/^https?:$/.test(url.protocol) || seen.has(url.href)) continue;
      seen.add(url.href);
      urls.push(url.href);
      if (urls.length >= MAX_SCRIPTS) break;
    } catch {
      // Ignore malformed, blob, and data URLs.
    }
  }
  return urls;
}

function discoveredOrigins(rawUrls, scopeRoot, currentOrigin) {
  const origins = new Map();
  const currentHost = new URL(currentOrigin).hostname;
  for (const rawUrl of rawUrls || []) {
    try {
      const url = new URL(rawUrl);
      if (!/^https?:$/.test(url.protocol) || !isHostInScope(url.hostname, scopeRoot) || url.hostname === currentHost) continue;
      const previous = origins.get(url.hostname);
      if (!previous || (previous.startsWith("http://") && url.protocol === "https:")) {
        origins.set(url.hostname, url.origin);
      }
    } catch {
      // Ignore malformed and non-network URLs.
    }
  }
  return [...origins.values()].sort();
}

function buildTargetOrigins(origin, rawUrls, scopeRoot, includeSubdomains) {
  if (!includeSubdomains) return [origin];
  return [origin, ...discoveredOrigins(rawUrls, scopeRoot, origin).slice(0, MAX_SUBDOMAINS)];
}

async function scanScripts(scopeRoot, scriptUrls, soft404ByOrigin) {
  const results = await mapWithConcurrency(
    scriptUrls,
    SCRIPT_CONCURRENCY,
    (scriptUrl) => scanScript(scopeRoot, scriptUrl, soft404ByOrigin.get(new URL(scriptUrl).origin))
  );
  const completed = results.filter(Boolean);
  const findings = completed.flatMap((result) => result.findings);
  const endpoints = completed.flatMap((result) => result.endpoints);
  const scriptsScanned = completed.length;
  const mapsChecked = completed.reduce((total, result) => total + result.mapsChecked, 0);
  return { findings, endpoints, scriptsScanned, mapsChecked };
}

async function scanScript(scopeRoot, scriptUrl, soft404) {
  const scriptOrigin = new URL(scriptUrl).origin;
  const asset = await fetchLimited(scriptUrl, MAX_SCRIPT_BYTES);
  if (!asset || !(asset.status === 200 || asset.status === 206)) return null;
  if (new URL(asset.finalUrl).origin !== scriptOrigin) return null;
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
        detail: "The matched value is hidden; review the bundle and rotate the credential if it is valid."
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
      detail: "A literal credential assignment was detected; the value was not stored."
    });
  }

  const endpoints = extractEndpointRecords(asset.text, scriptOrigin, scopeRoot, scriptPath);
  if (endpoints.length) {
    findings.push({
      id: "js-hidden-endpoints",
      path: scriptPath,
      title: `${endpoints.length} hidden endpoint${endpoints.length === 1 ? "" : "s"} found`,
      severity: "info",
      checkpoint: "javascript-endpoint",
      detail: endpoints.slice(0, 20).map((endpoint) => `${endpoint.host}${endpoint.path}`).join(", ")
    });
  }

  const sourceMap = await detectSourceMap(scriptOrigin, scriptUrl, asset.text, soft404);
  if (sourceMap.finding) findings.push(sourceMap.finding);
  return {
    findings: findings.map((finding) => ({ ...finding, targetOrigin: scriptOrigin })),
    endpoints,
    mapsChecked: sourceMap.checked
  };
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

function extractEndpointRecords(text, origin, scopeRoot, sourcePath = "") {
  const output = new Map();
  const regex = /["'`]((?:https?:\/\/[^\s"'`<>]+)|(?:(?:\/|\.\.?\/)?(?:api|v\d+|graphql|admin|internal|private|debug|auth)(?:\/[^\s"'`<>?#]*)?)(?:[?#][^\s"'`<>]*)?)["'`]/gi;
  let match;
  while ((match = regex.exec(text)) && output.size < MAX_ENDPOINTS_PER_SCRIPT) {
    try {
      const url = new URL(match[1], origin);
      if (!isHostInScope(url.hostname, scopeRoot)) continue;
      const record = endpointRecord(url, "javascript", sourcePath);
      if (record) output.set(record.url, record);
    } catch {
      // Ignore dynamic template fragments and malformed URLs.
    }
  }
  return [...output.values()];
}

function extractHiddenEndpoints(text, origin) {
  const parsed = new URL(origin);
  return extractEndpointRecords(text, origin, getScopeRoot(parsed.hostname))
    .filter((endpoint) => endpoint.origin === parsed.origin)
    .map((endpoint) => endpoint.path);
}

function endpointRecordsFromUrls(rawUrls, scopeRoot, source) {
  const output = new Map();
  for (const rawUrl of rawUrls || []) {
    try {
      const url = new URL(rawUrl);
      if (!isHostInScope(url.hostname, scopeRoot)) continue;
      const record = endpointRecord(url, source);
      if (record) output.set(record.url, record);
    } catch {
      // Ignore malformed runtime entries.
    }
  }
  return [...output.values()];
}

function endpointRecord(url, source, sourcePath = "") {
  if (!/^https?:$/.test(url.protocol)) return null;
  const path = url.pathname
    .replace(/[^\x20-\x7E]/g, "")
    .replace(/(^|\/)[A-Za-z0-9_-]{24,}(?=\/|$)/g, "$1<redacted>")
    .slice(0, 300);
  if (!path || path === "/") return null;
  const safeOrigin = `${url.protocol}//${url.host}`;
  return {
    url: `${safeOrigin}${path}`,
    origin: safeOrigin,
    host: url.hostname.toLowerCase(),
    path,
    source,
    sourcePath: String(sourcePath || "").slice(0, 220)
  };
}

async function detectSourceMap(origin, scriptUrl, text, soft404) {
  const match = [...text.matchAll(/[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)/g)].at(-1);
  if (match && /^data:application\/json/i.test(match[1])) {
    return {
      checked: 0,
      finding: {
        id: "inline-source-map",
        path: safePath(scriptUrl),
        title: "Inline source map available",
        severity: "medium",
        checkpoint: "source-map",
        detail: "The source map is embedded directly in the JavaScript bundle."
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
      title: embedded ? "Source map with source code" : "Public source map",
      severity: embedded ? "high" : "medium",
      checkpoint: "source-map",
      detail: embedded ? "sourcesContent was detected; source content was not stored." : "The source file list is publicly accessible."
    }
  };
}

function enrichFinding(origin, finding) {
  const confidence = confidenceFor(finding);
  const findingOrigin = finding.targetOrigin || origin;
  return {
    ...finding,
    url: safeFindingUrl(findingOrigin, finding.path),
    location: locationFor(finding),
    impact: impactFor(finding),
    evidence: evidenceFor(finding),
    confidence: confidence.level,
    confidenceReason: confidence.reason,
    fingerprint: findingFingerprint(finding)
  };
}

function confidenceFor(finding) {
  if (finding.id === "js-hidden-endpoints") {
    return { level: "low", reason: "The endpoint was found as a bundle literal, but this does not prove that it is active or sensitive." };
  }
  if (finding.id === "js-generic-secret") {
    return { level: "medium", reason: "A literal credential assignment matched after common placeholders were excluded, but the credential type is not confirmed." };
  }
  if (finding.id === "inline-source-map") {
    return { level: "medium", reason: "An inline source map declaration was found directly in the JavaScript bundle." };
  }
  if (finding.checkpoint === "javascript-secret") {
    return { level: "high", reason: "A specific credential signature matched in a same-origin bundle; the value was intentionally not stored." };
  }
  if (finding.checkpoint === "source-map") {
    return { level: "high", reason: "The same-origin source map was accessible and its version/sources structure was validated." };
  }
  if (finding.checkpoint === "directory-listing") {
    return { level: "high", reason: "The page contains an index heading, multiple links, and a recognized autoindex server marker." };
  }
  return { level: "high", reason: "The same-origin response matched the expected content signature and differed from the soft-404 baseline." };
}

function locationFor(finding) {
  let host = "";
  try {
    host = finding.targetOrigin ? ` on ${new URL(finding.targetOrigin).hostname}` : "";
  } catch {
    host = "";
  }
  if (finding.checkpoint === "javascript-secret" || finding.checkpoint === "javascript-endpoint") return `Public JavaScript bundle${host}`;
  if (finding.checkpoint === "source-map") return `JavaScript source map${host}`;
  if (finding.checkpoint === "directory-listing") return `Public directory index${host}`;
  return `Public path${host}`;
}

function impactFor(finding) {
  const impacts = {
    "source-control": "Repository metadata may reveal code structure, branches, remotes, or help reconstruct source files.",
    secrets: "The configuration may contain credentials and should be restricted immediately; rotate valid credentials.",
    backup: "A public backup may expose source code, configuration, or application data.",
    debug: "Runtime and server details may support fingerprinting and follow-up attacks.",
    metadata: "Workspace metadata may reveal project structure and developer information.",
    discovery: "This information may assist asset discovery; verify that publication is intentional.",
    fingerprint: "A public manifest reveals dependencies and versions that may support fingerprinting.",
    "responsible-disclosure": "A security contact is available for responsible vulnerability disclosure.",
    "javascript-secret": "Visitors may copy credentials from the bundle; review restrictions and rotate them when required.",
    "javascript-endpoint": "Internal or undocumented endpoints may expand the attack surface.",
    "source-map": "Source maps may reveal filenames, application structure, and sometimes original source code.",
    "directory-listing": "Visitors can enumerate publicly listed files and directories, which may expose backups, logs, or internal artifacts."
  };
  return impacts[finding.checkpoint] || "Review this exposure and confirm that public access is required.";
}

function evidenceFor(finding) {
  if (finding.checkpoint === "javascript-secret") return finding.detail || "A credential signature matched; the value was redacted.";
  if (finding.checkpoint === "javascript-endpoint") return `Sanitized endpoints: ${finding.detail || "not available"}`;
  if (finding.checkpoint === "source-map") return finding.detail || "The source map structure was verified.";
  if (finding.checkpoint === "directory-listing") return "An index heading, multiple links, and a recognized autoindex marker were found.";
  return `HTTP ${finding.status || 200}; content-type ${finding.contentType || "unknown"}; ${finding.checkpoint} signature matched.`;
}

function safeFindingUrl(origin, path) {
  try {
    const url = new URL(path || "/", origin);
    if (url.origin !== origin || !/^https?:$/.test(url.protocol)) return origin;
    url.username = "";
    url.password = "";
    url.hash = "";
    for (const [key, value] of [...url.searchParams.entries()]) {
      if (value) url.searchParams.set(key, "<redacted>");
    }
    return url.href.replace(/%3Credacted%3E/gi, "<redacted>");
  } catch {
    return origin;
  }
}

function findingFingerprint(finding) {
  return `${String(finding.id || "finding").slice(0, 80)}::${String(finding.targetOrigin || "").slice(0, 220)}::${String(finding.path || "/").slice(0, 220)}`;
}

function compareFindings(current, previous) {
  const currentMap = new Map(current.map((finding) => [finding.fingerprint || findingFingerprint(finding), finding]));
  const previousMap = new Map(previous.map((finding) => [finding.fingerprint || findingFingerprint(finding), finding]));
  const newFingerprints = [...currentMap.keys()].filter((key) => !previousMap.has(key));
  const unchangedFingerprints = [...currentMap.keys()].filter((key) => previousMap.has(key));
  const resolvedFindings = [...previousMap.entries()]
    .filter(([key]) => !currentMap.has(key))
    .map(([fingerprint, finding]) => ({
      fingerprint,
      title: finding.title,
      path: finding.path,
      severity: finding.severity
    }));
  return { newFingerprints, unchangedFingerprints, resolvedFindings };
}

function publicComparison(comparison) {
  return {
    new: comparison.newFingerprints.length,
    unchanged: comparison.unchangedFingerprints.length,
    resolved: comparison.resolvedFindings.length,
    resolvedFindings: comparison.resolvedFindings.slice(0, 20)
  };
}

async function appendHistory(origin, result) {
  const key = historyKey(origin);
  const stored = await chrome.storage.local.get(key);
  const history = Array.isArray(stored[key]) ? stored[key] : [];
  history.push({
    scannedAt: result.scannedAt,
    checked: result.checked,
    findingCount: result.findings.length,
    criticalCount: result.findings.filter((finding) => finding.severity === "critical").length,
    findings: result.findings.map(historyFinding)
  });
  const trimmed = history.slice(-HISTORY_LIMIT);
  await chrome.storage.local.set({ [key]: trimmed });
  return trimmed.slice().reverse();
}

function historyFinding(finding) {
  return {
    fingerprint: finding.fingerprint,
    id: finding.id,
    title: finding.title,
    path: finding.path,
    targetOrigin: finding.targetOrigin,
    severity: finding.severity,
    confidence: finding.confidence
  };
}

async function getIgnoreRules(origin) {
  const key = ignoreKey(origin);
  const stored = await chrome.storage.local.get(key);
  return new Set(Array.isArray(stored[key]) ? stored[key] : []);
}

async function ignoreFinding(origin, fingerprint, tabId) {
  if (!isWebUrl(origin) || typeof fingerprint !== "string") throw new Error("Invalid finding.");
  const result = await getStoredResult(origin);
  if (!result) throw new Error("Scan result not found.");
  const allFindings = result.allFindings || result.findings || [];
  if (!allFindings.some((finding) => (finding.fingerprint || findingFingerprint(finding)) === fingerprint)) {
    throw new Error("The finding is no longer available.");
  }

  const key = ignoreKey(origin);
  const rules = await getIgnoreRules(origin);
  rules.add(fingerprint);
  const findings = allFindings.filter((finding) => !rules.has(finding.fingerprint || findingFingerprint(finding)));
  const ignoredFinding = allFindings.find((finding) => (finding.fingerprint || findingFingerprint(finding)) === fingerprint);
  const comparison = { ...(result.comparison || {}) };
  if (ignoredFinding?.changeStatus === "new") comparison.new = Math.max(0, (comparison.new || 0) - 1);
  if (ignoredFinding?.changeStatus === "unchanged") comparison.unchanged = Math.max(0, (comparison.unchanged || 0) - 1);
  const history = Array.isArray(result.history) ? result.history.map((entry) => ({ ...entry })) : [];
  if (history[0]?.scannedAt === result.scannedAt) {
    history[0].findingCount = findings.length;
    history[0].criticalCount = findings.filter((finding) => finding.severity === "critical").length;
    history[0].findings = findings.map(historyFinding);
  }
  const updated = {
    ...result,
    findings,
    ignoredCount: allFindings.length - findings.length,
    comparison,
    history
  };
  const historyAscending = history.slice().reverse();
  await chrome.storage.local.set({
    [key]: [...rules],
    [cacheKey(origin)]: updated,
    [historyKey(origin)]: historyAscending
  });
  if (Number.isInteger(tabId)) await updateBadge(tabId, updated);
  return updated;
}

async function clearIgnored(origin, tabId) {
  if (!isWebUrl(origin)) throw new Error("Invalid origin.");
  const result = await getStoredResult(origin);
  if (!result) throw new Error("Scan result not found.");
  const findings = (result.allFindings || result.findings || []).map((finding) => ({ ...finding }));
  const history = Array.isArray(result.history) ? result.history.map((entry) => ({ ...entry })) : [];
  const rawComparison = compareFindings(findings, history[1]?.findings || []);
  for (const finding of findings) {
    finding.changeStatus = rawComparison.newFingerprints.includes(finding.fingerprint) ? "new" : "unchanged";
  }
  const comparison = publicComparison(rawComparison);
  if (history[0]?.scannedAt === result.scannedAt) {
    history[0].findingCount = findings.length;
    history[0].criticalCount = findings.filter((finding) => finding.severity === "critical").length;
    history[0].findings = findings.map(historyFinding);
  }
  const updated = { ...result, findings, ignoredCount: 0, comparison, history };
  await chrome.storage.local.set({
    [ignoreKey(origin)]: [],
    [cacheKey(origin)]: updated,
    [historyKey(origin)]: history.slice().reverse()
  });
  if (Number.isInteger(tabId)) await updateBadge(tabId, updated);
  return updated;
}

async function mapWithConcurrency(items, limit, task) {
  const output = new Array(items.length);
  let cursor = 0;
  const workerCount = Math.min(Math.max(1, limit), Math.max(1, items.length));
  await Promise.all(Array.from({ length: workerCount }, async () => {
    while (cursor < items.length) {
      const index = cursor++;
      output[index] = await task(items[index], index);
    }
  }));
  return output;
}

function safePath(url) {
  try {
    return new URL(url).pathname.slice(0, 220);
  } catch {
    return "JavaScript asset";
  }
}

async function fetchLimited(url, limit, timeout = REQUEST_TIMEOUT) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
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
  await chrome.action.setTitle({ tabId, title: risks.length ? `${risks.length} potential exposure${risks.length === 1 ? "" : "s"} found` : "No verified exposure found" }).catch(() => {});
}

async function getCached(origin) {
  const result = await getStoredResult(origin);
  return result && Date.now() - result.scannedAt < CACHE_TTL ? result : null;
}

async function getStoredResult(origin) {
  const stored = await chrome.storage.local.get(cacheKey(origin));
  return stored[cacheKey(origin)] || null;
}

function getScopeRoot(hostname) {
  const host = String(hostname || "").toLowerCase().replace(/^\.+|\.+$/g, "");
  if (!host || host === "localhost" || host.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return host;
  const parts = host.split(".").filter(Boolean);
  if (parts.length <= 2) return host;
  const suffix = parts.slice(-2).join(".");
  return parts.slice(MULTI_LEVEL_SUFFIXES.has(suffix) ? -3 : -2).join(".");
}

function isHostInScope(hostname, scopeRoot) {
  const host = String(hostname || "").toLowerCase().replace(/\.$/, "");
  const root = String(scopeRoot || "").toLowerCase().replace(/\.$/, "");
  return Boolean(root) && (host === root || host.endsWith(`.${root}`));
}

async function getEndpointCatalog(scopeRoot) {
  if (!scopeRoot) return [];
  const key = endpointCatalogKey(scopeRoot);
  const stored = await chrome.storage.local.get(key);
  return Array.isArray(stored[key]) ? stored[key] : [];
}

async function mergeEndpointCatalog(scopeRoot, records) {
  const existing = await getEndpointCatalog(scopeRoot);
  const catalog = new Map(existing.map((record) => [record.url, record]));
  const uniqueIncoming = new Map((records || []).filter((record) => record?.url).map((record) => [record.url, record]));
  const now = Date.now();

  for (const record of uniqueIncoming.values()) {
    const previous = catalog.get(record.url);
    const sources = new Set([...(previous?.sources || []), record.source].filter(Boolean));
    const sourcePaths = new Set([...(previous?.sourcePaths || []), record.sourcePath].filter(Boolean));
    catalog.set(record.url, {
      url: record.url,
      origin: record.origin,
      host: record.host,
      path: record.path,
      sources: [...sources].slice(0, 10),
      sourcePaths: [...sourcePaths].slice(0, 10),
      firstSeen: previous?.firstSeen || now,
      lastSeen: now,
      seenCount: (previous?.seenCount || 0) + 1
    });
  }

  const updated = [...catalog.values()]
    .sort((left, right) => right.lastSeen - left.lastSeen || left.url.localeCompare(right.url))
    .slice(0, MAX_ENDPOINT_CATALOG);
  await chrome.storage.local.set({ [endpointCatalogKey(scopeRoot)]: updated });
  return updated;
}

async function clearEndpointCatalog(scopeRoot) {
  if (!scopeRoot || !/^[a-z0-9.:[\]-]+$/i.test(scopeRoot)) throw new Error("Invalid endpoint scope.");
  await chrome.storage.local.set({ [endpointCatalogKey(scopeRoot)]: [] });
}

function cacheKey(origin) {
  return `scan:${origin}`;
}

function historyKey(origin) {
  return `history:${origin}`;
}

function ignoreKey(origin) {
  return `ignore:${origin}`;
}

function endpointCatalogKey(scopeRoot) {
  return `endpoints:${scopeRoot}`;
}

function isWebUrl(url) {
  return typeof url === "string" && /^https?:\/\//i.test(url);
}
