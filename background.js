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
const STORAGE_SOFT_LIMIT = 8 * 1024 * 1024;
const ENDPOINT_CATALOG_BYTE_LIMIT = 1536 * 1024;
const MAX_STORED_ORIGINS = 40;
const MAX_STORED_SCOPES = 25;
const STORAGE_MAX_AGE = 30 * 24 * 60 * 60 * 1000;
const MAX_CUSTOM_PACKS = 20;
const MAX_CUSTOM_CHECKS = 100;
const USER_AGENT_RULE_START = 900000;
const USER_AGENT_RULE_END = 900999;

const OPENAPI_PATHS = [
  "/openapi.json",
  "/swagger.json",
  "/v3/api-docs",
  "/api-docs",
  "/openapi.yaml",
  "/openapi.yml",
  "/swagger/v1/swagger.json",
  "/docs/openapi.json"
];

const USER_AGENT_PRESETS = {
  default: "",
  bugbounty: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 ExposureCheck/2.0 SecurityResearch",
  mobile: "Mozilla/5.0 (Linux; Android 14; SecurityResearch) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 ExposureCheck/2.0"
};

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
  await cleanupStorage();
  await syncUserAgentRules();
});

chrome.runtime.onStartup.addListener(() => {
  cleanupStorage().catch(() => {});
  syncUserAgentRules().catch(() => {});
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
  if (message?.type === "get-settings") {
    getSettings()
      .then((settings) => sendResponse({ ok: true, ...settings }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "get-storage-stats") {
    getStorageStats()
      .then((stats) => sendResponse({ ok: true, ...stats }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "cleanup-storage") {
    cleanupStorage({ aggressive: true })
      .then((stats) => sendResponse({ ok: true, ...stats }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "save-profile") {
    saveScopeProfile(message.profile)
      .then((profiles) => sendResponse({ ok: true, profiles }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "delete-profile") {
    deleteScopeProfile(message.profileId)
      .then((profiles) => sendResponse({ ok: true, profiles }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "save-custom-pack") {
    saveCustomPack(message.pack)
      .then((packs) => sendResponse({ ok: true, packs }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "delete-custom-pack") {
    deleteCustomPack(message.packId)
      .then((packs) => sendResponse({ ok: true, packs }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "ingest-devtools-endpoints") {
    ingestDevtoolsEndpoints(message.tabId, message.entries)
      .then((result) => sendResponse({ ok: true, ...result }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }
  if (message?.type === "get-devtools-state") {
    getDevtoolsState(message.tabId)
      .then((state) => sendResponse({ ok: true, ...state }))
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
  const profiles = await getScopeProfiles();
  const profile = findProfileForHost(parsed.hostname, profiles);
  const scopeRoot = profile ? matchingProfileRoot(parsed.hostname, profile) : getScopeRoot(parsed.hostname);
  return {
    autoScan,
    scanSubdomains: profile ? profile.scanSubdomains : scanSubdomains,
    scopeRoot,
    activeProfile: profile ? publicProfile(profile) : null,
    result: await getStoredResult(parsed.origin),
    endpoints: await getEndpointCatalog(scopeRoot)
  };
}

async function scanTab(tabId, url, force) {
  if (!isWebUrl(url)) throw new Error("This page cannot be scanned.");
  const parsedUrl = new URL(url);
  const origin = parsedUrl.origin;
  const profiles = await getScopeProfiles();
  const profile = findProfileForHost(parsedUrl.hostname, profiles);
  const scopeRoot = profile ? matchingProfileRoot(parsedUrl.hostname, profile) : getScopeRoot(parsedUrl.hostname);
  await cleanupStorage({ preserveKeys: [cacheKey(origin), historyKey(origin), endpointCatalogKey(scopeRoot)] }).catch(() => {});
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

  const { scanSubdomains: globalSubdomains = false } = await chrome.storage.local.get("scanSubdomains");
  const scanSubdomains = profile ? profile.scanSubdomains : globalSubdomains;
  const requestBudget = profile?.requestBudget || 200;
  const customCheckCapacity = Math.max(0, requestBudget - CHECKS.length - OPENAPI_PATHS.length - 1);
  const customChecks = compileCustomChecks(await getCustomPacks()).slice(0, customCheckCapacity);
  const allChecks = [...CHECKS, ...customChecks];
  const configuredMaxSubdomains = profile?.maxSubdomains ?? MAX_SUBDOMAINS;
  const perOriginRequests = allChecks.length + OPENAPI_PATHS.length + 1;
  const budgetOriginLimit = Math.max(1, Math.floor(requestBudget / Math.max(1, perOriginRequests)));
  const allowedSubdomains = Math.max(0, Math.min(configuredMaxSubdomains, budgetOriginLimit - 1));
  const pageAssets = await collectPageAssets(tabId);
  const targetOrigins = buildTargetOrigins(origin, pageAssets.discoveredUrls, scopeRoot, scanSubdomains, profile, allowedSubdomains);
  const originScans = await mapWithConcurrency(
    targetOrigins,
    2,
    async (targetOrigin) => {
      const soft404 = await getSoft404Baseline(targetOrigin);
      if (!soft404 && targetOrigin !== origin) {
        return { targetOrigin, soft404: null, reachable: false, findings: [] };
      }
      const pathFindings = await mapWithConcurrency(
        allChecks,
        CONCURRENCY,
        (check) => runCheck(targetOrigin, check, soft404)
      );
      return { targetOrigin, soft404, reachable: true, findings: pathFindings.filter(Boolean) };
    }
  );
  const findings = originScans.flatMap((scan) => scan.findings);
  const soft404ByOrigin = new Map(originScans.map((scan) => [scan.targetOrigin, scan.soft404]));
  const scannedOrigins = originScans.filter((scan) => scan.reachable).map((scan) => scan.targetOrigin);

  const openApiScans = await mapWithConcurrency(
    scannedOrigins,
    2,
    (targetOrigin) => scanOpenApi(targetOrigin, soft404ByOrigin.get(targetOrigin), scopeRoot, profile)
  );
  findings.push(...openApiScans.flatMap((scan) => scan.findings));
  const openApiEndpoints = openApiScans.flatMap((scan) => scan.endpoints);

  const scriptUrls = collectScriptUrls(pageAssets, origin, scopeRoot, scanSubdomains, profile);
  const scriptScan = await scanScripts(scopeRoot, scriptUrls, soft404ByOrigin, profile);
  findings.push(...scriptScan.findings);
  const runtimeEndpoints = endpointRecordsFromUrls(pageAssets.runtimeEndpoints, scopeRoot, "runtime", profile);
  const endpointCatalog = await mergeEndpointCatalog(scopeRoot, [...runtimeEndpoints, ...scriptScan.endpoints, ...openApiEndpoints]);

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
    checked: targetOrigins.length + scannedOrigins.length * (allChecks.length + OPENAPI_PATHS.length) + scriptScan.scriptsScanned + scriptScan.mapsChecked,
    pathChecks: scannedOrigins.length * allChecks.length,
    customChecks: customChecks.length,
    openApiChecks: scannedOrigins.length * OPENAPI_PATHS.length,
    openApiDocuments: openApiScans.reduce((total, scan) => total + scan.documents, 0),
    activeProfile: profile ? publicProfile(profile) : null,
    requestBudget,
    soft404Checked: true,
    subdomainScanEnabled: Boolean(scanSubdomains),
    subdomainsDiscovered: discoveredOrigins(pageAssets.discoveredUrls, scopeRoot, origin, profile).length,
    subdomainsScanned: scannedOrigins.filter((targetOrigin) => targetOrigin !== origin).length,
    scannedOrigins,
    scriptsFound: scriptUrls.length,
    scriptsScanned: scriptScan.scriptsScanned,
    sourceMapsChecked: scriptScan.mapsChecked,
    endpointCount: endpointCatalog.length,
    endpointsDiscoveredThisScan: runtimeEndpoints.length + scriptScan.endpoints.length + openApiEndpoints.length,
    ignoredCount: allFindings.length - visibleFindings.length,
    comparison: publicComparison(comparison),
    findings: visibleFindings,
    allFindings
  };
  result.history = await appendHistory(origin, result);
  const cacheStored = await setWithQuotaRecovery(
    { [cacheKey(origin)]: compactCachedResult(result) },
    [cacheKey(origin), historyKey(origin), endpointCatalogKey(scopeRoot)]
  );
  if (!cacheStored) result.storageWarning = "Scan completed, but the latest cache could not be persisted.";
  await updateBadge(tabId, result);
  return { ...result, endpointCatalog };
}

async function runCheck(origin, check, soft404) {
  const candidate = await fetchLimited(origin + check.path, MAX_BYTES);
  if (!candidate || (!check.custom && !(candidate.status === 200 || candidate.status === 206))) return null;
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

function collectScriptUrls(pageAssets, origin, scopeRoot, includeSubdomains, profile = null) {
  const urls = [];
  const seen = new Set();
  for (const rawUrl of pageAssets.urls) {
    try {
      const url = new URL(rawUrl);
      url.hash = "";
      const allowed = includeSubdomains ? isUrlAllowedByProfile(url, scopeRoot, profile) : url.origin === origin;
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

function discoveredOrigins(rawUrls, scopeRoot, currentOrigin, profile = null) {
  const origins = new Map();
  const currentHost = new URL(currentOrigin).hostname;
  for (const rawUrl of rawUrls || []) {
    try {
      const url = new URL(rawUrl);
      if (!/^https?:$/.test(url.protocol) || !isUrlAllowedByProfile(url, scopeRoot, profile) || url.hostname === currentHost) continue;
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

function buildTargetOrigins(origin, rawUrls, scopeRoot, includeSubdomains, profile = null, maxSubdomains = MAX_SUBDOMAINS) {
  if (!includeSubdomains) return [origin];
  const candidates = new Set(discoveredOrigins(rawUrls, scopeRoot, origin, profile));
  for (const manualOrigin of profile?.manualOrigins || []) {
    try {
      const url = new URL(manualOrigin);
      if (url.origin !== origin && isUrlAllowedByProfile(url, scopeRoot, profile)) candidates.add(url.origin);
    } catch {
      // Profiles are validated before storage; ignore stale malformed values.
    }
  }
  return [origin, ...[...candidates].sort().slice(0, maxSubdomains)];
}

async function scanScripts(scopeRoot, scriptUrls, soft404ByOrigin, profile = null) {
  const results = await mapWithConcurrency(
    scriptUrls,
    SCRIPT_CONCURRENCY,
    (scriptUrl) => scanScript(scopeRoot, scriptUrl, soft404ByOrigin.get(new URL(scriptUrl).origin), profile)
  );
  const completed = results.filter(Boolean);
  const findings = completed.flatMap((result) => result.findings);
  const endpoints = completed.flatMap((result) => result.endpoints);
  const scriptsScanned = completed.length;
  const mapsChecked = completed.reduce((total, result) => total + result.mapsChecked, 0);
  return { findings, endpoints, scriptsScanned, mapsChecked };
}

async function scanScript(scopeRoot, scriptUrl, soft404, profile = null) {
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

  const endpoints = extractEndpointRecords(asset.text, scriptOrigin, scopeRoot, scriptPath, profile);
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

function extractEndpointRecords(text, origin, scopeRoot, sourcePath = "", profile = null) {
  const output = new Map();
  const regex = /["'`]((?:https?:\/\/[^\s"'`<>]+)|(?:(?:\/|\.\.?\/)?(?:api|v\d+|graphql|admin|internal|private|debug|auth)(?:\/[^\s"'`<>?#]*)?)(?:[?#][^\s"'`<>]*)?)["'`]/gi;
  let match;
  while ((match = regex.exec(text)) && output.size < MAX_ENDPOINTS_PER_SCRIPT) {
    try {
      const url = new URL(match[1], origin);
      if (!isUrlAllowedByProfile(url, scopeRoot, profile)) continue;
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

function endpointRecordsFromUrls(rawUrls, scopeRoot, source, profile = null) {
  const output = new Map();
  for (const rawUrl of rawUrls || []) {
    try {
      const url = new URL(rawUrl);
      if (!isUrlAllowedByProfile(url, scopeRoot, profile)) continue;
      const record = endpointRecord(url, source);
      if (record) output.set(record.url, record);
    } catch {
      // Ignore malformed runtime entries.
    }
  }
  return [...output.values()];
}

function normalizeEndpointPath(rawPath) {
  const clean = String(rawPath || "/").replace(/[^\x20-\x7E]/g, "").slice(0, 500);
  const segments = clean.split("/").map((rawSegment) => {
    let segment = rawSegment;
    try { segment = decodeURIComponent(rawSegment); } catch { /* Keep malformed segments unchanged. */ }
    if (!segment) return segment;
    if (/^<redacted>$/i.test(segment)) return "{token}";
    if (/^:\w+$/.test(segment)) return "{param}";
    if (/^\{[\w-]+\}$/.test(segment)) return "{param}";
    if (/^\d{4}-\d{2}-\d{2}(?:t.*)?$/i.test(segment)) return "{date}";
    if (/^\d{2,}$/.test(segment)) return "{id}";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(segment)) return "{uuid}";
    if (/^[0-9a-f]{24}$/i.test(segment)) return "{objectId}";
    if (/^[0-9a-f]{16,}$/i.test(segment)) return "{hash}";
    if (/^eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+){1,2}$/.test(segment)) return "{token}";
    if (segment.length >= 24 && /^[A-Za-z0-9_-]+$/.test(segment) && new Set(segment.toLowerCase()).size >= 8) return "{token}";
    return segment;
  });
  const normalized = segments.join("/").replace(/\/{2,}/g, "/");
  return (normalized.startsWith("/") ? normalized : `/${normalized}`).slice(0, 300);
}

async function scanOpenApi(origin, soft404, scopeRoot, profile = null) {
  const results = await mapWithConcurrency(OPENAPI_PATHS, 2, async (path) => {
    const candidate = await fetchLimited(origin + path, 256 * 1024);
    if (!candidate || !(candidate.status === 200 || candidate.status === 206)) return null;
    if (new URL(candidate.finalUrl).origin !== origin || looksLikeSoft404(candidate, soft404)) return null;
    const parsed = parseOpenApiDocument(candidate.text, origin, scopeRoot, profile, path);
    if (!parsed) return null;
    return {
      finding: {
        id: "openapi-document",
        path,
        targetOrigin: origin,
        title: `Public ${parsed.kind} document`,
        severity: "medium",
        checkpoint: "openapi",
        status: candidate.status,
        contentType: candidate.contentType,
        detail: `${parsed.endpoints.length} operations extracted without storing the document body.`
      },
      endpoints: parsed.endpoints
    };
  });
  const documents = results.filter(Boolean);
  return {
    findings: documents.map((result) => result.finding),
    endpoints: documents.flatMap((result) => result.endpoints),
    documents: documents.length
  };
}

function parseOpenApiDocument(text, origin, scopeRoot, profile = null, sourcePath = "") {
  const sample = String(text || "").slice(0, 256 * 1024);
  try {
    const document = JSON.parse(sample);
    if (!document || typeof document !== "object" || (!document.openapi && !document.swagger) || !document.paths || typeof document.paths !== "object") return null;
    let baseOrigin = origin;
    const serverUrl = Array.isArray(document.servers) ? document.servers.find((entry) => typeof entry?.url === "string")?.url : null;
    try {
      const candidate = serverUrl ? new URL(serverUrl, origin) : null;
      if (candidate && isUrlAllowedByProfile(candidate, scopeRoot, profile)) baseOrigin = candidate.origin + candidate.pathname.replace(/\/$/, "");
    } catch {
      // Fall back to the document origin.
    }
    const endpoints = [];
    const methods = new Set(["get", "post", "put", "patch", "delete", "head", "options", "trace"]);
    for (const [path, operations] of Object.entries(document.paths).slice(0, 1000)) {
      if (!path.startsWith("/") || !operations || typeof operations !== "object") continue;
      for (const method of Object.keys(operations)) {
        if (!methods.has(method.toLowerCase())) continue;
        try {
          const url = new URL(path.replace(/^\//, ""), baseOrigin.endsWith("/") ? baseOrigin : `${baseOrigin}/`);
          if (!isUrlAllowedByProfile(url, scopeRoot, profile)) continue;
          const record = endpointRecord(url, "openapi", sourcePath, { method: method.toUpperCase() });
          if (record) endpoints.push(record);
        } catch {
          // Ignore invalid templated URLs.
        }
      }
    }
    return { kind: document.openapi ? "OpenAPI" : "Swagger", endpoints };
  } catch {
    if (!/^\s*(?:openapi|swagger)\s*:\s*["']?[23]/im.test(sample) || !/^\s*paths\s*:/im.test(sample)) return null;
    const endpoints = [];
    const lines = sample.split(/\r?\n/);
    let currentPath = "";
    for (const line of lines) {
      const pathMatch = line.match(/^\s{0,4}([/][^:#]+)\s*:\s*$/);
      if (pathMatch) {
        currentPath = pathMatch[1].trim();
        continue;
      }
      const methodMatch = currentPath && line.match(/^\s{2,}(get|post|put|patch|delete|head|options|trace)\s*:/i);
      if (!methodMatch) continue;
      try {
        const url = new URL(currentPath, origin);
        if (!isUrlAllowedByProfile(url, scopeRoot, profile)) continue;
        const record = endpointRecord(url, "openapi", sourcePath, { method: methodMatch[1].toUpperCase() });
        if (record) endpoints.push(record);
      } catch {
        // Ignore malformed YAML paths.
      }
    }
    return { kind: "OpenAPI YAML", endpoints };
  }
}

function endpointRecord(url, source, sourcePath = "", metadata = {}) {
  if (!/^https?:$/.test(url.protocol)) return null;
  const path = normalizeEndpointPath(url.pathname);
  if (!path || path === "/") return null;
  const safeOrigin = `${url.protocol}//${url.host}`;
  const method = /^[A-Z]+$/.test(String(metadata.method || "").toUpperCase()) ? String(metadata.method).toUpperCase().slice(0, 12) : "UNKNOWN";
  return {
    url: `${safeOrigin}${path}`,
    origin: safeOrigin,
    host: url.hostname.toLowerCase(),
    path,
    source,
    sourcePath: String(sourcePath || "").slice(0, 220),
    method,
    status: Number.isInteger(metadata.status) ? metadata.status : null,
    mimeType: String(metadata.mimeType || "").split(";")[0].slice(0, 100)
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
  if (finding.checkpoint === "openapi") {
    return { level: "high", reason: "The document matched OpenAPI or Swagger structure and route operations were parsed successfully." };
  }
  if (finding.checkpoint === "custom-check") {
    return { level: "medium", reason: "A user-defined data-only signature matched the bounded response sample." };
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
  if (finding.checkpoint === "openapi") return `Public API documentation${host}`;
  if (finding.checkpoint === "custom-check") return `Custom checkpoint${host}`;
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
    openapi: "Public API documentation can expose routes, methods, schemas, and undocumented attack surface.",
    "custom-check": "A custom recon signature matched; verify the exposure and intended access policy.",
    "directory-listing": "Visitors can enumerate publicly listed files and directories, which may expose backups, logs, or internal artifacts."
  };
  return impacts[finding.checkpoint] || "Review this exposure and confirm that public access is required.";
}

function evidenceFor(finding) {
  if (finding.checkpoint === "javascript-secret") return finding.detail || "A credential signature matched; the value was redacted.";
  if (finding.checkpoint === "javascript-endpoint") return `Sanitized endpoints: ${finding.detail || "not available"}`;
  if (finding.checkpoint === "source-map") return finding.detail || "The source map structure was verified.";
  if (finding.checkpoint === "openapi") return finding.detail || "An OpenAPI or Swagger document was parsed.";
  if (finding.checkpoint === "custom-check") return finding.detail || "A custom check pack signature matched.";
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
  await setWithQuotaRecovery({ [key]: trimmed }, [key, cacheKey(origin)]);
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
  await setWithQuotaRecovery({
    [key]: [...rules],
    [cacheKey(origin)]: compactCachedResult(updated),
    [historyKey(origin)]: historyAscending
  }, [key, cacheKey(origin), historyKey(origin)]);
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
  await setWithQuotaRecovery({
    [ignoreKey(origin)]: [],
    [cacheKey(origin)]: compactCachedResult(updated),
    [historyKey(origin)]: history.slice().reverse()
  }, [ignoreKey(origin), cacheKey(origin), historyKey(origin)]);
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
  const result = stored[cacheKey(origin)] || null;
  if (!result) return null;
  const historyStored = await chrome.storage.local.get(historyKey(origin));
  const history = Array.isArray(historyStored[historyKey(origin)]) ? historyStored[historyKey(origin)].slice().reverse() : [];
  return { ...result, history };
}

function compactCachedResult(result) {
  const compact = { ...result };
  delete compact.history;
  delete compact.endpointCatalog;
  return compact;
}

function storageValueBytes(key, value) {
  try {
    return new TextEncoder().encode(String(key) + JSON.stringify(value)).length;
  } catch {
    return String(key).length;
  }
}

function storageEntryTimestamp(key, value) {
  if (key.startsWith("scan:")) return Number(value?.scannedAt) || 0;
  if (key.startsWith("history:")) {
    const entries = Array.isArray(value) ? value : [];
    return Number(entries.at(-1)?.scannedAt) || 0;
  }
  if (key.startsWith("endpoints:")) {
    const entries = Array.isArray(value) ? value : [];
    return Math.max(0, ...entries.map((entry) => Number(entry?.lastSeen) || 0));
  }
  if (key.startsWith("ignore:")) return 0;
  return Date.now();
}

async function getStorageStats() {
  const data = await chrome.storage.local.get(null);
  const bytes = typeof chrome.storage.local.getBytesInUse === "function"
    ? await chrome.storage.local.getBytesInUse(null)
    : Object.entries(data).reduce((total, [key, value]) => total + storageValueBytes(key, value), 0);
  return {
    bytes,
    softLimit: STORAGE_SOFT_LIMIT,
    quota: Number(chrome.storage.local.QUOTA_BYTES) || 10 * 1024 * 1024,
    cacheOrigins: Object.keys(data).filter((key) => key.startsWith("scan:")).length,
    historyOrigins: Object.keys(data).filter((key) => key.startsWith("history:")).length,
    endpointScopes: Object.keys(data).filter((key) => key.startsWith("endpoints:")).length,
    endpointCount: Object.entries(data).filter(([key]) => key.startsWith("endpoints:")).reduce((total, [, value]) => total + (Array.isArray(value) ? value.length : 0), 0)
  };
}

async function cleanupStorage({ aggressive = false, preserveKeys = [] } = {}) {
  const data = await chrome.storage.local.get(null);
  const preserve = new Set(preserveKeys);
  const now = Date.now();
  const remove = new Set();
  const groups = [
    { prefix: "scan:", limit: aggressive ? 15 : MAX_STORED_ORIGINS },
    { prefix: "history:", limit: aggressive ? 15 : MAX_STORED_ORIGINS },
    { prefix: "endpoints:", limit: aggressive ? 10 : MAX_STORED_SCOPES }
  ];

  for (const group of groups) {
    const entries = Object.entries(data)
      .filter(([key]) => key.startsWith(group.prefix) && !preserve.has(key))
      .map(([key, value]) => ({ key, value, timestamp: storageEntryTimestamp(key, value) }))
      .sort((left, right) => right.timestamp - left.timestamp);
    for (const entry of entries.slice(group.limit)) remove.add(entry.key);
    for (const entry of entries) {
      if (entry.timestamp && now - entry.timestamp > STORAGE_MAX_AGE) remove.add(entry.key);
    }
  }

  for (const key of Object.keys(data)) {
    if (!key.startsWith("ignore:") || preserve.has(key)) continue;
    const origin = key.slice("ignore:".length);
    if (!data[cacheKey(origin)] && !data[historyKey(origin)]) remove.add(key);
  }

  let estimatedBytes = Object.entries(data).reduce((total, [key, value]) => remove.has(key) ? total : total + storageValueBytes(key, value), 0);
  const targetBytes = aggressive ? Math.floor(STORAGE_SOFT_LIMIT * 0.6) : STORAGE_SOFT_LIMIT;
  if (estimatedBytes > targetBytes) {
    const candidates = Object.entries(data)
      .filter(([key]) => /^(scan:|history:|endpoints:)/.test(key) && !preserve.has(key) && !remove.has(key))
      .map(([key, value]) => ({ key, value, timestamp: storageEntryTimestamp(key, value), bytes: storageValueBytes(key, value) }))
      .sort((left, right) => left.timestamp - right.timestamp);
    for (const candidate of candidates) {
      if (estimatedBytes <= targetBytes) break;
      remove.add(candidate.key);
      estimatedBytes -= candidate.bytes;
    }
  }

  if (remove.size) await chrome.storage.local.remove([...remove]);
  return { ...(await getStorageStats()), removedKeys: remove.size };
}

function isQuotaError(error) {
  return /quota|QUOTA_BYTES|kQuotaBytes/i.test(String(error?.message || error || ""));
}

async function setWithQuotaRecovery(values, preserveKeys = []) {
  try {
    await chrome.storage.local.set(values);
    return true;
  } catch (error) {
    if (!isQuotaError(error)) throw error;
  }
  await cleanupStorage({ aggressive: true, preserveKeys }).catch(() => {});
  try {
    await chrome.storage.local.set(values);
    return true;
  } catch (error) {
    if (!isQuotaError(error)) throw error;
    return false;
  }
}

async function getSettings() {
  return {
    profiles: (await getScopeProfiles()).map(publicProfile),
    packs: await getCustomPacks(),
    userAgentPresets: USER_AGENT_PRESETS
  };
}

async function getScopeProfiles() {
  const stored = await chrome.storage.local.get("scopeProfiles");
  return Array.isArray(stored.scopeProfiles) ? stored.scopeProfiles : [];
}

function publicProfile(profile) {
  return {
    id: profile.id,
    name: profile.name,
    enabled: profile.enabled,
    roots: [...profile.roots],
    includeHosts: [...profile.includeHosts],
    excludeHosts: [...profile.excludeHosts],
    manualOrigins: [...profile.manualOrigins],
    scanSubdomains: profile.scanSubdomains,
    maxSubdomains: profile.maxSubdomains,
    requestBudget: profile.requestBudget,
    userAgentMode: profile.userAgentMode,
    customUserAgent: profile.customUserAgent,
    updatedAt: profile.updatedAt
  };
}

function normalizeDomainPattern(value) {
  let input = String(value || "").trim().toLowerCase();
  if (!input) return "";
  const wildcard = input.startsWith("*.");
  if (wildcard) input = input.slice(2);
  if (/^https?:\/\//.test(input)) {
    try { input = new URL(input).hostname; } catch { return ""; }
  }
  input = input.split("/")[0].replace(/^\.+|\.+$/g, "");
  if (!input || !/^[a-z0-9.-]+$/.test(input) || input.includes("..")) return "";
  return wildcard ? `*.${input}` : input;
}

function normalizeDomainList(value) {
  const list = Array.isArray(value) ? value : String(value || "").split(/[\s,]+/);
  return [...new Set(list.map(normalizeDomainPattern).filter(Boolean))].slice(0, 100);
}

function domainMatchesPattern(hostname, pattern) {
  const host = String(hostname || "").toLowerCase();
  const normalized = normalizeDomainPattern(pattern);
  if (!normalized) return false;
  if (normalized.startsWith("*.")) {
    const root = normalized.slice(2);
    return host.endsWith(`.${root}`) && host !== root;
  }
  return host === normalized || host.endsWith(`.${normalized}`);
}

function validateScopeProfile(input) {
  if (!input || typeof input !== "object") throw new Error("Profile must be an object.");
  const roots = normalizeDomainList(input.roots);
  if (!roots.length) throw new Error("Add at least one authorized root domain.");
  const includeHosts = normalizeDomainList(input.includeHosts);
  const excludeHosts = normalizeDomainList(input.excludeHosts);
  const manualOrigins = [];
  const rawOrigins = Array.isArray(input.manualOrigins) ? input.manualOrigins : String(input.manualOrigins || "").split(/[\s,]+/);
  for (const raw of rawOrigins) {
    if (!raw) continue;
    try {
      const url = new URL(raw.includes("://") ? raw : `https://${raw}`);
      if (!/^https?:$/.test(url.protocol) || !roots.some((root) => domainMatchesPattern(url.hostname, root))) {
        throw new Error(`Manual origin is outside profile roots: ${raw}`);
      }
      manualOrigins.push(url.origin);
    } catch (error) {
      throw new Error(error.message.startsWith("Manual origin") ? error.message : `Invalid manual origin: ${raw}`);
    }
  }
  const userAgentMode = ["default", "bugbounty", "mobile", "custom"].includes(input.userAgentMode) ? input.userAgentMode : "default";
  const customUserAgent = String(input.customUserAgent || "").trim();
  if (userAgentMode === "custom" && (!customUserAgent || customUserAgent.length > 300 || /[\r\n\0]/.test(customUserAgent))) {
    throw new Error("Custom User-Agent must be 1-300 printable characters without line breaks.");
  }
  return {
    id: /^[a-z0-9-]{4,80}$/i.test(String(input.id || "")) ? input.id : `profile-${crypto.randomUUID ? crypto.randomUUID() : Date.now()}`,
    name: String(input.name || "Untitled scope").trim().slice(0, 80) || "Untitled scope",
    enabled: input.enabled !== false,
    roots,
    includeHosts,
    excludeHosts,
    manualOrigins: [...new Set(manualOrigins)].slice(0, 50),
    scanSubdomains: input.scanSubdomains !== false,
    maxSubdomains: Math.min(20, Math.max(0, Number(input.maxSubdomains) || 5)),
    requestBudget: Math.min(1000, Math.max(40, Number(input.requestBudget) || 200)),
    userAgentMode,
    customUserAgent: userAgentMode === "custom" ? customUserAgent : "",
    updatedAt: Date.now()
  };
}

async function saveScopeProfile(input) {
  const profile = validateScopeProfile(input);
  const profiles = await getScopeProfiles();
  const index = profiles.findIndex((entry) => entry.id === profile.id);
  if (index >= 0) profiles[index] = profile;
  else profiles.push(profile);
  if (!await setWithQuotaRecovery({ scopeProfiles: profiles.slice(0, 50) }, ["scopeProfiles", "customCheckPacks"])) throw new Error("Storage is full. Run storage cleanup and try again.");
  await syncUserAgentRules(profiles);
  return profiles.map(publicProfile);
}

async function deleteScopeProfile(profileId) {
  const profiles = (await getScopeProfiles()).filter((profile) => profile.id !== profileId);
  if (!await setWithQuotaRecovery({ scopeProfiles: profiles }, ["scopeProfiles", "customCheckPacks"])) throw new Error("Storage is full. Run storage cleanup and try again.");
  await syncUserAgentRules(profiles);
  return profiles.map(publicProfile);
}

function findProfileForHost(hostname, profiles) {
  return (profiles || [])
    .filter((profile) => profile.enabled && profile.roots.some((root) => domainMatchesPattern(hostname, root)))
    .sort((left, right) => matchingProfileRoot(hostname, right).length - matchingProfileRoot(hostname, left).length)[0] || null;
}

function matchingProfileRoot(hostname, profile) {
  const matches = (profile?.roots || [])
    .map((root) => root.replace(/^\*\./, ""))
    .filter((root) => domainMatchesPattern(hostname, root))
    .sort((left, right) => right.length - left.length);
  return matches[0] || getScopeRoot(hostname);
}

function isUrlAllowedByProfile(url, scopeRoot, profile = null) {
  if (!url || !/^https?:$/.test(url.protocol) || !isHostInScope(url.hostname, scopeRoot)) return false;
  if (!profile) return true;
  if (profile.excludeHosts.some((pattern) => domainMatchesPattern(url.hostname, pattern))) return false;
  if (!profile.includeHosts.length) return true;
  if (url.hostname === scopeRoot) return true;
  if (profile.includeHosts.some((pattern) => domainMatchesPattern(url.hostname, pattern))) return true;
  return profile.manualOrigins.some((origin) => new URL(origin).hostname === url.hostname);
}

function userAgentForProfile(profile) {
  if (!profile || profile.userAgentMode === "default") return "";
  return profile.userAgentMode === "custom" ? profile.customUserAgent : USER_AGENT_PRESETS[profile.userAgentMode] || "";
}

async function syncUserAgentRules(profiles = null) {
  if (!chrome.declarativeNetRequest?.getDynamicRules) return;
  const current = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = current.map((rule) => rule.id).filter((id) => id >= USER_AGENT_RULE_START && id <= USER_AGENT_RULE_END);
  const sourceProfiles = profiles || await getScopeProfiles();
  const addRules = [];
  for (const profile of sourceProfiles) {
    const value = userAgentForProfile(profile);
    if (!profile.enabled || !value || addRules.length >= USER_AGENT_RULE_END - USER_AGENT_RULE_START) continue;
    const roots = [...new Set(profile.roots)];
    if (!roots.length) continue;
    const excluded = [...new Set(profile.excludeHosts.map((host) => host.replace(/^\*\./, "")))];
    for (const root of roots) {
      if (addRules.length >= USER_AGENT_RULE_END - USER_AGENT_RULE_START) break;
      const wildcard = root.startsWith("*.");
      const domain = root.replace(/^\*\./, "");
      const condition = wildcard
        ? { regexFilter: `^https?://(?:[^./]+\\.)+${domain.replace(/\./g, "\\.")}(?::\\d+)?/` }
        : { requestDomains: [domain] };
      if (excluded.length) condition.excludedRequestDomains = excluded;
      addRules.push({
        id: USER_AGENT_RULE_START + addRules.length,
        priority: 100 + domain.split(".").length,
        action: { type: "modifyHeaders", requestHeaders: [{ header: "user-agent", operation: "set", value }] },
        condition
      });
    }
  }
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

async function getCustomPacks() {
  const stored = await chrome.storage.local.get("customCheckPacks");
  return Array.isArray(stored.customCheckPacks) ? stored.customCheckPacks : [];
}

function validateSafeRegex(pattern) {
  const value = String(pattern || "");
  if (!value || value.length > 200) throw new Error("Regex patterns must be 1-200 characters.");
  if (/\\[1-9]|\(\?<?[=!]|\([^)]*[+*][^)]*\)[+*{]/.test(value)) throw new Error("Regex uses a disallowed high-risk construct.");
  try { new RegExp(value, "i"); } catch { throw new Error("Regex pattern is invalid."); }
  return value;
}

function validateCustomPack(input) {
  if (!input || typeof input !== "object") throw new Error("Check pack must be a JSON object.");
  if (!Array.isArray(input.checks) || !input.checks.length) throw new Error("Check pack requires at least one check.");
  const severityValues = new Set(["critical", "high", "medium", "low", "info", "positive"]);
  const checks = input.checks.slice(0, MAX_CUSTOM_CHECKS).map((check, index) => {
    const path = String(check.path || "").trim();
    if (!path.startsWith("/") || path.includes("..") || path.length > 240) throw new Error(`Check ${index + 1}: path must begin with / and may not contain ...`);
    const matchType = ["contains", "regex", "status", "jsonKeys"].includes(check.matchType) ? check.matchType : "contains";
    let pattern = check.pattern;
    if (matchType === "regex") pattern = validateSafeRegex(pattern);
    else if (matchType === "status") {
      const statuses = (Array.isArray(pattern) ? pattern : String(pattern || "").split(/[\s,]+/)).map(Number).filter((value) => value >= 100 && value <= 599);
      if (!statuses.length) throw new Error(`Check ${index + 1}: add at least one valid HTTP status.`);
      pattern = [...new Set(statuses)];
    } else if (matchType === "jsonKeys") {
      const keys = (Array.isArray(pattern) ? pattern : String(pattern || "").split(/[\s,]+/)).map(String).filter(Boolean);
      if (!keys.length) throw new Error(`Check ${index + 1}: add JSON keys.`);
      pattern = keys.slice(0, 20);
    } else {
      pattern = String(pattern || "").slice(0, 300);
      if (!pattern) throw new Error(`Check ${index + 1}: contains pattern is empty.`);
    }
    return {
      id: String(check.id || `check-${index + 1}`).replace(/[^a-z0-9-]/gi, "-").slice(0, 80),
      path,
      title: String(check.title || `Custom check ${index + 1}`).slice(0, 120),
      severity: severityValues.has(check.severity) ? check.severity : "medium",
      checkpoint: "custom-check",
      matchType,
      pattern
    };
  });
  return {
    id: /^[a-z0-9-]{4,80}$/i.test(String(input.id || "")) ? input.id : `pack-${crypto.randomUUID ? crypto.randomUUID() : Date.now()}`,
    name: String(input.name || "Custom checks").trim().slice(0, 100) || "Custom checks",
    enabled: input.enabled !== false,
    checks,
    updatedAt: Date.now()
  };
}

async function saveCustomPack(input) {
  const pack = validateCustomPack(input);
  const packs = await getCustomPacks();
  const totalOtherChecks = packs.filter((entry) => entry.id !== pack.id).reduce((sum, entry) => sum + entry.checks.length, 0);
  if (totalOtherChecks + pack.checks.length > MAX_CUSTOM_CHECKS) throw new Error(`A maximum of ${MAX_CUSTOM_CHECKS} custom checks is allowed.`);
  const index = packs.findIndex((entry) => entry.id === pack.id);
  if (index >= 0) packs[index] = pack;
  else packs.push(pack);
  if (packs.length > MAX_CUSTOM_PACKS) throw new Error(`A maximum of ${MAX_CUSTOM_PACKS} packs is allowed.`);
  if (!await setWithQuotaRecovery({ customCheckPacks: packs }, ["scopeProfiles", "customCheckPacks"])) throw new Error("Storage is full. Run storage cleanup and try again.");
  return packs;
}

async function deleteCustomPack(packId) {
  const packs = (await getCustomPacks()).filter((pack) => pack.id !== packId);
  if (!await setWithQuotaRecovery({ customCheckPacks: packs }, ["scopeProfiles", "customCheckPacks"])) throw new Error("Storage is full. Run storage cleanup and try again.");
  return packs;
}

function getJsonValue(document, dottedKey) {
  return String(dottedKey).split(".").reduce((value, key) => value && Object.prototype.hasOwnProperty.call(value, key) ? value[key] : undefined, document);
}

function compileCustomChecks(packs) {
  return (packs || []).filter((pack) => pack.enabled).flatMap((pack) => pack.checks.map((check) => ({
    ...check,
    custom: true,
    id: `custom-${pack.id}-${check.id}`.slice(0, 120),
    test: ({ text, response }) => {
      if (check.matchType === "contains") return text.toLowerCase().includes(String(check.pattern).toLowerCase());
      if (check.matchType === "regex") return new RegExp(check.pattern, "i").test(text);
      if (check.matchType === "status") return check.pattern.includes(response.status);
      try {
        const document = JSON.parse(text);
        return check.pattern.every((key) => getJsonValue(document, key) !== undefined);
      } catch {
        return false;
      }
    }
  })));
}

async function ingestDevtoolsEndpoints(tabId, entries) {
  if (!Number.isInteger(tabId)) throw new Error("Invalid inspected tab.");
  const tab = await chrome.tabs.get(tabId);
  if (!isWebUrl(tab.url)) throw new Error("The inspected tab is not HTTP or HTTPS.");
  const pageUrl = new URL(tab.url);
  const profiles = await getScopeProfiles();
  const profile = findProfileForHost(pageUrl.hostname, profiles);
  const scopeRoot = profile ? matchingProfileRoot(pageUrl.hostname, profile) : getScopeRoot(pageUrl.hostname);
  const records = [];
  for (const entry of (Array.isArray(entries) ? entries : []).slice(0, 1000)) {
    try {
      const url = new URL(entry.url);
      if (!isUrlAllowedByProfile(url, scopeRoot, profile) || !isLikelyApiEntry(entry, url)) continue;
      const record = endpointRecord(url, "devtools", "Network panel", {
        method: entry.method,
        status: Number(entry.status),
        mimeType: entry.mimeType
      });
      if (record) records.push(record);
    } catch {
      // Ignore malformed HAR metadata.
    }
  }
  const endpoints = await mergeEndpointCatalog(scopeRoot, records);
  return { scopeRoot, imported: records.length, endpoints };
}

function isLikelyApiEntry(entry, url) {
  return ["xhr", "fetch", "websocket"].includes(String(entry.resourceType || "").toLowerCase()) ||
    /(?:json|graphql|xml)/i.test(String(entry.mimeType || "")) ||
    /\/(?:api|v\d+|graphql|auth|internal)(?:\/|$)/i.test(url.pathname);
}

async function getDevtoolsState(tabId) {
  const tab = await chrome.tabs.get(tabId);
  if (!isWebUrl(tab.url)) return { scopeRoot: "", profile: null, endpoints: [] };
  const url = new URL(tab.url);
  const profiles = await getScopeProfiles();
  const profile = findProfileForHost(url.hostname, profiles);
  const scopeRoot = profile ? matchingProfileRoot(url.hostname, profile) : getScopeRoot(url.hostname);
  return { scopeRoot, profile: profile ? publicProfile(profile) : null, endpoints: await getEndpointCatalog(scopeRoot) };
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
  const uniqueIncoming = new Map();
  for (const record of records || []) {
    if (!record?.url) continue;
    const grouped = uniqueIncoming.get(record.url) || { ...record, sources: new Set(), sourcePaths: new Set(), methods: new Set(), statusCodes: new Set(), mimeTypes: new Set() };
    if (record.source) grouped.sources.add(record.source);
    if (record.sourcePath) grouped.sourcePaths.add(record.sourcePath);
    if (record.method && record.method !== "UNKNOWN") grouped.methods.add(record.method);
    if (Number.isInteger(record.status)) grouped.statusCodes.add(record.status);
    if (record.mimeType) grouped.mimeTypes.add(record.mimeType);
    uniqueIncoming.set(record.url, grouped);
  }
  const now = Date.now();

  for (const record of uniqueIncoming.values()) {
    const previous = catalog.get(record.url);
    const sources = new Set([...(previous?.sources || []), ...record.sources]);
    const sourcePaths = new Set([...(previous?.sourcePaths || []), ...record.sourcePaths]);
    const methods = new Set([...(previous?.methods || []), ...record.methods]);
    const statusCodes = new Set([...(previous?.statusCodes || []), ...record.statusCodes]);
    const mimeTypes = new Set([...(previous?.mimeTypes || []), ...record.mimeTypes]);
    catalog.set(record.url, {
      url: record.url,
      origin: record.origin,
      host: record.host,
      path: record.path,
      sources: [...sources].slice(0, 10),
      sourcePaths: [...sourcePaths].slice(0, 10),
      methods: [...methods].sort().slice(0, 20),
      statusCodes: [...statusCodes].sort((left, right) => left - right).slice(0, 20),
      mimeTypes: [...mimeTypes].sort().slice(0, 20),
      firstSeen: previous?.firstSeen || now,
      lastSeen: now,
      seenCount: (previous?.seenCount || 0) + 1
    });
  }

  const updated = [...catalog.values()]
    .sort((left, right) => right.lastSeen - left.lastSeen || left.url.localeCompare(right.url))
    .slice(0, MAX_ENDPOINT_CATALOG);
  const key = endpointCatalogKey(scopeRoot);
  const bounded = fitCatalogToByteLimit(key, updated, ENDPOINT_CATALOG_BYTE_LIMIT);
  const stored = await setWithQuotaRecovery({ [key]: bounded }, [key]);
  if (stored) return bounded;

  let fallback = bounded;
  while (fallback.length > 50) {
    fallback = fallback.slice(0, Math.ceil(fallback.length / 2));
    if (await setWithQuotaRecovery({ [key]: fallback }, [key])) return fallback;
  }
  return existing;
}

function fitCatalogToByteLimit(key, records, byteLimit) {
  const output = [];
  let bytes = storageValueBytes(key, []);
  for (const record of records) {
    const recordBytes = storageValueBytes("", record) + 1;
    if (bytes + recordBytes > byteLimit) break;
    output.push(record);
    bytes += recordBytes;
  }
  return output;
}

async function clearEndpointCatalog(scopeRoot) {
  if (!scopeRoot || !/^[a-z0-9.:[\]-]+$/i.test(scopeRoot)) throw new Error("Invalid endpoint scope.");
  await chrome.storage.local.remove(endpointCatalogKey(scopeRoot));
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
