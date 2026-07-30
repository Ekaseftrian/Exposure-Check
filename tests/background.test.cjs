const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");
const report = require("../report-utils.js");

const storageData = {};
const event = { addListener() {} };
const context = {
  console,
  URL,
  TextDecoder,
  Uint8Array,
  AbortController,
  setTimeout,
  clearTimeout,
  crypto: require("node:crypto").webcrypto,
  chrome: {
    runtime: { onInstalled: event, onMessage: event },
    tabs: { onUpdated: event, onActivated: event },
    storage: {
      local: {
        async get(keys) {
          const list = Array.isArray(keys) ? keys : [keys];
          return Object.fromEntries(list.filter((key) => key in storageData).map((key) => [key, storageData[key]]));
        },
        async set(values) {
          Object.assign(storageData, values);
        }
      }
    },
    action: {
      async setBadgeText() {},
      async setBadgeBackgroundColor() {},
      async setTitle() {}
    }
  }
};

const source = fs.readFileSync("background.js", "utf8") + `
  globalThis.testApi = {
    looksLikeSoft404,
    isDirectoryListing,
    hasGenericHardcodedSecret,
    extractHiddenEndpoints,
    normalizeSoft404,
    SECRET_PATTERNS,
    detectSourceMap,
    fetchLimited,
    safeFindingUrl,
    enrichFinding,
    compareFindings,
    mapWithConcurrency,
    getCached,
    cacheKey,
    ignoreFinding,
    clearIgnored,
    ignoreKey,
    getScopeRoot,
    isHostInScope,
    buildTargetOrigins,
    extractEndpointRecords,
    endpointRecordsFromUrls,
    mergeEndpointCatalog,
    getEndpointCatalog,
    clearEndpointCatalog,
    endpointCatalogKey
  };
`;
vm.runInNewContext(source, context, { filename: "background.js" });
const api = context.testApi;

test("similar soft-404 responses are rejected", () => {
  const baseline = {
    status: 200,
    contentType: "text/html",
    text: "<html><h1>Page not found</h1><p>Requested exposure-check-12345678 does not exist</p></html>"
  };
  const candidate = {
    status: 200,
    contentType: "text/html",
    text: "<html><h1>Page not found</h1><p>Requested .env does not exist</p></html>"
  };
  assert.equal(api.looksLikeSoft404(candidate, baseline), true);
});

test("literal secrets are detected while placeholders are ignored", () => {
  assert.equal(api.hasGenericHardcodedSecret('const client_secret = "r4nd0m-production-value-928374";'), true);
  assert.equal(api.hasGenericHardcodedSecret('const client_secret = "YOUR_CLIENT_SECRET";'), false);
  const awsPattern = api.SECRET_PATTERNS.find((item) => item.id === "aws-key");
  assert.equal(awsPattern.regex.test("AKIA1234567890ABCDEF"), true);
});

test("endpoints and report URLs redact tokens, query values, and credentials", () => {
  const endpoints = api.extractHiddenEndpoints(
    'const a="/api/users?token=secret"; const b="https://example.com/internal/health#debug"; const c="https://third.test/api"; const d="/api/abcdefghijklmnopqrstuvwxyz123456";',
    "https://example.com"
  );
  assert.deepEqual([...endpoints], ["/api/users", "/internal/health", "/api/<redacted>"]);

  const safe = report.buildSafeReport({
    origin: "https://user:password@example.com/?token=secret",
    scannedAt: 1,
    findings: [{
      severity: "critical",
      confidence: "high",
      title: "GitHub token",
      url: "https://user:password@example.com/app.js?token=secret#value",
      path: "/app.js",
      evidence: "token ghp_abcdefghijklmnopqrstuvwxyz123456 found"
    }]
  });
  const serialized = JSON.stringify(safe);
  assert.doesNotMatch(serialized, /password|secret|ghp_abcdefghijklmnopqrstuvwxyz/);
  assert.match(serialized, /<redacted>/);
});

test("fetch timeout aborts the request and returns null", async () => {
  context.fetch = (_url, options) => new Promise((_resolve, reject) => {
    options.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
  });
  const result = await api.fetchLimited("https://example.com/slow", 100, 10);
  assert.equal(result, null);
});

test("inline source maps are detected without storing their content", async () => {
  const result = await api.detectSourceMap(
    "https://example.com",
    "https://example.com/app.js",
    "console.log(1); //# sourceMappingURL=data:application/json;base64,AAAA",
    null
  );
  assert.equal(result.checked, 0);
  assert.equal(result.finding.id, "inline-source-map");
  assert.equal(result.finding.detail.includes("AAAA"), false);
});

test("cache entries are valid only before the TTL expires", async () => {
  storageData[api.cacheKey("https://fresh.test")] = { scannedAt: Date.now(), findings: [] };
  storageData[api.cacheKey("https://stale.test")] = { scannedAt: Date.now() - (11 * 60 * 1000), findings: [] };
  assert.ok(await api.getCached("https://fresh.test"));
  assert.equal(await api.getCached("https://stale.test"), null);
});

test("the concurrency helper never exceeds the worker limit", async () => {
  let active = 0;
  let peak = 0;
  const result = await api.mapWithConcurrency([1, 2, 3, 4, 5, 6], 2, async (value) => {
    active++;
    peak = Math.max(peak, active);
    await new Promise((resolve) => setTimeout(resolve, 4));
    active--;
    return value * 2;
  });
  assert.equal(peak, 2);
  assert.deepEqual([...result], [2, 4, 6, 8, 10, 12]);
});

test("confidence, comparisons, and allowlists are scoped per domain", async () => {
  const origin = "https://example.com";
  const finding = api.enrichFinding(origin, {
    id: "env",
    path: "/.env",
    title: "Environment configuration",
    severity: "critical",
    checkpoint: "secrets",
    status: 200,
    contentType: "text/plain"
  });
  assert.equal(finding.confidence, "high");
  assert.match(finding.impact, /credential/i);
  assert.equal(api.compareFindings([finding], []).newFingerprints.length, 1);

  storageData[api.cacheKey(origin)] = { origin, scannedAt: Date.now(), findings: [finding], allFindings: [finding] };
  const updated = await api.ignoreFinding(origin, finding.fingerprint, 1);
  assert.equal(updated.findings.length, 0);
  assert.equal(storageData[api.ignoreKey(origin)].length, 1);
  assert.equal(storageData[api.ignoreKey("https://other.test")], undefined);
  const restored = await api.clearIgnored(origin, 1);
  assert.equal(restored.findings.length, 1);
  assert.equal(storageData[api.ignoreKey(origin)].length, 0);
});

test("Markdown reports contain the required sanitized metadata", () => {
  const markdown = report.buildMarkdownReport({
    origin: "https://example.com",
    scannedAt: Date.UTC(2026, 0, 1),
    checked: 22,
    comparison: { new: 1, unchanged: 0, resolved: 2 },
    findings: [{
      severity: "high",
      confidence: "high",
      title: "Source map publik",
      url: "https://example.com/app.js.map",
      path: "/app.js.map",
      location: "Source map JavaScript",
      impact: "Source files may be visible",
      evidence: "The source map structure is valid",
      confidenceReason: "version and sources matched"
    }]
  });
  assert.match(markdown, /Scan time/);
  assert.match(markdown, /Severity \| Confidence/);
  assert.match(markdown, /app\.js\.map/);
});

test("directory listings require an index heading, links, and an autoindex marker", () => {
  const apacheListing = `
    <html><head><title>Index of /</title></head><body>
    <h1>Index of /</h1><a href="?C=N;O=D">Name</a>
    <a href="../">Parent Directory</a><a href="backup.zip">backup.zip</a>
    <address>Apache/2.4 Server</address></body></html>`;
  const ordinaryPage = `
    <html><head><title>Index of / articles</title></head><body>
    <h1>Index of our articles</h1><a href="/one">One</a><a href="/two">Two</a>
    </body></html>`;
  assert.equal(api.isDirectoryListing(apacheListing), true);
  assert.equal(api.isDirectoryListing(ordinaryPage), false);
});

test("subdomain scope supports common multi-level suffixes without crossing tenant boundaries", () => {
  assert.equal(api.getScopeRoot("app.example.com"), "example.com");
  assert.equal(api.getScopeRoot("portal.example.co.id"), "example.co.id");
  assert.equal(api.getScopeRoot("team.github.io"), "team.github.io");
  assert.equal(api.isHostInScope("api.example.com", "example.com"), true);
  assert.equal(api.isHostInScope("attackerexample.com", "example.com"), false);

  const targets = api.buildTargetOrigins(
    "https://www.example.com",
    [
      "https://api.example.com/v1/users",
      "https://admin.example.com/login",
      "https://third-party.test/api",
      "https://api.example.com/v2/status",
      "http://api.example.com/legacy",
      "http://www.example.com/other-scheme"
    ],
    "example.com",
    true
  );
  assert.deepEqual([...targets], [
    "https://www.example.com",
    "https://admin.example.com",
    "https://api.example.com"
  ]);
});

test("endpoint catalog stores sanitized cross-subdomain APIs and merges metadata", async () => {
  const records = api.extractEndpointRecords(
    'const a="https://api.example.com/v1/users?token=secret"; const b="/api/abcdefghijklmnopqrstuvwxyz123456"; const c="https://evil.test/api/admin"; const d="api/status";',
    "https://www.example.com",
    "example.com",
    "/app.js"
  );
  assert.deepEqual([...records].map((entry) => entry.url), [
    "https://api.example.com/v1/users",
    "https://www.example.com/api/<redacted>",
    "https://www.example.com/api/status"
  ]);

  let catalog = await api.mergeEndpointCatalog("example.com", records);
  assert.equal(catalog.length, 3);
  assert.equal(catalog[0].seenCount, 1);
  assert.doesNotMatch(JSON.stringify(catalog), /token=secret/);

  catalog = await api.mergeEndpointCatalog("example.com", [
    { ...records[0], source: "runtime", sourcePath: "" }
  ]);
  const merged = catalog.find((entry) => entry.url === records[0].url);
  assert.equal(merged.seenCount, 2);
  assert.deepEqual([...merged.sources].sort(), ["javascript", "runtime"]);
  assert.equal((await api.getEndpointCatalog("example.com")).length, 3);

  await api.clearEndpointCatalog("example.com");
  assert.equal((await api.getEndpointCatalog("example.com")).length, 0);
});
