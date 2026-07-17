const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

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
    storage: { local: {} },
    action: {}
  }
};

const source = fs.readFileSync("background.js", "utf8") + `
  globalThis.testApi = {
    looksLikeSoft404,
    hasGenericHardcodedSecret,
    extractHiddenEndpoints,
    normalizeSoft404,
    SECRET_PATTERNS
  };
`;
vm.runInNewContext(source, context, { filename: "background.js" });

const api = context.testApi;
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
assert.equal(api.looksLikeSoft404(candidate, baseline), true, "soft-404 yang serupa harus ditolak");

assert.equal(
  api.hasGenericHardcodedSecret('const client_secret = "r4nd0m-production-value-928374";'),
  true,
  "secret literal harus terdeteksi"
);
assert.equal(
  api.hasGenericHardcodedSecret('const client_secret = "YOUR_CLIENT_SECRET";'),
  false,
  "placeholder tidak boleh dianggap secret"
);

const endpoints = api.extractHiddenEndpoints(
  'const a="/api/users?token=secret"; const b="https://example.com/internal/health#debug"; const c="https://third.test/api"; const d="/api/abcdefghijklmnopqrstuvwxyz123456";',
  "https://example.com"
);
assert.deepEqual(
  [...endpoints],
  ["/api/users", "/internal/health", "/api/<redacted>"],
  "query, endpoint lintas origin, dan path token harus disanitasi"
);

const awsPattern = api.SECRET_PATTERNS.find((item) => item.id === "aws-key");
assert.equal(awsPattern.regex.test("AKIA1234567890ABCDEF"), true, "AWS key ID harus terdeteksi");

console.log("background tests: OK");
