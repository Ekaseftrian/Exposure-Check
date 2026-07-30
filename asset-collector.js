chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type !== "collect-script-assets") return;

  const scriptUrls = new Set();
  const discoveredUrls = new Set();
  const runtimeEndpoints = new Set();

  const addDiscovered = (value) => {
    if (typeof value !== "string" || !/^https?:\/\//i.test(value)) return;
    discoveredUrls.add(value);
  };

  for (const script of document.scripts) {
    if (!script.src) continue;
    scriptUrls.add(script.src);
    addDiscovered(script.src);
  }

  for (const entry of performance.getEntriesByType("resource")) {
    addDiscovered(entry.name);
    if (entry.initiatorType === "script" || /\.m?js(?:[?#]|$)/i.test(entry.name)) {
      scriptUrls.add(entry.name);
    }
    if (["fetch", "xmlhttprequest", "beacon"].includes(entry.initiatorType) || /\/(?:api|v\d+|graphql|auth)(?:\/|[?#]|$)/i.test(entry.name)) {
      runtimeEndpoints.add(entry.name);
    }
  }

  for (const element of document.querySelectorAll("a[href], form[action], iframe[src], link[href]")) {
    addDiscovered(element.href || element.action || element.src);
    if (discoveredUrls.size >= 500) break;
  }

  sendResponse({
    urls: [...scriptUrls].slice(0, 150),
    discoveredUrls: [...discoveredUrls].slice(0, 500),
    runtimeEndpoints: [...runtimeEndpoints].slice(0, 500)
  });
});
