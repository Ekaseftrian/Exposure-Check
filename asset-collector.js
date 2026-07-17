chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type !== "collect-script-assets") return;

  const urls = new Set();
  for (const script of document.scripts) {
    if (script.src) urls.add(script.src);
  }

  for (const entry of performance.getEntriesByType("resource")) {
    if (entry.initiatorType === "script" || /\.m?js(?:[?#]|$)/i.test(entry.name)) {
      urls.add(entry.name);
    }
  }

  sendResponse({ urls: [...urls].slice(0, 100) });
});
