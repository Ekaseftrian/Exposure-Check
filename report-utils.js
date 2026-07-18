(function exposeReportUtils(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ExposureReport = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function createReportUtils() {
  function sanitizeText(value, maxLength = 500) {
    return String(value ?? "")
      .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{12,}|sk_live_[A-Za-z0-9]+|xox[baprs]-[A-Za-z0-9-]+|AKIA[A-Z0-9]{16})\b/g, "<redacted>")
      .replace(/https?:\/\/[^\s/'\"<>:@]+:[^\s/'\"<>@]+@/gi, "https://<redacted>@")
      .slice(0, maxLength);
  }

  function sanitizeUrl(value) {
    try {
      const url = new URL(value);
      url.username = "";
      url.password = "";
      url.hash = "";
      for (const [key, entry] of [...url.searchParams.entries()]) {
        if (entry) url.searchParams.set(key, "<redacted>");
      }
      return url.href.replace(/%3Credacted%3E/gi, "<redacted>");
    } catch {
      return sanitizeText(value, 300);
    }
  }

  function safeFinding(finding) {
    return {
      severity: sanitizeText(finding.severity, 20),
      confidence: sanitizeText(finding.confidence, 20),
      type: sanitizeText(finding.title, 160),
      url: sanitizeUrl(finding.url),
      path: sanitizeText(finding.path, 240),
      location: sanitizeText(finding.location, 160),
      impact: sanitizeText(finding.impact, 500),
      evidence: sanitizeText(finding.evidence, 500),
      confidenceReason: sanitizeText(finding.confidenceReason, 500),
      changeStatus: sanitizeText(finding.changeStatus || "unknown", 20)
    };
  }

  function buildSafeReport(result) {
    return {
      report: "Exposure Check",
      schemaVersion: 1,
      origin: sanitizeUrl(result.origin),
      scannedAt: new Date(result.scannedAt).toISOString(),
      checked: Number(result.checked) || 0,
      ignoredCount: Number(result.ignoredCount) || 0,
      comparison: {
        new: Number(result.comparison?.new) || 0,
        unchanged: Number(result.comparison?.unchanged) || 0,
        resolved: Number(result.comparison?.resolved) || 0
      },
      findings: Array.isArray(result.findings) ? result.findings.map(safeFinding) : []
    };
  }

  function buildJsonReport(result) {
    return JSON.stringify(buildSafeReport(result), null, 2);
  }

  function markdownCell(value) {
    return sanitizeText(value, 500).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
  }

  function buildMarkdownReport(result) {
    const report = buildSafeReport(result);
    const lines = [
      "# Exposure Check Report",
      "",
      `- Origin: ${report.origin}`,
      `- Scan time: ${report.scannedAt}`,
      `- Checks performed: ${report.checked}`,
      `- Active findings: ${report.findings.length}`,
      `- Ignored findings: ${report.ignoredCount}`,
      `- Changes: ${report.comparison.new} new, ${report.comparison.unchanged} unchanged, ${report.comparison.resolved} no longer detected`,
      "",
      "## Verified findings",
      ""
    ];
    if (!report.findings.length) {
      lines.push("No verified exposure was found.");
      return lines.join("\n");
    }
    lines.push("| Severity | Confidence | Type | Location | URL | Impact | Sanitized evidence |", "| --- | --- | --- | --- | --- | --- | --- |");
    for (const finding of report.findings) {
      lines.push(`| ${markdownCell(finding.severity)} | ${markdownCell(finding.confidence)} | ${markdownCell(finding.type)} | ${markdownCell(finding.location)} | ${markdownCell(finding.url)} | ${markdownCell(finding.impact)} | ${markdownCell(finding.evidence)} |`);
    }
    return lines.join("\n");
  }

  return { buildSafeReport, buildJsonReport, buildMarkdownReport, sanitizeText, sanitizeUrl };
});
