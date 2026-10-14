<div align="center">

# Exposure Check

**A scope-aware, low-impact Chrome extension for reconciling exposed files, source maps, hardcoded secrets, OpenAPI documents, and API endpoints.**

[![Chrome Extension](https://img.shields.io/badge/Chrome-Extension-4285F4?logo=googlechrome&logoColor=white)](https://developer.chrome.com/docs/extensions/)
[![Manifest](https://img.shields.io/badge/Manifest-V3-0f172a)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![Version](https://img.shields.io/badge/version-2.0.1-38bdf8)](./manifest.json)
[![JavaScript](https://img.shields.io/badge/JavaScript-Vanilla-F7DF1E?logo=javascript&logoColor=111827)](./background.js)
[![Security](https://img.shields.io/badge/mode-Safe--Active%20Audit-22c55e)](#safety-boundaries)

<sub>Built for security reviews of assets you own or have explicit permission to test.</sub>

</div>

---

## Why Exposure Check?

Simple deployment mistakes can expose `.env` files, Git metadata, database backups, directory indexes, source maps, or credentials embedded in JavaScript. Exposure Check performs lightweight checks directly from the browser and reports verified content signatures without attempting exploitation.

- **Automatic scanning** after a page finishes loading.
- **False-positive awareness** through content signatures and a soft-404 baseline.
- **Privacy first**: matched secret values and raw response bodies are never stored or displayed.
- **Scope aware**: explicit recon profiles with root, include, exclude, manual-origin, request-budget, and User-Agent controls.
- **Resource limits** for response size, timeout, and concurrency.
- **No backend, analytics, telemetry, or third-party data transfer.**

## What's new in v2.0

| Capability | What it adds |
| --- | --- |
| Scope Profiles | Separate authorized recon boundaries, exclusions, manual origins, limits, and User-Agent rules |
| Endpoint Normalization | Groups dynamic IDs and tokens into stable, reviewable route shapes |
| OpenAPI / Swagger | Detects public specifications and imports documented operations into the catalog |
| DevTools Network | Captures sanitized API metadata from requests made by the inspected page |
| Custom Check Packs | Adds reusable, data-only response checks without executable extension code |
| Scoped User-Agent | Applies an optional research identifier only inside configured profile domains |

## Features

### Scope profiles

Create a profile for each authorized program or engagement. Profiles define root domains, optional host inclusions and exclusions, known manual origins, subdomain limits, request budgets, and a scoped User-Agent mode. Exclusions always win. This helps separate HackerOne, Bugcrowd, internal, lab, and client scopes without mixing endpoint catalogs; it does not replace the program policy.

### Endpoint normalization

Catalog routes are normalized before storage. Numeric identifiers, dates, UUIDs, MongoDB-style IDs, hashes, long tokens, and OpenAPI path parameters become stable placeholders such as `{id}`, `{date}`, `{uuid}`, `{hash}`, `{token}`, and `{param}`. Observations such as `/api/users/123` and `/api/users/456` therefore merge into one route shape while preserving methods, status codes, MIME types, sources, and seen counts.

### OpenAPI and Swagger detection

The scanner checks a bounded list of common document locations including `/openapi.json`, `/swagger.json`, `/v3/api-docs`, and YAML variants. Valid documents are reported and their operation paths and methods are added to the endpoint catalog. Document bodies are parsed in memory and are not stored.

### DevTools Network panel

Open Chrome DevTools and select **Exposure Check** to capture API-like Network activity. The panel supports filtering, an API-only view, sanitized JSON export, and automatic catalog ingestion. Only sanitized URL, method, status, MIME type, resource type, and duration are retained. Query values, URL credentials, fragments, headers, cookies, request bodies, and response bodies are excluded.

### Custom check packs

Create reusable, data-only JSON packs in **Settings**. Supported match types are `contains`, bounded `regex`, `status`, and `jsonKeys`. Packs cannot execute JavaScript, paths cannot traverse directories, and risky regular-expression constructs are rejected.

### Scoped User-Agent override

Profiles support browser-default, bug-bounty desktop, security-research mobile, and custom User-Agent modes. Dynamic rules are restricted to profile root domains and honor excluded hosts. The built-in string identifies Exposure Check security research and is not an official HackerOne identity.

### Sensitive path detection

| Category | Checkpoints |
| --- | --- |
| Source control | `.git/HEAD`, `.git/config`, `.svn/entries`, `.hg/requires` |
| Environment | `.env`, `.env.backup` |
| Configuration backups | `wp-config.php.bak`, `config.php.bak` |
| Database and archives | `database.sql`, `backup.zip` |
| Debug exposure | `phpinfo.php`, `server-status?auto` |
| Workspace metadata | `.idea/workspace.xml`, `.vscode/settings.json`, `.gitignore` |
| Fingerprinting | `composer.json`, `package.json` |
| Discovery | `robots.txt`, `.well-known/security.txt` |

A `200 OK` status alone is never treated as a finding. Every checkpoint must match the expected content signature and must differ from the soft-404 baseline.

### Directory listing detection

Exposure Check checks the origin root for common Apache, nginx, IIS, and simple HTTP server directory indexes. A finding requires all of the following:

- an `Index of /` or `Directory listing for /` title or heading;
- at least two links;
- a recognized autoindex marker such as `Parent Directory`, a sorting query, or a server footer.

This combination prevents an ordinary page containing the phrase `Index of` from being reported solely because it returned `200 OK`.

### Soft-404 detection

Each scan requests a randomized path as a baseline. Candidate responses are compared using:

- HTTP status;
- content type;
- normalized response size;
- response token similarity;
- normalized dynamic paths and identifiers.

Sites that return a generic `200 OK` page for missing URLs are ignored when the candidate resembles that baseline.

### JavaScript secret scanning

Exposure Check inventories up to **15 JavaScript bundles** already loaded by the page and reads at most the first **512 KB** of each bundle. By default only same-origin bundles are checked; enabling subdomain mode also allows bundles from discovered hosts inside the calculated scope root.

Signatures include:

- AWS access key IDs;
- GitHub access tokens;
- Stripe live secret keys;
- Slack tokens;
- Google API keys;
- JSON Web Tokens;
- private keys;
- credentials embedded in URLs;
- generic assignments such as `client_secret`, `api_key`, `access_token`, and `password`.

> [!IMPORTANT]
> Findings store only the signature type and sanitized bundle path. The matched value is never added to the popup, report export, history, or `chrome.storage`.

### Source map detection

- Reads `sourceMappingURL` declarations from bundles.
- Detects inline source maps.
- Tries `<bundle>.map` when no declaration exists.
- Validates the `version` and `sources` structure.
- Raises severity when `sourcesContent` is present.

### Hidden endpoint discovery

Recognized endpoint literals include:

```text
/api/*       /v1/*        /v2/*
/graphql     /admin/*     /internal/*
/private/*   /debug/*     /auth/*
```

Up to 250 endpoint literals can be collected per bundle. Query strings and fragments are removed, while volatile path segments are converted to normalized placeholders.

### Discovered subdomain scanning

Without a scope profile, subdomain scanning is disabled by default and can be enabled from the popup. Profiles can also add authorized manual origins. The extension does not brute-force DNS names. Other candidate hosts must first appear in a script, link, form, iframe, stylesheet, fetch/XHR, beacon, or another browser resource loaded by the active page.

- The scope root is calculated automatically, including common multi-level suffixes such as `example.co.id`.
- Multi-tenant suffixes such as `github.io`, `pages.dev`, and `vercel.app` are isolated by tenant.
- Only exact scope hosts or their subdomains are accepted.
- The active origin plus at most five discovered related origins are scanned.
- Every scanned origin receives its own soft-404 baseline and sensitive-path checks.
- The option is explicit because enabling it can add up to five groups of path requests.

### Persistent API and endpoint catalog

APIs and endpoints discovered from JavaScript literals and runtime `fetch`, XHR, or beacon resources are merged into a local catalog for the calculated scope root.

Each catalog entry stores only sanitized metadata:

- origin, host, and path without query strings or fragments;
- discovery source (`javascript`, `runtime`, `openapi`, or `devtools`);
- observed HTTP methods, status codes, and MIME types;
- sanitized source bundle paths;
- first seen, last seen, and seen count.

The catalog keeps up to 2,000 unique endpoints per scope, with an additional serialized-size limit of approximately 1.5 MB per scope. Newest observations are retained first. The popup shows the latest 100 and can download the complete catalog as JSON or clear it. Endpoint data stays in `chrome.storage.local` and is never sent to a backend.

### Automatic storage maintenance

Exposure Check prevents accumulated recon metadata from breaking later scans:

- old scan caches and histories expire after 30 days;
- at most 40 recent cached origins and 25 endpoint scopes are retained during normal cleanup;
- endpoint catalogs are bounded by both record count and serialized byte size;
- scan history is stored once instead of being duplicated inside the latest-result cache;
- quota failures trigger an aggressive cleanup and one safe retry;
- a storage write failure no longer turns an otherwise completed scan into **Scan failed**;
- Settings shows current local usage and provides **Clean old scan data**.

The extension requests `unlimitedStorage` as an additional safeguard for larger authorized programs, but still performs bounded cleanup so data does not grow indefinitely.

### Verified details and confidence

Each result card can be expanded to show:

- a sanitized same-origin link;
- the affected location or file;
- the potential impact;
- sanitized evidence without credential values or response content;
- `High`, `Medium`, or `Low` confidence with a rationale.

### Sanitized report export

Results can be downloaded as JSON or Markdown. Reports include only approved metadata: origin, scan time, severity, confidence, finding type, sanitized URL/path, location, impact, and sanitized evidence.

Credentials, cookies, query values, fragments, and raw response bodies are excluded.

### Per-domain false-positive allowlist

Use **Mark as false positive** in a finding’s details to hide that path/signature fingerprint only for the active origin. The allowlist is stored locally and can be reset from the popup.

### Per-domain scan history

Exposure Check stores up to 10 sanitized metadata snapshots for each origin. The latest scan is compared with the previous scan and findings are marked as:

- **new**: the fingerprint was absent from the previous scan;
- **unchanged**: the fingerprint is still present;
- **no longer detected**: the previous fingerprint is absent from the latest scan.

“No longer detected” describes the latest scan result and does not prove that the issue was permanently fixed. A timeout, network failure, or deployment change may also affect the result.

## How it works

```mermaid
flowchart LR
    A["Active HTTP or HTTPS tab"] --> B["Soft-404 baseline"]
    A --> C["Sensitive path checks"]
    A --> D["Directory listing signature"]
    A --> E["JavaScript inventory"]
    A --> K["Discovered related subdomains"]
    A --> L["Runtime API inventory"]
    A --> N["OpenAPI / Swagger documents"]
    A --> O["DevTools Network metadata"]
    E --> F["Secret signatures"]
    E --> G["Hidden endpoints"]
    E --> H["Source maps"]
    K --> C
    G --> M["Persistent endpoint catalog"]
    L --> M
    N --> M
    O --> M
    B --> I["Validation and classification"]
    C --> I
    D --> I
    F --> I
    G --> I
    H --> I
    I --> J["Popup, badge, history, and sanitized export"]
    M --> J
```

## Installation

### Load unpacked

1. Clone or download this repository.
2. Open `chrome://extensions`.
3. Enable **Developer mode**.
4. Select **Load unpacked**.
5. Choose the folder containing `manifest.json`.
6. Pin **Exposure Check** from the Extensions menu.
7. Refresh the page you want to scan.

Chrome does not inject an updated content script into tabs that are already open. Refresh the target page after reloading or updating the extension.

## Usage

1. Open a website that is within your authorized testing scope.
2. Wait for the page to finish loading; automatic scanning is enabled by default.
3. Open the extension popup to review findings.
4. Use **Scan now** to bypass the cache and run a fresh scan.
5. Enable **Scan discovered subdomains** when the discovered related hosts are included in your authorized scope.
6. Expand a finding to review its link, location, impact, evidence, and confidence.
7. Review or download the persistent API and endpoint catalog.
8. Export a sanitized JSON or Markdown report when needed.
9. Open **Settings** to create engagement-specific scope profiles and custom check packs.
10. Open Chrome DevTools before reloading, then select **Exposure Check** to inspect API metadata.

### Recommended recon profile

For a program that authorizes `example.com` and its API subdomains, a practical profile could use:

| Setting | Example |
| --- | --- |
| Name | `Example Bug Bounty` |
| Root domains | `example.com` |
| Include hosts | `*.example.com` |
| Exclude hosts | `billing.example.com` |
| Manual origins | `https://api.example.com` |
| Related subdomains | Enabled |
| Maximum subdomains | `5` |
| Path request budget | `200` |
| User-Agent | Bug bounty desktop or an approved custom value |

Root domains establish the authorization boundary. Include hosts narrow discovery, manual origins add known targets, and exclusions always win. Keep third-party services, customer tenants, payment infrastructure, and any program-specific exclusions out of the profile.

### Custom check pack example

```json
{
  "name": "Recon checkpoints",
  "enabled": true,
  "checks": [
    {
      "id": "health-json",
      "path": "/health",
      "title": "Public health endpoint",
      "severity": "info",
      "matchType": "jsonKeys",
      "pattern": ["status"]
    },
    {
      "id": "admin-status",
      "path": "/admin",
      "title": "Admin route responds",
      "severity": "low",
      "matchType": "status",
      "pattern": [200, 401, 403]
    }
  ]
}
```

Custom packs are validated before storage. They support `contains`, `regex`, `status`, and `jsonKeys`; they cannot run JavaScript or define arbitrary request methods and bodies.

### DevTools workflow

1. Open DevTools before reloading the authorized target.
2. Select the **Exposure Check** panel.
3. Reload or exercise the application flow you are testing.
4. Filter by URL, method, or status, or keep **API-like only** enabled.
5. Review the normalized endpoint catalog in the extension popup or export sanitized Network metadata from the panel.

### Badge states

| Badge | Meaning |
| --- | --- |
| Red number | At least one critical finding |
| Orange number | One or more non-critical risk findings |
| Green check | No verified exposure found |
| Ellipsis | Scan in progress |

> [!NOTE]
> No findings does not guarantee that a site is free of vulnerabilities. Exposure Check focuses on a limited set of passive and low-impact exposure indicators.

## Permissions

| Permission | Purpose |
| --- | --- |
| `tabs` | Identifies the active tab and starts a scan after navigation completes |
| `storage` | Stores settings, sanitized cache metadata, endpoint catalogs, allowlists, and history |
| `unlimitedStorage` | Prevents Chrome's default local quota from interrupting large authorized recon sessions; internal byte limits and cleanup still apply |
| `declarativeNetRequestWithHostAccess` | Applies an optional User-Agent override only to configured profile domains |
| `http://*/*`, `https://*/*` | Checks the active origin and explicitly enabled discovered subdomains |

## Safety boundaries

Exposure Check is intentionally limited to safe-active checks and passive JavaScript asset inspection:

- scans the active origin by default and only authorized in-scope origins allowed by the active profile;
- sends no cookies or credentials (`credentials: omit`);
- does not inspect JavaScript outside the calculated scope root;
- reads at most 8 KB from sensitive paths and 512 KB from JavaScript bundles;
- uses a six-second timeout per request;
- runs at most four path requests and three JavaScript requests concurrently;
- scans at most five discovered subdomains by default; a scope profile may explicitly raise this to 20 within its request budget;
- stores at most 2,000 sanitized endpoint records per scope;
- does not crawl, brute-force, spray credentials, bypass authentication, or exploit findings;
- never stores response bodies or matched secret values;
- keeps DevTools collection to sanitized metadata and excludes headers and bodies;
- accepts only data-only custom check packs and does not execute pack-supplied code;
- restricts User-Agent overrides to profile domains and honors exclusion rules.

Use this extension only on your own systems, labs, CTFs, bug bounty targets that allow these checks, or assets covered by written authorization. You are responsible for following the applicable scope and laws.

## Project structure

```text
.
|-- manifest.json          # Manifest V3 configuration and permissions
|-- background.js          # Scanner, signatures, cache, history, and badge
|-- asset-collector.js     # Inventory of scripts loaded by the page
|-- popup.html             # Popup structure
|-- popup.css              # Visual theme and components
|-- popup.js               # Popup state and result rendering
|-- options.*              # Scope profiles, User-Agent, and custom packs
|-- devtools.*             # DevTools panel registration
|-- devtools-panel.*       # Sanitized Network metadata panel
|-- report-utils.js        # Sanitized JSON and Markdown export
`-- tests/
    `-- background.test.cjs
```

## Testing

The project has no npm dependencies. Validate it with Node.js:

```bash
node --check background.js
node --check popup.js
node --check report-utils.js
node --check asset-collector.js
node --check options.js
node --check devtools.js
node --check devtools-panel.js
node --test tests/background.test.cjs
```

The test suite covers soft-404 comparison, directory listing signatures, secret placeholders, endpoint normalization, OpenAPI JSON/YAML parsing, scope enforcement, custom packs, scoped User-Agent rules, DevTools ingestion, report redaction, timeouts, source maps, cache expiry, concurrency, confidence, history, and per-domain allowlists.

## Contributing

Issues and pull requests are welcome. New signatures should include:

1. a sanitized example;
2. severity and confidence rationale;
3. false-positive exclusions;
4. tests proving detection and sanitization behavior.

Never post real credentials, client data, or production targets in a public issue.

## License

Exposure Check is released under the [MIT License](./LICENSE).

---

<div align="center">

**Scan responsibly. Report privately. Fix quickly.**

</div>
