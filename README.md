# Capybara Vuln Check

A passive Firefox extension that provides update and security findings for
websites you own or are explicitly authorized to assess. Detected product and
version combinations are matched against the NVD using CPE, with additional
OSV results, a curated advisory catalog, CISA KEV, and FIRST EPSS. No additional
requests are sent to the website unless you opt in.

## Features

- **Passive by default**: selected response headers from the main page, DOM
  resources that are already loaded, and optional TLS metadata from the
  existing request. No crawling or additional website requests without a
  separate opt-in. No payloads, login attempts, port scans, or exploit
  execution.
- **Technology detection** from server banners, generator metadata, and asset
  URLs. Supports nginx, Apache, IIS, Tomcat, PHP, OpenSSL, Node.js, Caddy,
  Lighttpd, OpenResty, LiteSpeed, Varnish, Envoy, Traefik, Gunicorn, uWSGI,
  Jetty, WordPress and its plugins, Drupal, Joomla, JCE, jQuery, Bootstrap,
  Lodash, AngularJS, and more.
- **Live CVE lookup**: NVD queries by CPE, paginated up to 500 entries per
  product with truncation reported beyond that limit; OSV for npm components;
  and a curated advisory catalog for WordPress plugins, JCE, and PHP. Products
  without a detected version are queried as unverified wildcard candidates.
  Each NVD finding is checked against the CVE's CPE version criteria
  (`versionStartIncluding` through `versionEndExcluding`) and classified as
  in range, outside the range, or unverifiable; out-of-range candidates are
  downgraded to low confidence instead of being reported as applicable.
- **Prioritization** based on CVSS, EPSS, CISA KEV status, attack vector, and
  NVD references tagged as exploits. Exploit-tagged references are prioritized
  within the same risk level. These references do not prove an exploit is
  available or functional. KEV and EPSS are queried live; the KEV feed is
  cached locally for 24 hours.
- **TLS certificates**: detects expired certificates, certificates expiring
  within 30 days, and certificates whose validity period has not started,
  based on certificate data provided by Firefox.
- **Security posture**: CSP including Report-Only, unsafe exceptions, and
  `base-uri`; HSTS and preload prerequisites; clickjacking, MIME, Referrer, and
  Permissions-Policy; COOP/COEP/CORP; CORS configuration; and cookie
  attributes including `__Host-` and `__Secure-` prefix rules.
- **DOM analysis**: third-party resources by origin, missing
  Subresource Integrity, frames without `sandbox`, mixed content, password
  forms, sensitive fields submitted through GET or to HTTP destinations,
  possible DOM XSS source/sink patterns, and message handlers with no
  recognizable access to `event.origin`. Same-origin API, authentication, and
  administration routes found in rendered links, forms, and resources are
  reported as reconnaissance hints. Sensitive-looking query parameter names
  are also flagged in rendered URLs; parameter values and full URLs are not
  included in findings. Query strings and fragments are omitted from route
  hints, and dynamic path segments are redacted. These patterns are manual
  review hints, not proof of an exploit. Password forms are passively
  summarized by method, HTTPS destination, password autocomplete, and
  CSRF-like hidden field names. Field values are never read and forms are never
  submitted.
- **Secret scan**: passively matches the rendered DOM for AWS, Google, Stripe
  live, GitHub, SendGrid, and Slack tokens, bearer tokens, and JWTs. Only the
  type, count, and a masked preview (such as `AKIA…`) are reported; the full
  value never leaves the page. Selected JWT metadata is checked locally for
  `alg=none`, missing `exp`, or expired `exp` claims. Claims and signatures are
  not verified, and token or claim values are not exported.
- **Client-side anti-patterns**: wildcard `postMessage` targets, inline scripts
  without a nonce, sensitive key names in localStorage/sessionStorage (names
  only, never values), development/debug builds, and source map hints in
  rendered source.
- **Red-team hints (passive)**: error fingerprints in rendered source (SQL
  syntax errors, ORA/SQLSTATE codes, framework debug output, stack traces,
  directory listings), open-redirect and SSRF candidate parameter names in
  rendered URLs (names only, values excluded), multipart upload forms, and
  GraphQL endpoint references. WAF and edge-proxy identification from
  response headers (Cloudflare, Akamai, Sucuri, Imperva, F5, ModSecurity,
  Fastly, Varnish, CloudFront), request-smuggling header preconditions
  (Content-Length plus Transfer-Encoding, conflicting Content-Length values),
  TRACE and WebDAV method advertisement, verbose server banners, HTML
  comments with internal references, basic-auth credentials in URLs, private
  IP addresses, internal hostnames, backup/development file references,
  phpinfo and debug-endpoint references, deserialization and XXE/SOAP API
  references, duplicate query parameters, business-logic and
  command-execution parameter names, Slack webhooks, inline event handlers,
  dynamic code execution and cookie writes in inline scripts, AngularJS
  HTML-injection directives, client-side redirect sinks, API documentation
  UIs, admin-ajax endpoints, cloud storage endpoints, and client-side
  template output, OAuth/OIDC flow parameters in rendered URLs, OIDC
  discovery/JWKS references, JavaScript-readable JWT cookies, CI pipeline
  configuration references, dependency lockfile references, cloud mail/chat
  provider keys (Twilio, Mailgun, Resend), container platform traces
  (docker.sock, Kubernetes DNS suffixes, service accounts), cloud metadata
  service references (169.254.169.254, metadata.google.internal), Spring
  Boot Actuator endpoint references, database connection strings with
  embedded credentials, and weak crypto algorithm references in inline
  scripts. All results are heuristic manual-review
  hints derived from offensive-testing methodology; no payloads are sent and
  no additional requests are made.
- **Opt-in low-impact checks**: before every scan, confirm that you are
  authorized to assess the displayed origin. With a separate opt-in, the
  extension sends at most 10 fixed HEAD/GET checks plus an anonymous
  same-origin crawl of at most 10 HTML pages to depth 2, for no more than 20
  requests total. Each page is limited to 128 KiB of HTML. Query links,
  known action-like paths, and non-HTML files are skipped. Page content is
  processed locally only for links and login-form metadata; HTML is not stored
  or exported. Checks include `security.txt`, `robots.txt` (limited `Disallow`
  and same-origin sitemap hints), fixed paths for `.env`, `.git/HEAD`,
  `backup.zip`, `swagger.json`, and `openapi.json`, plus same-origin source
  maps. Redirects are not followed, cookies/credentials are not sent, forms
  are not submitted, and payloads are not used. `security.txt` and `robots.txt`
  are limited to 4 KiB each. Paths listed in `robots.txt` are not fetched, and
  sitemap URLs are not followed. Cross-origin and URL-authenticated source
  maps are skipped. Findings are candidates for manual verification, not
  confirmed vulnerabilities. Even GET requests can cause side effects on
  misconfigured applications, so use this only on authorized systems.
- **Reports and history**: JSON/CSV export, browser print/PDF, local history
  (up to 30 snapshots per origin, not synced, deletable), local filters, and a
  coverage report that records which sources were fully evaluated in each run.
- **SBOM import**: CycloneDX and SPDX JSON up to 5 MiB and 20,000 components.

## Project structure

```text
manifest.json             Firefox entry point
assets/icons/             Extension icons
src/
  background.js             Captures headers during a page reload
  popup.html                Popup entry point
  popup/scripts/            Detection, NVD/OSV, coverage, filters, UI, and orchestration
  styles/                   Popup styles
tests/                      Offline tests with no network access
```

The extension intentionally has no build step. Firefox loads files directly
from `manifest.json` and `src/popup.html`.

## Temporary installation in Firefox

1. Open `about:debugging` in Firefox.
2. Select **This Firefox**, then **Load Temporary Add-on**.
3. Select the `manifest.json` file in this directory.
4. Open a website you own or are explicitly authorized to assess, then click
   the Capybara icon.
5. Confirm that you are authorized to assess the displayed origin, then start
   the scan. Confirmation applies to this scan only. On the first scan,
   Firefox may ask for host access, the `scripting` permission for passive DOM
   analysis, and TLS metadata access for HTTPS pages. The page reloads once to
   capture response headers.

After changing `manifest.json`, remove and reload the add-on from
`about:debugging`.

## Limitations and privacy

- Findings are **hints, not proof**. An NVD CPE match does not establish that a
  system is vulnerable, and no findings do not prove that it is secure. CVSS
  describes a vulnerability in general, not a website's configuration. No
  additional endpoint or crawl requests are sent without fresh authorization
  confirmation and the separate opt-in.
- Only the CPE is sent to NVD, package name/ecosystem/version to OSV, and CVE
  IDs to KEV/EPSS. The website URL, hostname, cookie values, form values, and
  JWT claims are not sent. Route and JWT metadata hints are collected locally.
  Routes are same-origin, query strings and fragments are omitted, and dynamic
  path segments are redacted. NVD requests are sequential with a 6.2-second
  delay; NVD may throttle requests or be temporarily unavailable.
- Versions inferred from banners, asset URLs (`ver` parameters), and SBOMs are
  unverified. Distribution packages (Debian, Ubuntu, and others) may
  backport fixes, so upstream comparisons can produce false positives.
  Distribution advisories remain authoritative.
- The curated advisory catalog is small, maintained manually, and is not a
  complete CVE database. Unknown plugin versions require manual review.
- CSP and policy findings are not configuration recommendations. Adapt and
  test policies for the website before enforcing them.
- If a TLS handshake fails, Firefox may not emit an `onHeadersReceived` event,
  so such failures cannot be classified reliably. TLS metadata stays in the
  browser but is included in JSON/CSV exports.
- `webRequestBlocking` (TLS metadata), `scripting` (passive page analysis), and
  host access for opt-in HTTP checks are optional permissions requested only
  when a scan starts.

Active HTTP checks require fresh authorization confirmation for the displayed
origin and a separate opt-in. The opt-in resets after each scan. All requests
stay on the confirmed origin; the crawler sends no cookies, follows no
redirects, and submits no forms. Without both options, no additional endpoint
or crawl requests are sent. A normal scan reloads the page once to capture
passive response headers.

## Development and tests

Tests run offline with Node.js and do not access websites or the NVD:

```sh
npm test
```
