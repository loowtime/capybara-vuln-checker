# Capybara Vuln Check

![Capybara Vuln Check popup](assets/icons/capybara-popup.png)

A passive Firefox extension that reports update and security findings for
websites **you own or are explicitly authorized to assess**. Detected products
and versions are matched against NVD (via CPE), OSV, a curated advisory catalog,
CISA KEV, and FIRST EPSS. Nothing is sent to the website unless you opt in.

## What it checks

| Area | Highlights |
|------|------------|
| **Passive by default** | Only already-loaded headers, DOM resources, and TLS metadata. No crawling, payloads, or extra requests without a separate opt-in. |
| **Technology detection** | nginx, Apache, IIS, Tomcat, PHP, OpenSSL, Node.js, WordPress (incl. plugins), Drupal, Joomla, jQuery, Bootstrap, AngularJS, and more. |
| **CVE lookup** | NVD by CPE with per-CVE version-range verification (in range / out of range / unverifiable), OSV for npm, curated advisories for WordPress/JCE/PHP. |
| **Prioritization** | CVSS, EPSS, CISA KEV, attack vector, exploit-tagged NVD references (hints, not proof of a working exploit). |
| **Security posture** | CSP (incl. Report-Only), HSTS/preload, clickjacking, MIME, Referrer, Permissions-Policy, COOP/COEP/CORP, CORS, cookie attributes incl. `__Host-`/`__Secure-`. |
| **DOM analysis** | Third-party resources, missing SRI, unsandboxed frames, mixed content, password forms (never read or submitted), DOM-XSS patterns, `postMessage` handlers, route hints. |
| **Secret scan** | AWS/Google/Stripe/GitHub/SendGrid/Slack/Twilio/Mailgun/Resend tokens, bearer tokens, JWTs. Only type, count, masked previews; values never leave the page. |
| **Red-team hints** | ~60 passive heuristic checks derived from offensive-testing methodology: error fingerprints (SQL, stack traces, debug output), open-redirect/SSRF candidate parameters, WAF/edge identification, request-smuggling header preconditions, OAuth/OIDC flow parameters, JWT cookies readable by JavaScript, CI pipeline and lockfile references, cloud metadata and container traces, actuator and debug endpoints, database connection strings, exposed secrets, and more. All are manual-review hints — no payloads are sent, no additional requests are made. |
| **Opt-in active checks** | Max 10 fixed HEAD/GET checks plus a ≤10-page same-origin crawl (≤20 requests total, 128 KiB/page). Requires fresh authorization per scan; no cookies, no redirects, no forms, no payloads. |
| **Reports** | JSON/CSV export, print/PDF, local history (30 snapshots/origin), filters, coverage report, CycloneDX/SPDX SBOM import. |

Findings are **hints, not proof**. An NVD match does not establish that a
system is vulnerable, and absence of findings does not prove it is secure.

## Install (temporary, Firefox)

1. Open `about:debugging` → **This Firefox** → **Load Temporary Add-on**.
2. Select `manifest.json` in this directory.
3. Open a website you own or are authorized to assess and click the Capybara
   icon.
4. Confirm the authorization notice and start the scan. The page reloads once
   to capture response headers; Firefox may ask for host access, `scripting`,
   and TLS metadata permissions.

There is **no build step** — Firefox loads the files directly.

## Privacy

- Only CPEs go to NVD, package names to OSV, CVE IDs to KEV/EPSS. Website
  URLs, hostnames, cookie values, form values, and JWT claims are **never**
  sent. NVD requests are sequential with a 6.2 s delay.
- Versions inferred from banners or asset URLs are unverified; distribution
  packages may backport fixes and produce false positives.
- No additional requests are sent without fresh authorization confirmation
  and the separate opt-in; the opt-in resets after each scan.
- The curated advisory catalog is small and maintained manually — not a
  complete CVE database.

## Project structure

```text
manifest.json             Firefox entry point
assets/icons/             Extension icons
src/
  background.js             Captures headers during a page reload
  popup.html                Popup entry point
  popup/scripts/            Detection, NVD/OSV, coverage, filters, UI, orchestration
  styles/                   Popup styles
tests/                      Offline tests with no network access
```

## Development

Offline tests (no network, no website access):

```sh
npm test
```

## License

MIT — see [LICENSE](LICENSE).
