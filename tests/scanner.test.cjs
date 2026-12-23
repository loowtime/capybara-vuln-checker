const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const root = path.join(__dirname, "..");

function loadModules(fetch) {
  const context = vm.createContext({
    window: {},
    URL,
    URLSearchParams,
    fetch
  });
  for (const file of [
    "src/popup/scripts/nvd.js",
    "src/popup/scripts/osv.js",
    "src/popup/scripts/technology-detection.js",
    "src/popup/scripts/security-posture.js"
  ]) {
    vm.runInContext(
      fs.readFileSync(path.join(root, file), "utf8"),
      context,
      { filename: file }
    );
  }
  return context;
}

test("detects server and runtime versions in response headers", () => {
  const { window } = loadModules();
  const result = window.CapybaraDetection.inspectResponseHeaders({
    server: ["nginx/1.30.6"],
    "x-powered-by": ["PHP/8.4.26"],
    via: ["1.1 varnish/7.1.0"],
    "x-proxy": ["Traefik/v2.10.5"]
  });

  assert.equal(result.products.find((product) => product.name === "nginx").version, "1.30.6");
  assert.equal(result.products.find((product) => product.name === "PHP").version, "8.4.26");
  assert.equal(result.products.find((product) => product.name === "Varnish").version, "7.1.0");
  assert.equal(result.products.find((product) => product.name === "Traefik").version, "2.10.5");
  assert(result.infrastructure.includes("Proxy-Gateway (Via-Header)"));
});

test("reports unavailable MV3 scripting API instead of calling legacy tabs.executeScript", async () => {
  const context = loadModules();
  context.browser = {
    tabs: { executeScript: async () => assert.fail("Legacy API must not be used") }
  };
  await assert.rejects(
    context.window.CapybaraDetection.inspectActivePage(1),
    /Seitenanalyse-API nicht/
  );
});

test("detects JavaScript library versions from already-loaded asset URLs", async () => {
  const context = loadModules();
  const resources = [
    {
      src: "https://cdn.example.test/lodash-4.17.20.min.js",
      href: "",
      tagName: "SCRIPT",
      integrity: ""
    },
    {
      src: "https://cdn.example.test/jquery.min.js?ver=3.5.1",
      href: "",
      tagName: "SCRIPT",
      integrity: ""
    }
  ];
  const document = {
    querySelector: () => null,
    querySelectorAll: () => resources,
    forms: []
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{ result: await vm.runInNewContext(`(${func.toString()})()`, {
        document,
        URL,
        location: {
          href: "https://site.example.test/",
          origin: "https://site.example.test",
          protocol: "https:"
        }
      }) }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const lodash = result.components.find((component) => component.slug === "lodash");
  const jquery = result.components.find((component) => component.name === "JavaScript: jQuery");

  assert.equal(lodash.version, "4.17.20");
  assert.equal(lodash.cpe, "cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*");
  assert.deepEqual(JSON.parse(JSON.stringify(lodash.osvPackage)), {
    name: "lodash",
    ecosystem: "npm"
  });
  assert.equal(jquery.version, "3.5.1");
  assert.equal(jquery.cpe, null);
});

test("passively flags file and path inputs without sending requests", async () => {
  const context = loadModules();
  class LegacyURL extends URL {
    get searchParams() {
      const params = super.searchParams;
      return {
        get: params.get.bind(params),
        forEach: params.forEach.bind(params),
        keys: () => ({})
      };
    }
  }
  const form = {
    action: "https://site.example.test/download?file=report.pdf",
    method: "get",
    querySelector: () => null,
    querySelectorAll: () => [{ name: "template_name" }, { name: "display_name" }]
  };
  const links = [
    { href: "https://site.example.test/view?document_id=12" }
  ];
  const document = {
    querySelector: () => null,
    querySelectorAll: (selector) => selector === "a[href]" ? links : [],
    forms: [form]
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{ result: await vm.runInNewContext(`(${func.toString()})()`, {
        document,
        URL: LegacyURL,
        location: {
          href: "https://site.example.test/",
          origin: "https://site.example.test",
          protocol: "https:"
        }
      }) }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const finding = result.security.find((item) =>
    item.title === "Datei-/Pfad-Eingaben zur manuellen Prüfung erkannt"
  );

  assert(finding);
  assert.match(finding.detail, /kein Nachweis für Path Traversal/);
  assert.match(finding.detail, /keine Testwerte gesendet/);
});

test("audits third-party assets, frames, and form destinations without requests", async () => {
  const context = loadModules();
  const resources = [
    {
      src: "https://cdn.example.test/app.js",
      href: "",
      tagName: "SCRIPT",
      integrity: ""
    },
    {
      src: "",
      href: "https://styles.example.test/site.css",
      tagName: "LINK",
      rel: "stylesheet",
      integrity: "sha384-example"
    },
    {
      src: "https://embed.example.test/widget",
      href: "",
      tagName: "IFRAME",
      integrity: "",
      hasAttribute: () => false
    },
    {
      src: "about:blank",
      href: "",
      tagName: "IFRAME",
      integrity: "",
      hasAttribute: () => true
    }
  ];
  const forms = [{
    action: "https://pay.example.test/checkout",
    method: "post",
    querySelector: () => null,
    querySelectorAll: () => []
  }, {
    action: "mailto:security@example.test",
    method: "post",
    querySelector: () => null,
    querySelectorAll: () => []
  }];
  const document = {
    querySelector: () => null,
    querySelectorAll: (selector) => selector === "a[href]" ? [] : resources,
    forms
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{ result: await vm.runInNewContext(`(${func.toString()})()`, {
        document,
        URL,
        location: {
          href: "https://site.example.test/",
          origin: "https://site.example.test",
          protocol: "https:"
        }
      }) }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const thirdParty = result.security.find((finding) =>
    finding.title === "Drittanbieter-Ressourcen erkannt"
  );
  assert.match(thirdParty.detail, /3 externe Herkunft/);
  assert.match(thirdParty.detail, /1 Skript\(e\), 1 Stylesheet\(s\) und 1 Frame\(s\)/);
  assert.doesNotMatch(thirdParty.detail, /example\.test/);
  assert(result.security.some((finding) =>
    finding.title === "Externe Skripte/Stylesheets ohne SRI"
  ));
  assert(result.security.some((finding) =>
    finding.title === "Externe Frames ohne sandbox"
  ));
  assert(result.security.some((finding) =>
    finding.title === "Formulare mit Cross-Origin-Ziel"
  ));

  assert.equal(result.thirdParties.length, 3);
  const scriptOrigin = result.thirdParties.find((item) =>
    item.origin === "https://cdn.example.test"
  );
  assert.equal(scriptOrigin.scripts, 1);
  assert.equal(scriptOrigin.scriptsWithoutSri, 1);
  const styleOrigin = result.thirdParties.find((item) =>
    item.origin === "https://styles.example.test"
  );
  assert.equal(styleOrigin.stylesheets, 1);
  assert.equal(styleOrigin.stylesheetsWithoutSri, 0);
  const frameOrigin = result.thirdParties.find((item) =>
    item.origin === "https://embed.example.test"
  );
  assert.equal(frameOrigin.frames, 1);
  assert.equal(frameOrigin.framesWithoutSandbox, 1);
  assert.equal(JSON.stringify(result.thirdParties).includes("/app.js"), false);
});

test("detects sensitive form fields submitted with GET or to HTTP without reading values", async () => {
  const context = loadModules();
  const fields = [
    { type: "email", name: "contact", autocomplete: "", get value() {
      throw new Error("Form values must never be accessed");
    } },
    { type: "text", name: "billing_card_number", autocomplete: "" }
  ];
  const forms = [
    {
      action: "https://site.example.test/search",
      method: "get",
      querySelector: () => null,
      querySelectorAll: (selector) => selector === "input, textarea, select" ? [fields[0]] : []
    },
    {
      action: "http://payments.example.test/checkout",
      method: "post",
      querySelector: () => null,
      querySelectorAll: (selector) => selector === "input, textarea, select" ? [fields[1]] : []
    }
  ];
  const document = {
    querySelector: () => null,
    querySelectorAll: () => [],
    forms
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{ result: await vm.runInNewContext(`(${func.toString()})()`, {
        document,
        URL,
        location: {
          href: "https://site.example.test/",
          origin: "https://site.example.test",
          protocol: "https:"
        }
      }) }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const finding = result.security.find((item) =>
    item.title === "Sensible Formulardaten mit unsicherem Übertragungsweg"
  );
  assert(finding);
  assert.match(finding.detail, /1 verwendet GET und 1 sendet an HTTP/);
  assert.match(finding.detail, /weder Feldwerte gelesen noch Anfragen gesendet/);
  assert.deepEqual(JSON.parse(JSON.stringify(finding.technicalEvidence)), {
    sensitiveFormCount: 2,
    sensitiveGetForms: 1,
    sensitiveHttpForms: 1,
    inspectedFieldProperties: ["type", "autocomplete", "name"],
    fieldValuesRead: false
  });
});

test("only reports watchlist products inside known affected ranges", () => {
  const { window } = loadModules();
  const nvd = window.CapybaraNvd;
  const affected = nvd.advisoryFindings([
    { name: "PHP", version: "8.4.26", confidence: "medium" }
  ]);
  const fixed = nvd.advisoryFindings([
    { name: "PHP", version: "8.4.27", confidence: "medium" }
  ]);

  assert(affected.some((finding) => finding.id === "CVE-2026-109618"));
  assert(affected.some((finding) => finding.id === "CVE-2026-109619"));
  assert(!fixed.some((finding) => finding.id.startsWith("CVE-2026-1096")));
});

test("retains advisories without a reliable version range as unconfirmed candidates", () => {
  const { window } = loadModules();
  const findings = window.CapybaraNvd.advisoryFindings([
    {
      name: "Joomla JCE",
      slug: "jce",
      version: "2.9.70",
      confidence: "low"
    }
  ]);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "CVE-2026-48907");
  assert.equal(findings[0].potentiallyAffected, null);
});

test("excludes rejected CVEs returned by NVD", async () => {
  const { window } = loadModules(async () => ({
    ok: true,
    json: async () => ({
      totalResults: 2,
      vulnerabilities: [
        {
          cve: {
            id: "CVE-TEST-REJECTED",
            vulnStatus: "Rejected",
            descriptions: [],
            metrics: {}
          }
        },
        {
          cve: {
            id: "CVE-TEST-VALID",
            vulnStatus: "Analyzed",
            published: "2026-01-01T00:00:00.000",
            descriptions: [{ lang: "en", value: "Sample issue" }],
            references: [
              { url: "https://example.org/poc", tags: ["Exploit"] },
              { url: "http://insecure.example/poc", tags: ["Exploit"] },
              { url: "https://example.org/advisory", tags: ["Vendor Advisory"] }
            ],
            metrics: {
              cvssMetricV31: [{
                type: "Primary",
                cvssData: {
                  baseScore: 9.1,
                  vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                }
              }]
            }
          }
        }
      ]
    })
  }));
  const result = await window.CapybaraNvd.fetchProductCves(
    "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
  );

  assert.deepEqual(Array.from(result.findings).map((finding) => finding.id), ["CVE-TEST-VALID"]);
  assert.deepEqual(Array.from(result.findings[0].attackHints), [
    "Netzwerk-Vektor",
    "Keine Privilegien erforderlich",
    "Keine Nutzerinteraktion erforderlich"
  ]);
  assert.deepEqual(
    Array.from(result.findings[0].technicalEvidence.nvdExploitReferences),
    ["https://example.org/poc"]
  );
});

test("renders only secure, labeled NVD exploit-reference links", () => {
  const document = {
    createElement(tagName) {
      return {
        tagName,
        children: [],
        append(...children) {
          this.children.push(...children);
        },
        setAttribute(name, value) {
          this[name] = value;
        }
      };
    }
  };
  const context = vm.createContext({ window: {}, document, URL });
  vm.runInContext(
    fs.readFileSync(path.join(root, "src/popup/scripts/popup-ui.js"), "utf8"),
    context
  );

  const note = context.window.CapybaraUI.createExploitReferenceNote([
    "https://example.org/poc",
    "http://example.org/insecure",
    "https://user:pass@example.org/credentials",
    "javascript:alert(1)"
  ]);
  const link = note.children.find((child) => child?.tagName === "a");
  assert.equal(link.href, "https://example.org/poc");
  assert.equal(link.target, "_blank");
  assert.equal(link.rel, "noopener noreferrer");
  assert.equal(link["aria-label"], "Exploit-Referenz bei example.org öffnen");
  assert.equal(
    context.window.CapybaraUI.createExploitReferenceNote(["http://example.org/poc"]),
    null
  );
});

test("classifies root and privilege escalation as description hints, not confirmed access", () => {
  const { window } = loadModules();
  const rootHints = window.CapybaraNvd.assessImpact(
    "A local attacker can gain root access and escalate privileges."
  );
  const unrelatedHints = window.CapybaraNvd.assessImpact(
    "The vulnerability has a root cause in request handling."
  );

  assert(rootHints.includes("Root-/Admin-Zugriff im Advisory erwähnt"));
  assert(rootHints.includes("Privilege-Eskalation im Advisory erwähnt"));
  assert.deepEqual(Array.from(unrelatedHints), []);
  assert.deepEqual(
    Array.from(window.CapybaraNvd.getAttackHints("CVSS:4.0/AV:N/PR:N/UI:N/VC:H")),
    ["Netzwerk-Vektor", "Keine Privilegien erforderlich", "Keine Nutzerinteraktion erforderlich"]
  );
  assert.deepEqual(
    Array.from(window.CapybaraNvd.getAttackHints("AV:N/AC:L/Au:N/C:P/I:P/A:P")),
    ["Netzwerk-Vektor", "Keine Anmeldung erforderlich"]
  );
});

test("queries OSV by npm package and version and includes CVE aliases", async () => {
  let requestUrl;
  let requestBody;
  const { window } = loadModules(async (url, options) => {
    requestUrl = url;
    requestBody = JSON.parse(options.body);
    return {
      ok: true,
      json: async () => ({
        vulns: [{
          id: "GHSA-example",
          aliases: ["CVE-2025-12345"],
          summary: "Example package issue",
          published: "2025-01-01T00:00:00Z",
          database_specific: { severity: "HIGH" }
        }]
      })
    };
  });
  const findings = await window.CapybaraOsv.lookupPackage({
    name: "JavaScript: Lodash",
    version: "4.17.20",
    osvPackage: { name: "lodash", ecosystem: "npm" }
  });

  assert.equal(requestUrl, "https://api.osv.dev/v1/query");
  assert.deepEqual(requestBody, {
    package: { name: "lodash", ecosystem: "npm" },
    version: "4.17.20"
  });
  assert.equal(findings[0].id, "CVE-2025-12345");
  assert.equal(findings[0].sourceUrl, "https://osv.dev/vulnerability/GHSA-example");
  assert.equal(findings[0].severity, "HIGH");
  assert.equal(findings[0].potentiallyAffected, true);
});

test("does not query OSV for incomplete versions and reports HTTP errors", async () => {
  const { window } = loadModules(async () => ({
    ok: false,
    status: 503
  }));
  const component = {
    version: "4.17",
    osvPackage: { name: "lodash", ecosystem: "npm" }
  };
  assert.equal((await window.CapybaraOsv.lookupPackage(component)).length, 0);

  await assert.rejects(
    window.CapybaraOsv.lookupPackage({ ...component, version: "4.17.20" }),
    /OSV antwortet mit HTTP 503/
  );
});

test("reports passive CORS policy inconsistencies", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "access-control-allow-origin": ["*"],
    "access-control-allow-credentials": ["true"]
  }, { count: 0 }, true);

  assert(findings.some((finding) => finding.title === "CORS-Header-Kombination prüfen"));
});

test("flags incomplete CSP directives and invalid cookie prefixes", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "content-security-policy": ["default-src 'self'; script-src 'self'"]
  }, {
    count: 2,
    missingSecure: 0,
    missingHttpOnly: 0,
    missingSameSite: 0,
    invalidHostPrefix: 1,
    invalidSecurePrefix: 1
  }, true);

  assert(findings.some((finding) => finding.title === "CSP beschränkt object-src nicht auf none"));
  assert(findings.some((finding) => finding.title === "CSP ohne base-uri"));
  assert(findings.some((finding) => finding.title === "Ungültige __Host-Cookie-Attribute"));
  assert(findings.some((finding) => finding.title === "Ungültige __Secure-Cookie-Attribute"));
});

test("audits CSP script exceptions, broad sources, and duplicate directives", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "content-security-policy": [
      "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-r4nd0m' https:; script-src 'none'"
    ]
  }, { count: 0 }, true);

  const scriptExceptions = findings.find((finding) =>
    finding.title === "CSP erlaubt unsichere Skript-Ausnahmen"
  );
  assert.equal(scriptExceptions, undefined);
  assert(findings.some((finding) =>
    finding.title === "CSP-Skriptquellen sind weit gefasst"
  ));
  const duplicate = findings.find((finding) =>
    finding.title === "CSP enthält doppelte Direktiven"
  );
  assert.deepEqual(JSON.parse(JSON.stringify(duplicate.technicalEvidence)), {
    duplicateDirectives: ["script-src"]
  });

  const unsafe = window.CapybaraPosture.assessResponse({
    "content-security-policy": ["default-src 'self'; script-src 'unsafe-eval'"]
  }, { count: 0 }, true);
  assert(unsafe.some((finding) =>
    finding.title === "CSP erlaubt unsichere Skript-Ausnahmen"
  ));
});

test("validates HSTS semantics and preload prerequisites", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "strict-transport-security": [
      "max-age=60; preload; max-age=31536000"
    ]
  }, { count: 0 }, true);

  assert(findings.some((finding) =>
    finding.title === "HSTS enthält doppelte Direktiven"
  ));
  assert(findings.some((finding) =>
    finding.title === "HSTS max-age ist kürzer als sechs Monate"
  ));
  assert(findings.some((finding) =>
    finding.title === "HSTS-Preload-Deklaration erfüllt nicht die üblichen Voraussetzungen"
  ));

  const invalid = window.CapybaraPosture.assessResponse({
    "strict-transport-security": ["max-age=abc"]
  }, { count: 0 }, true);
  assert(invalid.some((finding) =>
    finding.title === "HSTS max-age fehlt oder ist ungültig"
  ));
});

test("checks effective Referrer-Policy and unrestricted sensitive Permissions-Policy", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "referrer-policy": ["unsafe-url, strict-origin-when-cross-origin"],
    "permissions-policy": ["camera=*, geolocation=(self), microphone=(*)"]
  }, { count: 0 }, true);

  assert.equal(findings.some((finding) =>
    finding.title === "Referrer-Policy gibt umfangreiche URL-Informationen frei"
  ), false);
  const permissions = findings.find((finding) =>
    finding.title === "Permissions-Policy gibt sensible Funktionen global frei"
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(permissions.technicalEvidence.unrestrictedFeatures)),
    ["camera", "microphone"]
  );

  const weakReferrer = window.CapybaraPosture.assessResponse({
    "referrer-policy": ["strict-origin-when-cross-origin, unsafe-url"],
    "permissions-policy": ["camera=()"]
  }, { count: 0 }, true);
  assert(weakReferrer.some((finding) =>
    finding.title === "Referrer-Policy gibt umfangreiche URL-Informationen frei"
  ));
});

test("paginates NVD results beyond the first page", async () => {
  const urls = [];
  const cve = (prefix, index) => ({
    cve: {
      id: `CVE-2026-${prefix}${String(index).padStart(4, "0")}`,
      vulnStatus: "Analyzed",
      published: "2026-01-01T00:00:00.000",
      descriptions: [{ lang: "en", value: "Sample issue" }],
      metrics: {}
    }
  });
  const { window } = loadModules(async (url) => {
    urls.push(String(url));
    const startIndex = Number(new URL(url).searchParams.get("startIndex"));
    const vulnerabilities = startIndex === 0
      ? Array.from({ length: 100 }, (_, i) => cve("1", i))
      : Array.from({ length: 5 }, (_, i) => cve("2", i));
    return { ok: true, json: async () => ({ totalResults: 105, vulnerabilities }) };
  });
  const result = await window.CapybaraNvd.fetchProductCves(
    "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
    { pageDelay: 0 }
  );
  assert.equal(urls.length, 2);
  assert.match(urls[1], /startIndex=100/);
  assert.equal(result.totalResults, 105);
  assert.equal(result.findings.length, 105);
  assert.equal(result.truncated, false);
});

test("stops NVD pagination at the five-page cap and marks the result truncated", async () => {
  const requests = [];
  const cve = (index) => ({
    cve: {
      id: `CVE-2026-${String(index).padStart(6, "0")}`,
      vulnStatus: "Analyzed",
      published: "2026-01-01T00:00:00.000",
      descriptions: [{ lang: "en", value: "Sample issue" }],
      metrics: {}
    }
  });
  const { window } = loadModules(async (url) => {
    requests.push(String(url));
    const offset = Number(new URL(url).searchParams.get("startIndex"));
    return {
      ok: true,
      json: async () => ({
        totalResults: 1000,
        vulnerabilities: Array.from({ length: 100 }, (_, i) => cve(offset + i))
      })
    };
  });
  const result = await window.CapybaraNvd.fetchProductCves(
    "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
    { pageDelay: 0 }
  );
  assert.equal(requests.length, 5);
  assert.equal(result.findings.length, 500);
  assert.equal(result.totalResults, 1000);
  assert.equal(result.truncated, true);
});

test("newly mapped server signatures produce valid NVD CPEs", () => {
  const context = loadModules();
  vm.runInContext(
    fs.readFileSync(path.join(__dirname, "..", "src/popup/scripts/cpe-matching.js"), "utf8"),
    context
  );
  const window = context.window;
  const products = window.CapybaraDetection.inspectResponseHeaders({
    server: ["openresty/1.21.4.1", "litespeed/7.0", "varnish/7.1.0"],
    "x-envoy": ["envoy/v1.30.0"],
    via: ["traefik/2.10.5"],
    "x-server": ["gunicorn/21.2.0", "uwsgi/2.0.24", "Jetty(9.4.54)"]
  });
  const matcher = window.CapybaraCpeMatcher;
  for (const name of [
    "OpenResty", "LiteSpeed", "Varnish", "Envoy",
    "Traefik", "Gunicorn", "uWSGI", "Eclipse Jetty"
  ]) {
    const product = products.products.find((entry) => entry.name === name);
    const assessment = matcher.assess({ version: product.version, cpe: product.cpe });
    assert.equal(assessment.valid, true, `${name}: ${assessment.reasons.join(" ")}`);
  }
});

test("respects the maxPages option for versionless wildcard queries", async () => {
  const requests = [];
  const { window } = loadModules(async (url) => {
    requests.push(String(url));
    const offset = Number(new URL(url).searchParams.get("startIndex"));
    return {
      ok: true,
      json: async () => ({
        totalResults: 500,
        vulnerabilities: Array.from({ length: 100 }, (_, i) => ({
          cve: {
            id: `CVE-2026-${String(offset + i).padStart(6, "0")}`,
            vulnStatus: "Analyzed",
            published: "2026-01-01T00:00:00.000",
            descriptions: [{ lang: "en", value: "Sample issue" }],
            metrics: {}
          }
        }))
      })
    };
  });
  const result = await window.CapybaraNvd.fetchProductCves(
    "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
    { maxPages: 1, pageDelay: 0 }
  );
  assert.equal(requests.length, 1);
  assert.equal(result.findings.length, 100);
  assert.equal(result.totalResults, 500);
  assert.equal(result.truncated, true);
});

test("summarizes password-form safeguards without reading values or submitting forms", async () => {
  const context = loadModules();
  const password = { type: "password", autocomplete: "current-password", value: "never-read" };
  const csrf = { name: "csrf_token", value: "csrf-value-never-read" };
  const form = {
    action: "https://site.example.test/login",
    method: "post",
    querySelector: (selector) => selector === 'input[type="password"]' ? password : null,
    querySelectorAll: (selector) => {
      if (selector === 'input[type="password"]') return [password];
      if (selector === 'input[type="hidden"]') return [csrf];
      return [];
    }
  };
  const document = {
    querySelector: () => null,
    querySelectorAll: () => [],
    forms: [form],
    documentElement: { outerHTML: "" }
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          location: {
            href: "https://site.example.test/",
            origin: "https://site.example.test",
            protocol: "https:"
          }
        })
      }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const finding = result.security.find((entry) =>
    entry.title === "Passiver Loginformular-Audit"
  );
  assert(finding);
  assert.equal(finding.technicalEvidence.passwordFormCount, 1);
  assert.equal(finding.technicalEvidence.postFormCount, 1);
  assert.equal(finding.technicalEvidence.httpsActionCount, 1);
  assert.equal(finding.technicalEvidence.passwordAutocompleteCount, 1);
  assert.equal(finding.technicalEvidence.csrfNameHintCount, 1);
  assert.equal(finding.technicalEvidence.formsSubmitted, false);
  assert.equal(finding.technicalEvidence.fieldValuesRead, false);
  assert(!JSON.stringify(result).includes("never-read"));
  assert(!JSON.stringify(result).includes("csrf-value-never-read"));
});

test("versionless products carry a wildcard CPE for the NVD fallback", () => {
  const { window } = loadModules();
  const products = window.CapybaraDetection.inspectResponseHeaders({
    "x-powered-by": ["ASP.NET"],
    "x-backend": ["confluence"]
  }).products;
  const aspNet = products.find((product) => product.name === "Microsoft ASP.NET");
  const confluence = products.find((product) => product.name === "Atlassian Confluence");
  assert.equal(aspNet.version, null);
  assert.equal(aspNet.wildcardCpe, "cpe:2.3:a:microsoft:asp.net:*:*:*:*:*:*:*");
  assert.equal(confluence.wildcardCpe, "cpe:2.3:a:atlassian:confluence:*:*:*:*:*:*:*");
});

test("scans the rendered DOM for exposed secrets without transmitting values", async () => {
  const context = loadModules();
  const document = {
    querySelector: () => null,
    querySelectorAll: () => [],
    forms: [],
    documentElement: {
      outerHTML: `<p>key AKIAIOSFODNN7EXAMPLE here</p><span>xoxb-123456789012-abcdefghij</span>`
    }
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          location: { href: "https://site.example.test/", origin: "https://site.example.test", protocol: "https:" }
        })
      }]
    }
  };
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const secretFindings = result.security.filter((finding) =>
    finding.title.startsWith("Offengelegtes Geheimnis")
  );
  assert.equal(secretFindings.length, 2);
  const aws = secretFindings.find((finding) => finding.title.includes("AWS"));
  assert.equal(aws.level, "warning");
  assert.deepEqual(Array.from(aws.technicalEvidence.maskedPreviews), ["AKIA… (Länge 20)"]);
  const serialized = JSON.stringify(result);
  assert(!serialized.includes("AKIAIOSFODNN7EXAMPLE"));
  assert(!serialized.includes("xoxb-123456789012-abcdefghij"));
});

test("maps same-origin API and admin route hints without query data or requests", async () => {
  const context = loadModules();
  const document = {
    querySelector: () => null,
    querySelectorAll: (selector) => {
      if (selector === "script[src], link[href]") return [
        { src: "https://site.example.test/swagger/openapi.json?key=private" }
      ];
      if (selector === "a[href]") return [
        { href: "https://site.example.test/api/v2/users/782?access_token=private#profile" },
        { href: "https://site.example.test/admin/tim" },
        { href: "https://external.example.test/admin" }
      ];
      return [];
    },
    forms: [{
      action: "https://site.example.test/auth/login?email=private",
      querySelector: () => null,
      querySelectorAll: () => []
    }],
    documentElement: { outerHTML: "" }
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          fetch: () => assert.fail("Passive route discovery must not send requests"),
          location: {
            href: "https://site.example.test/",
            origin: "https://site.example.test",
            protocol: "https:"
          }
        })
      }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const finding = result.security.find((entry) =>
    entry.title === "API- und Verwaltungsrouten im Seiten-DOM erkannt"
  );
  assert(finding);
  assert.deepEqual(Array.from(finding.technicalEvidence.paths), [
    "/admin/:segment",
    "/api/v2/users/:segment",
    "/auth/login",
    "/swagger/:segment"
  ]);
  const serialized = JSON.stringify(finding);
  assert(!serialized.includes("private"));
  assert(!serialized.includes("tim"));
  assert(!serialized.includes("external.example.test"));
  assert.equal(finding.technicalEvidence.activeRequests, false);
});

test("triages JWT metadata locally without exporting token or claim values", async () => {
  const context = loadModules();
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const token = [
    encode({ alg: "none", typ: "JWT" }),
    encode({ sub: "private-user", exp: 1 }),
    ""
  ].join(".");
  const missingExpiryToken = [
    encode({ alg: "HS256", typ: "JWT" }),
    encode({ sub: "private-user", scope: "read" }),
    "othersignature"
  ].join(".");
  const document = {
    querySelector: () => null,
    querySelectorAll: () => [],
    forms: [],
    documentElement: { outerHTML: `<span>${token} ${missingExpiryToken}</span>` }
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          atob: (value) => Buffer.from(value, "base64").toString("binary"),
          TextDecoder,
          location: {
            href: "https://site.example.test/",
            origin: "https://site.example.test",
            protocol: "https:"
          }
        })
      }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const finding = result.security.find((entry) =>
    entry.title === "JWT-Metadaten mit Prüfansätzen erkannt"
  );
  assert(finding);
  assert.equal(finding.technicalEvidence.unsignedJwtCount, 1);
  assert.equal(finding.technicalEvidence.expiredExpiryCount, 1);
  assert.equal(finding.technicalEvidence.missingExpiryCount, 1);
  assert.equal(finding.technicalEvidence.analyzedTokenCount, 2);
  assert.equal(finding.technicalEvidence.signatureVerified, false);
  const serialized = JSON.stringify(result);
  assert(!serialized.includes(token));
  assert(!serialized.includes("private-user"));
});

test("does not flag signed JWT metadata with a future expiry", async () => {
  const context = loadModules();
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const token = [
    encode({ alg: "HS256", typ: "JWT" }),
    encode({ sub: "private-user", exp: Math.floor(Date.now() / 1000) + 3600 }),
    "signaturebytes"
  ].join(".");
  const document = {
    querySelector: () => null,
    querySelectorAll: () => [],
    forms: [],
    documentElement: { outerHTML: token }
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          atob: (value) => Buffer.from(value, "base64").toString("binary"),
          TextDecoder,
          location: {
            href: "https://site.example.test/",
            origin: "https://site.example.test",
            protocol: "https:"
          }
        })
      }]
    }
  };

  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  assert(!result.security.some((entry) =>
    entry.title === "JWT-Metadaten mit Prüfansätzen erkannt"
  ));
});

test("detects Drupal version from the generator meta element", async () => {
  const context = loadModules();
  const document = {
    querySelector: (selector) => selector.includes("generator")
      ? { content: "Drupal 10.3.1 https://www.drupal.org" }
      : null,
    querySelectorAll: () => [],
    forms: [],
    documentElement: { outerHTML: "" }
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          location: { href: "https://site.example.test/", origin: "https://site.example.test", protocol: "https:" }
        })
      }]
    }
  };
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const drupal = result.components.find((component) => component.name === "Drupal");
  assert.equal(drupal.version, "10.3.1");
  assert.equal(drupal.cpe, "cpe:2.3:a:drupal:drupal:10.3.1:*:*:*:*:*:*:*");
});

test("flags passive client-side anti-patterns without reading stored values", async () => {
  const context = loadModules();
  const document = {
    querySelector: () => null,
    querySelectorAll: (selector) => {
      if (selector === "script[src], link[href]") return [
        { src: "https://site.example.test/assets/react.development.js" },
        { href: "https://site.example.test/assets/app.js.map" }
      ];
      if (selector === "script:not([src])") return [
        { textContent: "window.parent.postMessage({token: 'x'}, '*')", nonce: "" },
        { textContent: "console.log('ok')", nonce: "abc" },
        {
          textContent: "const input = new URLSearchParams(location.search).get('q'); output.innerHTML = input;",
          nonce: ""
        },
        {
          textContent: "window.addEventListener('message', (event) => { output.innerHTML = event.data; });",
          nonce: ""
        },
        {
          textContent: "window.addEventListener('message', (event) => { if (event.origin !== 'https://trusted.example') return; output.textContent = event.data; });",
          nonce: ""
        }
      ];
      return [];
    },
    forms: [],
    documentElement: { outerHTML: "<script>//# sourceMappingURL=app.js.map</script>" }
  };
  const storage = { authToken: "value-never-read", theme: "dark" };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          location: { href: "https://site.example.test/", origin: "https://site.example.test", protocol: "https:" },
          localStorage: storage,
          sessionStorage: {}
        })
      }]
    }
  };
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("postMessage mit Wildcard-Ziel erkannt"));
  assert(titles.includes("Möglicher DOM-XSS-Datenfluss im Inline-Skript"));
  assert(titles.includes("postMessage-Handler ohne erkennbaren event.origin-Zugriff"));
  assert(titles.includes("Inline-Skripte ohne Nonce"));
  assert(titles.includes("Sensible Schlüsselnamen im clientseitigen Speicher"));
  assert(titles.includes("Entwicklungs-/Debug-Build erkannt"));
  assert(titles.includes("Source-Map-Hinweis im Seitenquelltext"));
  const storageFinding = result.security.find((finding) =>
    finding.title.includes("clientseitigen Speicher")
  );
  assert.deepEqual(Array.from(storageFinding.technicalEvidence.keyNames), ["localStorage: authToken"]);
  const domXssFinding = result.security.find((finding) =>
    finding.title === "Möglicher DOM-XSS-Datenfluss im Inline-Skript"
  );
  assert.deepEqual(Array.from(domXssFinding.technicalEvidence.sourceIndicators), [
    "URL-Daten",
    "Message-Daten"
  ]);
  assert.deepEqual(Array.from(domXssFinding.technicalEvidence.sinkIndicators), [
    "innerHTML/outerHTML"
  ]);
  const messageFinding = result.security.find((finding) =>
    finding.title === "postMessage-Handler ohne erkennbaren event.origin-Zugriff"
  );
  assert.equal(messageFinding.technicalEvidence.inlineScriptCount, 1);
  assert(!JSON.stringify(result).includes("value-never-read"));
});

test("lists sensitive IndexedDB names without reading database contents", async () => {
  const context = loadModules();
  const document = {
    querySelector: () => null,
    querySelectorAll: () => [],
    forms: [],
    documentElement: { outerHTML: "" }
  };
  context.browser = {
    scripting: {
      executeScript: async ({ func }) => [{
        result: await vm.runInNewContext(`(${func.toString()})()`, {
          document,
          URL,
          setTimeout,
          location: { href: "https://site.example.test/", origin: "https://site.example.test", protocol: "https:" },
          indexedDB: {
            databases: async () => [
              { name: "auth-tokens" },
              { name: "user-preferences" },
              { name: "jwt-cache" }
            ]
          }
        })
      }]
    }
  };
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const finding = result.security.find((entry) =>
    entry.title === "Sensible IndexedDB-Datenbanknamen"
  );
  assert(finding);
  assert.deepEqual(Array.from(finding.technicalEvidence.databaseNames), ["auth-tokens", "jwt-cache"]);
});
