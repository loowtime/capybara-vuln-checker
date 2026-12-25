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
    /page analysis API/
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
    item.title === "File or path inputs found for manual review"
  );

  assert(finding);
  assert.match(finding.detail, /does not prove path traversal/);
  assert.match(finding.detail, /No test values were sent/);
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
    finding.title === "Third-party resources detected"
  );
  assert.match(thirdParty.detail, /3 external origin/);
  assert.match(thirdParty.detail, /1 script\(s\), 1 stylesheet\(s\), and 1 frame\(s\)/);
  assert.doesNotMatch(thirdParty.detail, /example\.test/);
  assert(result.security.some((finding) =>
    finding.title === "External scripts or stylesheets without SRI"
  ));
  assert(result.security.some((finding) =>
    finding.title === "External frames without sandbox"
  ));
  assert(result.security.some((finding) =>
    finding.title === "Forms with a cross-origin destination"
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
    item.title === "Sensitive form data uses an insecure transport"
  );
  assert(finding);
  assert.match(finding.detail, /1 use GET and 1 submit to HTTP/);
  assert.match(finding.detail, /No field values were read and no requests were sent/);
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

test("evaluates NVD version criteria against the detected version", () => {
  const { window } = loadModules();
  const configurations = [{
    nodes: [{
      operator: "OR",
      negativate: false,
      cpeMatch: [
        {
          vulnerable: true,
          criteria: "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
          versionEndExcluding: "2.5.0"
        },
        {
          vulnerable: false,
          criteria: "cpe:2.3:a:vendor:product:2.5.0:*:*:*:*:*:*:*"
        }
      ]
    }]
  }];

  const inRange = window.CapybaraNvd.evaluateVersionCriteria
    (
      configurations,
      "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
      "2.4.1"
    );
  assert.equal(inRange.state, "in-range");
  assert.equal(inRange.matchedCriteria.length, 1);

  const outOfRange = window.CapybaraNvd.evaluateVersionCriteria(
    configurations,
    "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
    "2.5.0"
  );
  assert.equal(outOfRange.state, "out-of-range");

  const unbounded = window.CapybaraNvd.evaluateVersionCriteria(
    [{
      nodes: [{
        operator: "OR",
        cpeMatch: [
          { vulnerable: true, criteria: "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*" }
        ]
      }]
    }],
    "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
    "9.9.9"
  );
  assert.equal(unbounded.state, "in-range");

  const noVersion = window.CapybaraNvd.evaluateVersionCriteria(
    configurations,
    "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
    null
  );
  assert.equal(noVersion.state, "unknown");
});

test("classifies NVD findings by version criteria and stores per-product counts", async () => {
  const { window } = loadModules(async () => ({
    ok: true,
    json: async () => ({
      totalResults: 2,
      vulnerabilities: ["CVE-TEST-IN-RANGE", "CVE-TEST-OUT-OF-RANGE"].map((id) => ({
        cve: {
          id,
          vulnStatus: "Analyzed",
          published: "2026-01-01T00:00:00.000",
          descriptions: [{ lang: "en", value: "Sample issue" }],
          configurations: [{
            nodes: [{
              operator: "OR",
              cpeMatch: [{
                vulnerable: true,
                criteria: "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                ...(id === "CVE-TEST-IN-RANGE"
                  ? { versionEndExcluding: "2.5.0" }
                  : { versionStartIncluding: "2.5.0" })
              }]
            }]
          }],
          references: []
        }
      }))
    })
  }));

  const result = await window.CapybaraNvd.fetchProductCves(
    "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
    { detectedVersion: "2.4.1" }
  );

  assert.equal(result.versionMatchCounts.inRange, 1);
  assert.equal(result.versionMatchCounts.outOfRange, 1);
  assert.equal(result.versionMatchCounts.unknown, 0);
  const byId = new Map(result.findings.map((finding) => [finding.id, finding]));
  assert.equal(byId.get("CVE-TEST-IN-RANGE").potentiallyAffected, true);
  assert.equal(byId.get("CVE-TEST-IN-RANGE").confidence, "medium");
  assert.equal(byId.get("CVE-TEST-OUT-OF-RANGE").potentiallyAffected, false);
  assert.equal(byId.get("CVE-TEST-OUT-OF-RANGE").confidence, "low");
  assert.match(
    byId.get("CVE-TEST-OUT-OF-RANGE").assessment,
    /outside NVD's version criteria/
  );
});

function redTeamPageContext(overrides = {}) {
  const context = loadModules();
  const document = {
    documentElement: { outerHTML: "" },
    querySelector: () => null,
    querySelectorAll: () => [],
    forms: [],
    ...overrides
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
  return context;
}

test("passively flags red-team hints without requests", async () => {
  const context = loadModules();
  const document = {
    documentElement: {
      outerHTML: [
        'You have an error in your SQL syntax; check the manual',
        '<a href="/graph?redirect=https://other.example/next">x</a>',
        "fetch('/api/graphql', {query})"
      ].join("\n")
    },
    querySelector: () => null,
    querySelectorAll: (selector) =>
      selector === "a[href]"
        ? [
          { href: "/graph?redirect=https://other.example/next" },
          { href: "https://site.example.test/fetch?target=http://internal.example/api" }
        ]
        : [],
    forms: [{ action: "/upload", enctype: "multipart/form-data", querySelector: () => null, querySelectorAll: () => [] }]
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
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Possible SQL error message exposed in rendered source"));
  assert(titles.includes("Open-redirect candidate parameters in rendered URLs"));
  assert(titles.includes("SSRF candidate parameters in rendered URLs"));
  assert(titles.includes("Multipart upload forms detected"));
  assert(titles.includes("GraphQL endpoint referenced in rendered source"));


  assert(result.security.every((finding) =>
    finding.technicalEvidence.activeRequests === false ||
    finding.technicalEvidence.activeRequests === undefined
  ));
});

test("red-team: comments, basic-auth URLs, email exposure", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      "<!-- TODO remove staging password -->",
      "a@x.org b@x.org c@x.org mailto:ops@example.org"
    ].join("\n") },
    querySelectorAll: (selector) => selector === "a[href]"
      ? [{ href: ["https://", "u", ":", "p", "@site.example.test/admin"].join("") }]
      : []
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Internal references in HTML comments"));
  assert(titles.includes("Basic-auth credentials in rendered URLs"));
  assert(titles.includes("Email addresses in rendered source"));
  const basicAuth = result.security.find((f) => f.title === "Basic-auth credentials in rendered URLs");
  assert.equal(basicAuth.technicalEvidence.credentialValuesIncluded, false);
});

test("red-team: private IPs, internal hostnames, backup files, phpinfo", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      "gateway 10.0.0.5",
      "db.internal.corp",
      "report.bak dump.sql",
      "phpinfo.php"
    ].join("\n") }
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Private IP addresses in rendered source"));
  assert(titles.includes("Internal hostnames in rendered source"));
  assert(titles.includes("Backup and development file references in rendered source"));
  assert(titles.includes("phpinfo reference in rendered source"));
});

test("red-team: debug endpoints, deserialization, XXE, duplicate params", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      "/server-status /_profiler",
      "unserialize($_GET['data'])",
      "<!ENTITY xxe",
      ""
    ].join("\n") },
    querySelectorAll: (selector) => selector === "a[href]"
      ? [{ href: "https://site.example.test/x?a=1&a=2" }]
      : []
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Debug endpoint references in rendered source"));
  assert(titles.includes("Deserialization API references in rendered source"));
  assert(titles.includes("XXE or SOAP references in rendered source"));
  assert(titles.includes("Duplicate query parameters in rendered URLs"));
});

test("red-team: business-logic and command-execution parameter names", async () => {
  const context = redTeamPageContext({
    querySelectorAll: (selector) => selector === "a[href]"
      ? [
        { href: "https://site.example.test/order?price=10&qty=2" },
        { href: "https://site.example.test/run?cmd=status" }
      ]
      : []
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Business-logic parameter names in rendered URLs"));
  assert(titles.includes("Command-execution parameter names in rendered URLs"));
  const command = result.security.find((f) => f.title === "Command-execution parameter names in rendered URLs");
  assert.deepEqual(JSON.parse(JSON.stringify(command.technicalEvidence.parameterNames)), ["cmd"]);
});

test("red-team: Slack webhooks, inline handlers, dynamic code, cookie writes", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      "https://hooks.slack.com/services/T000/B000/XYZ",
      "<div onclick='track()'>x</div>",
      "<script>document.cookie='theme=dark';</script>",
      "<script>eval(input);</script>"
    ].join("\n") },
    querySelectorAll: (selector) => selector === "script:not([src])"
      ? [{ textContent: "eval(x);" }]
      : []
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Slack webhook URL exposed in rendered source"));
  assert(titles.includes("Inline event handlers detected in rendered source"));
  assert(titles.includes("Dynamic code execution in inline scripts"));
  assert(titles.includes("JavaScript cookie writes detected"));
});

test("red-team: AngularJS surfaces, redirect sinks, API docs", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      "<div ng-bind-html='raw'></div>",
      "<script>window.location = params['redirect_url'];</script>",
      "swagger-ui",
      ""
    ].join("\n") },
    querySelectorAll: (selector) => selector === "script:not([src])"
      ? [{ textContent: "window.location = params[\x27redirect_url\x27];" }]
      : []
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("AngularJS HTML-injection surface detected"));
  assert(titles.includes("Potential client-side redirect sinks in inline scripts"));
  assert(titles.includes("API documentation UI references in rendered source"));
});

test("red-team: request-smuggling header preconditions", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "content-length": ["42"],
    "transfer-encoding": ["chunked"]
  }, { count: 0 }, true);
  assert(findings.some((f) => f.title === "Conflicting HTTP body delimiting headers"));

  const duplicated = window.CapybaraPosture.assessResponse({
    "content-length": ["42", "50"]
  }, { count: 0 }, true);
  assert(duplicated.some((f) => f.title === "Multiple conflicting Content-Length values"));

  const clean = window.CapybaraPosture.assessResponse({
    "content-length": ["42"]
  }, { count: 0 }, true);
  assert(!clean.some((f) => f.title === "Conflicting HTTP body delimiting headers"));
  assert(!clean.some((f) => f.title === "Multiple conflicting Content-Length values"));
});

test("red-team: TRACE, WebDAV, and verbose banner checks", () => {
  const { window } = loadModules();
  const trace = window.CapybaraPosture.assessResponse({
    allow: ["GET, POST, TRACE"]
  }, { count: 0 }, true);
  assert(trace.some((f) => f.title === "TRACE method advertised in Allow header"));

  const webdav = window.CapybaraPosture.assessResponse({
    allow: ["GET, PROPFIND, MKCOL, DELETE"]
  }, { count: 0 }, true);
  assert(webdav.some((f) => f.title === "WebDAV methods advertised in Allow header"));
  assert(!webdav.some((f) => f.title === "TRACE method advertised in Allow header"));

  const banner = window.CapybaraPosture.assessResponse({
    server: ["Apache/2.4.65 (Unix) mod_ssl/2.4.65 OpenSSL/3.0.13"]
  }, { count: 0 }, true);
  assert(banner.some((f) => f.title === "Verbose server banner with module list"));
  assert(banner.some((f) => f.title === "Detailed server banner exposed"));
});

test("red-team: admin-ajax, cloud storage, template output", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      "/wp-admin/admin-ajax.php",
      "https://s3.amazonaws.com/data/report.pdf",
      "{{ userInput }}"
    ].join("\n") }
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("WordPress admin-ajax endpoint references in rendered source"));
  assert(titles.includes("Cloud storage endpoint references in rendered source"));
  assert(titles.includes("Client-side template delimiter output in rendered source"));
  assert(result.security.every((finding) =>
    finding.technicalEvidence.activeRequests === false ||
    finding.technicalEvidence.activeRequests === undefined
  ));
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
    "Network vector",
    "No privileges required",
    "No user interaction required"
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
    ["https://", "u", ":", "p", "@example.org/credentials"].join(""),
    "javascript:alert(1)"
  ]);
  const link = note.children.find((child) => child?.tagName === "a");
  assert.equal(link.href, "https://example.org/poc");
  assert.equal(link.target, "_blank");
  assert.equal(link.rel, "noopener noreferrer");
  assert.equal(link["aria-label"], "Open exploit reference at example.org");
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

  assert(rootHints.includes("Root or admin access mentioned in advisory"));
  assert(rootHints.includes("Privilege escalation mentioned in advisory"));
  assert.deepEqual(Array.from(unrelatedHints), []);
  assert.deepEqual(
    Array.from(window.CapybaraNvd.getAttackHints("CVSS:4.0/AV:N/PR:N/UI:N/VC:H")),
    ["Network vector", "No privileges required", "No user interaction required"]
  );
  assert.deepEqual(
    Array.from(window.CapybaraNvd.getAttackHints("AV:N/AC:L/Au:N/C:P/I:P/A:P")),
    ["Network vector", "No authentication required"]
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
    /OSV returned HTTP 503/
  );
});

test("reports passive CORS policy inconsistencies", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "access-control-allow-origin": ["*"],
    "access-control-allow-credentials": ["true"]
  }, { count: 0 }, true);

  assert(findings.some((finding) => finding.title === "Review the CORS header combination"));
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

  assert(findings.some((finding) => finding.title === "CSP does not restrict object-src to none"));
  assert(findings.some((finding) => finding.title === "CSP has no base-uri"));
  assert(findings.some((finding) => finding.title === "Invalid __Host- cookie attributes"));
  assert(findings.some((finding) => finding.title === "Invalid __Secure- cookie attributes"));
});

test("audits CSP script exceptions, broad sources, and duplicate directives", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "content-security-policy": [
      "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-r4nd0m' https:; script-src 'none'"
    ]
  }, { count: 0 }, true);

  const scriptExceptions = findings.find((finding) =>
    finding.title === "CSP allows unsafe script exceptions"
  );
  assert.equal(scriptExceptions, undefined);
  assert(findings.some((finding) =>
    finding.title === "CSP script sources are broad"
  ));
  const duplicate = findings.find((finding) =>
    finding.title === "CSP contains duplicate directives"
  );
  assert.deepEqual(JSON.parse(JSON.stringify(duplicate.technicalEvidence)), {
    duplicateDirectives: ["script-src"]
  });

  const unsafe = window.CapybaraPosture.assessResponse({
    "content-security-policy": ["default-src 'self'; script-src 'unsafe-eval'"]
  }, { count: 0 }, true);
  assert(unsafe.some((finding) =>
    finding.title === "CSP allows unsafe script exceptions"
  ));
});

test("identifies WAF and edge proxies from response headers", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    server: ["cloudflare"],
    "cf-ray": ["8a1b..."],
    "x-sucuri-id": ["1234"]
  }, { count: 0 }, true);

  const waf = findings.find((finding) => finding.title === "WAF or edge proxy identified");
  assert(waf);
  assert.deepEqual(JSON.parse(JSON.stringify(waf.technicalEvidence.detected)),
    ["Cloudflare", "Sucuri Cloudproxy"]);
  assert.equal(waf.confidence, "low");

  const none = window.CapybaraPosture.assessResponse({ "content-type": ["text/html"] }, { count: 0 }, true);
  assert(!none.some((finding) => finding.title === "WAF or edge proxy identified"));
});

test("validates HSTS semantics and preload prerequisites", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "strict-transport-security": [
      "max-age=60; preload; max-age=31536000"
    ]
  }, { count: 0 }, true);

  assert(findings.some((finding) =>
    finding.title === "HSTS contains duplicate directives"
  ));
  assert(findings.some((finding) =>
    finding.title === "HSTS max-age is shorter than six months"
  ));
  assert(findings.some((finding) =>
    finding.title === "HSTS preload declaration does not meet common requirements"
  ));

  const invalid = window.CapybaraPosture.assessResponse({
    "strict-transport-security": ["max-age=abc"]
  }, { count: 0 }, true);
  assert(invalid.some((finding) =>
    finding.title === "HSTS max-age is missing or invalid"
  ));
});

test("checks effective Referrer-Policy and unrestricted sensitive Permissions-Policy", () => {
  const { window } = loadModules();
  const findings = window.CapybaraPosture.assessResponse({
    "referrer-policy": ["unsafe-url, strict-origin-when-cross-origin"],
    "permissions-policy": ["camera=*, geolocation=(self), microphone=(*)"]
  }, { count: 0 }, true);

  assert.equal(findings.some((finding) =>
    finding.title === "Referrer-Policy exposes extensive URL information"
  ), false);
  const permissions = findings.find((finding) =>
    finding.title === "Permissions-Policy globally allows sensitive features"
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
    finding.title === "Referrer-Policy exposes extensive URL information"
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
    entry.title === "Passive login form audit"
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
    finding.title.startsWith("Exposed secret:")
  );
  assert.equal(secretFindings.length, 2);
  const aws = secretFindings.find((finding) => finding.title.includes("AWS"));
  assert.equal(aws.level, "warning");
  assert.deepEqual(Array.from(aws.technicalEvidence.maskedPreviews), ["AKIA… (length 20)"]);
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
    entry.title === "API and administration routes found in the page DOM"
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

test("flags sensitive query parameter names without retaining values or sending requests", async () => {
  const context = loadModules();
  const document = {
    querySelector: () => null,
    querySelectorAll: (selector) => {
      if (selector === "script[src], link[href]") return [
        { src: "https://site.example.test/app.js?access_token=secret-token-value" }
      ];
      if (selector === "a[href]") return [
        { href: "https://site.example.test/callback?session_id=session-value&sort=recent" },
        { href: "https://external.example.test/track?email=private-email-value" },
        { href: "https://site.example.test/search?page=2&sort=name" }
      ];
      return [];
    },
    forms: [{
      action: "https://site.example.test/verify?otp=private-code-value",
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
          fetch: () => assert.fail("Passive query analysis must not send requests"),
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
    entry.title === "Sensitive-looking query parameters in rendered URLs"
  );
  assert(finding);
  assert.deepEqual(JSON.parse(JSON.stringify(finding.technicalEvidence.categoryCounts)), {
    credential: 1,
    session: 1,
    "personal-data": 1,
    "verification-code": 1
  });
  assert.equal(finding.technicalEvidence.urlReferenceCount, 4);
  assert.equal(finding.technicalEvidence.sameOriginReferences, 3);
  assert.equal(finding.technicalEvidence.crossOriginReferences, 1);
  assert.deepEqual(Array.from(finding.technicalEvidence.sourceKinds), ["Form", "Link", "Resource"]);
  const serialized = JSON.stringify(finding);
  assert(!serialized.includes("secret-token-value"));
  assert(!serialized.includes("session-value"));
  assert(!serialized.includes("private-email-value"));
  assert(!serialized.includes("private-code-value"));
  assert(!serialized.includes("external.example.test"));
  assert.equal(finding.technicalEvidence.queryValuesIncluded, false);
  assert.equal(finding.technicalEvidence.fullUrlsIncluded, false);
  assert.equal(finding.technicalEvidence.activeRequests, false);
});

test("ignores routine query parameter names during sensitive URL analysis", async () => {
  const context = loadModules();
  const document = {
    querySelector: () => null,
    querySelectorAll: (selector) => selector === "a[href]"
      ? [{ href: "https://site.example.test/search?page=2&sort=name&view=compact" }]
      : [],
    forms: [],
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
  assert.equal(
    result.security.some((entry) =>
      entry.title === "Sensitive-looking query parameters in rendered URLs"
    ),
    false
  );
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
    entry.title === "JWT metadata with review indicators detected"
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
    entry.title === "JWT metadata with review indicators detected"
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
  assert(titles.includes("postMessage with a wildcard target detected"));
  assert(titles.includes("Potential DOM XSS data flow in an inline script"));
  assert(titles.includes("postMessage handler with no detected event.origin check"));
  assert(titles.includes("Inline scripts without a nonce"));
  assert(titles.includes("Sensitive key names in client-side storage"));
  assert(titles.includes("Development or debug build detected"));
  assert(titles.includes("Source map reference in page source"));
  const storageFinding = result.security.find((finding) =>
    finding.title.includes("client-side storage")
  );
  assert.deepEqual(Array.from(storageFinding.technicalEvidence.keyNames), ["localStorage: authToken"]);
  const domXssFinding = result.security.find((finding) =>
    finding.title === "Potential DOM XSS data flow in an inline script"
  );
  assert.deepEqual(Array.from(domXssFinding.technicalEvidence.sourceIndicators), [
    "URL data",
    "message data"
  ]);
  assert.deepEqual(Array.from(domXssFinding.technicalEvidence.sinkIndicators), [
    "innerHTML/outerHTML"
  ]);
  const messageFinding = result.security.find((finding) =>
    finding.title === "postMessage handler with no detected event.origin check"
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
    entry.title === "Sensitive IndexedDB database names"
  );
  assert(finding);
  assert.deepEqual(Array.from(finding.technicalEvidence.databaseNames), ["auth-tokens", "jwt-cache"]);
});

test("red-team: OAuth params, OIDC refs, and JS-readable JWT cookies", async () => {
  // Synthetic fixtures only: the token is assembled at runtime from a known
  // {"alg":"HS256"} / {"sub":"1"} sample and is not a real credential.
  const jwtSample = [
    Buffer.from('{"alg":"HS256","typ":"JWT"}').toString("base64url"),
    Buffer.from('{"sub":"1"}').toString("base64url"),
    Buffer.alloc(24).toString("base64url")
  ].join(".");
  const context = redTeamPageContext({
    documentElement: { outerHTML: "https://site.example.test/.well-known/openid-configuration" },
    querySelectorAll: (selector) => /a\[href\]/.test(selector) ? [
      { href: ["https://auth.example.test/authorize?client_id=app123&redirect_uri=https%3A%2F%2Fsite.example.test%2Fcb", "response_type=code&state=xyz&code_challenge=abc"].join("&") }
    ] : [],
    cookie: ["sid=" + jwtSample, "theme=dark"].join("; ")
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("OAuth/OIDC flow parameters in rendered URLs"));
  assert(titles.includes("OIDC discovery endpoint references in rendered source"));
  const jwtCookie = result.security.find((f) => f.title === "JWT-shaped session cookie readable by JavaScript");
  assert(jwtCookie);
  assert.deepEqual(Array.from(jwtCookie.technicalEvidence.cookieNames), ["sid"]);
  assert(!jwtCookie.detail.includes("eyJ"));
  assert(result.security.every((finding) =>
    (finding.technicalEvidence ?? {}).activeRequests !== true
  ));
});

test("red-team: CI pipelines, lockfiles, and mail-provider keys in rendered source", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      ".github/workflows/deploy.yml",
      "package-lock.json and yarn.lock",
      ["AC", "a".repeat(32)].join(""),
      ["key-", "b".repeat(32)].join(""),
      ["re_", "c".repeat(28)].join("")
    ].join("\n") }
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("CI pipeline configuration references in rendered source"));
  assert(titles.includes("Dependency lockfile references in rendered source"));
  const labels = result.security.filter((f) => f.title.startsWith("Exposed secret:"))
    .map((f) => f.title.replace("Exposed secret: ", ""));
  assert(labels.includes("Twilio account SID"));
  assert(labels.includes("Mailgun API key"));
  assert(labels.includes("Resend API key"));
  assert(result.security.every((finding) =>
    (finding.technicalEvidence ?? {}).activeRequests !== true
  ));
});

test("red-team: container traces, metadata service, and actuator refs", async () => {
  const context = redTeamPageContext({
    documentElement: { outerHTML: [
      "/var/run/docker.sock",
      "api.internal.svc.cluster.local",
      "http://169.254.169.254/latest/meta-data/",
      "https://site.example.test/actuator/heapdump"
    ].join("\n") }
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Container platform traces in rendered source"));
  assert(titles.includes("Cloud metadata service references in rendered source"));
  assert(titles.includes("Spring Boot Actuator endpoint references in rendered source"));
  assert(result.security.every((finding) =>
    (finding.technicalEvidence ?? {}).activeRequests !== true
  ));
});

test("red-team: DB credentials and weak crypto in inline scripts", async () => {
  // Synthetic fixture: the password is generated at runtime and is not a
  // real credential.
  const fakePassword = ["f", "a", "k", "e"].join("") + "-pw";
  const context = redTeamPageContext({
    documentElement: { outerHTML: ["mongodb://admin:", fakePassword, "@db.internal:27017/app"].join("") },
    querySelectorAll: (selector) => /script/.test(selector)
      ? [{ textContent: "const pw = md5(password); encrypt(pw);" }]
      : []
  });
  const result = await context.window.CapybaraDetection.inspectActivePage(1);
  const titles = result.security.map((finding) => finding.title);
  assert(titles.includes("Database connection string with embedded credentials in rendered source"));
  const dbFinding = result.security.find((f) => f.title.startsWith("Database connection string"));
  assert(!dbFinding.detail.includes(fakePassword));
  assert(titles.includes("Weak crypto algorithm references in inline scripts"));
  assert(result.security.every((finding) =>
    (finding.technicalEvidence ?? {}).activeRequests !== true
  ));
});
