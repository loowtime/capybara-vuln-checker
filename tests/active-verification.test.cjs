const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync("src/popup/scripts/active-verification.js", "utf8");

function loadVerification(fetcher, globals = {}) {
  const context = vm.createContext({
    window: {},
    URL,
    TextDecoder,
    fetch: fetcher,
    setTimeout,
    ...globals
  });
  vm.runInContext(source, context, { filename: "active-verification.js" });
  return context.window.CapybaraActiveVerification;
}

function response(status, type = "", bodyText = "") {
  const bytes = new TextEncoder().encode(bodyText);
  let offset = 0;
  let readBytes = 0;
  let textCalls = 0;
  return {
    status,
    type: "basic",
    headers: { get: (name) => name === "content-type" ? type : null },
    get readBytes() { return readBytes; },
    get textCalls() { return textCalls; },
    async text() {
      textCalls += 1;
      return bodyText;
    },
    body: {
      async cancel() { offset = bytes.length; },
      getReader() {
        return {
          async read() {
            if (offset >= bytes.length) return { done: true };
            const value = bytes.slice(offset, offset + 1024);
            offset += value.byteLength;
            readBytes += value.byteLength;
            return { done: false, value };
          },
          async cancel() { offset = bytes.length; },
          releaseLock() {}
        };
      }
    }
  };
}

test("checks fixed exposure paths and same-origin source maps without reading sensitive bodies", async () => {
  const requests = [];
  let securityTxtResponse;
  const verification = loadVerification(async (url, options) => {
    const target = new URL(url);
    requests.push({ url: target.href, options });
    if (target.pathname === "/.well-known/security.txt") {
      securityTxtResponse = response(
        200,
        "text/plain",
        `${"x".repeat(5000)}\nContact: security@example.test`
      );
      return securityTxtResponse;
    }
    if (target.pathname === "/robots.txt") {
      return response(
        200,
        "text/plain",
        [
          "User-agent: *",
          "Disallow: /admin/",
          "Disallow: /internal?token=must-not-leak",
          "Disallow: https://external.example/private",
          "Sitemap: /sitemap.xml?token=must-not-leak",
          "Sitemap: https://external.example/sitemap.xml",
          "Sitemap: https://user:secret@site.example.test/private.xml"
        ].join("\n")
      );
    }
    if (target.pathname === "/.env") return response(200, "text/plain");
    if (target.pathname === "/.git/HEAD") return response(200, "text/plain");
    if (target.pathname === "/backup.zip") return response(403);
    if (target.pathname === "/swagger.json") return response(200, "text/html");
    if (target.pathname === "/openapi.json") return response(200, "application/json");
    if (target.pathname === "/maps/app.js.map" && options.method === "HEAD") {
      return response(405);
    }
    if (target.pathname === "/maps/app.js.map") return response(200, "application/json");
    if (target.pathname === "/maps/fallback.js.map") return response(200, "text/html");
    return response(404);
  });

  const result = await verification.run("https://site.example.test", [
    "https://cdn.example.test/app.js.map",
    "/maps/app.js.map?token=must-not-leak",
    "/maps/app.js.map",
    "/maps/fallback.js.map"
  ]);
  const titles = result.findings.map((finding) => finding.title);
  const robots = result.findings.find((finding) =>
    finding.title === "Robots.txt enthält Recon-Pfadhinweise"
  );

  assert.equal(result.requests, 10);
  assert.equal(result.failedRequests, 0);
  assert.equal(result.skippedUnsafeSourceMaps, 1);
  assert(securityTxtResponse.readBytes <= 4096);
  assert(titles.includes("security.txt gefunden"));
  assert(titles.includes("Robots.txt enthält Recon-Pfadhinweise"));
  assert.equal(
    JSON.stringify(result.findings).includes("security@example.test"),
    false
  );
  assert.equal(robots.technicalEvidence.disallowedPaths.join("|"), "/admin/|/internal");
  assert.equal(robots.technicalEvidence.sitemapHints.join("|"), "/sitemap.xml");
  assert.equal(JSON.stringify(robots).includes("must-not-leak"), false);
  assert.equal(JSON.stringify(robots).includes("external.example"), false);
  assert(titles.includes("Möglicherweise öffentlich erreichbarer sensibler Endpunkt"));
  assert(titles.includes("Sensibler Endpunkt antwortet mit Zugriffsschutz"));
  assert(titles.includes("Source-Map öffentlich ausgeliefert"));
  assert(titles.includes("Source-Map-Inhaltstyp nicht bestätigt"));
  assert.equal(titles.filter((title) =>
    title === "Möglicherweise öffentlich erreichbarer sensibler Endpunkt"
  ).length, 3);
  assert.equal(
    requests.some(({ url }) =>
      url.includes("must-not-leak") ||
      new URL(url).origin !== "https://site.example.test" ||
      ["/admin/", "/internal", "/sitemap.xml"].includes(new URL(url).pathname)
    ),
    false
  );
  assert(requests.every(({ options }) =>
    options.credentials === "omit" &&
    options.redirect === "manual" &&
    options.cache === "no-store"
  ));
});

test("enforces the request budget and refuses non-origin scopes before network access", async () => {
  const requests = [];
  let environmentResponse;
  const verification = loadVerification(async (url, options) => {
    requests.push({ url, options });
    const path = new URL(url).pathname;
    if (path === "/.well-known/security.txt" || path === "/robots.txt") {
      return response(404);
    }
    if (path === "/.env" && options.method === "HEAD") return response(405);
    if (path === "/.env") {
      environmentResponse = response(200, "text/plain", "SECRET_VALUE");
      return environmentResponse;
    }
    if (path === "/maps/0.js.map" && options.method === "HEAD") {
      return response(405);
    }
    if (path === "/maps/0.js.map") return response(200, "application/json");
    return response(200, "application/json");
  });

  const result = await verification.run(
    "https://site.example.test",
    [
      "https://user:secret@site.example.test/private.js.map",
      ...Array.from({ length: 20 }, (_, index) => `/maps/${index}.js.map`)
    ]
  );
  assert.equal(result.requests, verification.MAX_REQUESTS);
  assert.equal(result.skippedUnsafeSourceMaps, 1);
  assert.equal(requests.length, verification.MAX_REQUESTS);
  assert.equal(requests.at(-2).options.method, "HEAD");
  assert.equal(requests.at(-1).options.method, "GET");
  assert.equal(environmentResponse.textCalls, 0);
  assert.equal(JSON.stringify(result.findings).includes("SECRET_VALUE"), false);
  assert(requests.every(({ url }) => new URL(url).origin === "https://site.example.test"));
  await assert.rejects(
    verification.run("https://site.example.test/path", [], async () => {
      assert.fail("Invalid scope must not cause a request");
    }),
    /bestätigten HTTP-\/HTTPS-Origin/
  );
});

test("crawls only bounded same-origin HTML links without queries, credentials, or form submission", async () => {
  const requests = [];
  const documents = {
    home: {
      anchors: [
        "/api/v1",
        "/api/v1?token=must-not-leak",
        "/private",
        "/logout",
        "https://external.example.test/private",
        "/backup.pdf"
      ],
      loginForms: 1
    },
    api: { anchors: ["/api/v1/users"] },
    users: { anchors: ["/api/v1/users/42"] }
  };
  class FakeDOMParser {
    parseFromString(markup) {
      const page = documents[markup] ?? { anchors: [], loginForms: 0 };
      return {
        querySelectorAll(selector) {
          if (selector === "a[href]") {
            return page.anchors.map((href) => ({
              getAttribute: (name) => name === "href" ? href : null
            }));
          }
          if (selector === "form") {
            return Array.from({ length: page.loginForms }, () => ({
              querySelector: (query) => query === 'input[type="password"]' ? {} : null
            }));
          }
          return [];
        }
      };
    }
  }
  const verification = loadVerification(async (url, options) => {
    const target = new URL(url);
    requests.push({ url: target.href, options });
    if (target.pathname === "/") return response(200, "text/html", "home");
    if (target.pathname === "/api/v1") return response(200, "text/html", "api");
    if (target.pathname === "/api/v1/users") return response(200, "text/html", "users");
    if (target.pathname === "/robots.txt") {
      return response(200, "text/plain", "User-agent: *\nDisallow: /private");
    }
    if (target.pathname.startsWith("/.well-known/")) {
      return response(404);
    }
    return response(404);
  }, { DOMParser: FakeDOMParser });

  const result = await verification.run(
    "https://site.example.test",
    [],
    undefined,
    { crawl: true }
  );
  const crawlFinding = result.findings.find((finding) =>
    finding.title === "Begrenzter Same-Origin-Crawl abgeschlossen"
  );

  assert(crawlFinding);
  assert.equal(result.crawlPages, 3);
  assert.equal(result.maxCrawlPages, 10);
  assert.equal(result.maxRequests, 20);
  assert.equal(crawlFinding.technicalEvidence.loginFormsFound, 1);
  assert.equal(crawlFinding.technicalEvidence.skippedQueryLinks, 1);
  assert.equal(crawlFinding.technicalEvidence.skippedRobotsPaths, 1);
  assert.equal(crawlFinding.technicalEvidence.skippedUnsafePaths, 1);
  assert.equal(crawlFinding.technicalEvidence.skippedNonHtmlLinks, 1);
  assert.equal(crawlFinding.technicalEvidence.truncated, true);
  assert.equal(crawlFinding.technicalEvidence.formsSubmitted, false);
  assert.equal(crawlFinding.technicalEvidence.payloadsSent, false);
  assert.deepEqual(
    Array.from(crawlFinding.technicalEvidence.visitedPaths),
    ["/", "/api/v1", "/api/v1/users"]
  );
  const crawlRequests = requests.filter(({ url }) =>
    ["/", "/api/v1", "/api/v1/users"].includes(new URL(url).pathname)
  );
  assert.equal(crawlRequests.length, 3);
  assert(requests.every(({ url, options }) =>
    new URL(url).origin === "https://site.example.test" &&
    !url.includes("must-not-leak") &&
    options.credentials === "omit" &&
    options.redirect === "manual" &&
    options.body === undefined
  ));
  assert(!requests.some(({ url }) =>
    /logout|private|backup\.pdf|external\.example/.test(url)
  ));
});

test("caps the crawl at ten pages and the combined opt-in checks at twenty requests", async () => {
  const requests = [];
  const documents = {
    home: {
      anchors: Array.from({ length: 20 }, (_, index) => `/api/v1/item-${index}`)
    }
  };
  class FakeDOMParser {
    parseFromString(markup) {
      return {
        querySelectorAll(selector) {
          if (selector === "a[href]") {
            return (documents[markup]?.anchors ?? []).map((href) => ({
              getAttribute: () => href
            }));
          }
          return [];
        }
      };
    }
  }
  const verification = loadVerification(async (url, options) => {
    const target = new URL(url);
    requests.push({ url: target.href, options });
    if (target.pathname === "/.well-known/security.txt" || target.pathname === "/robots.txt") {
      return response(404);
    }
    if (target.pathname.startsWith("/.env") ||
        target.pathname.startsWith("/.git/") ||
        target.pathname.startsWith("/backup.zip") ||
        target.pathname.startsWith("/swagger.json") ||
        target.pathname.startsWith("/openapi.json")) {
      return response(options.method === "HEAD" ? 405 : 404);
    }
    if (target.pathname === "/") return response(200, "text/html", "home");
    return response(200, "text/html", "empty");
  }, { DOMParser: FakeDOMParser });

  const result = await verification.run(
    "https://site.example.test",
    [],
    undefined,
    { crawl: true }
  );
  const crawlFinding = result.findings.find((finding) =>
    finding.title === "Begrenzter Same-Origin-Crawl abgeschlossen"
  );

  assert.equal(result.requests, 20);
  assert.equal(requests.length, 20);
  assert.equal(result.maxRequests, 20);
  assert.equal(result.crawlPages, 10);
  assert.equal(crawlFinding.technicalEvidence.truncated, true);
  assert(requests.every(({ options }) =>
    options.credentials === "omit" && options.redirect === "manual"
  ));
});

test("limits each crawled HTML response to 128 KiB", async () => {
  let rootResponse;
  class EmptyDOMParser {
    parseFromString() {
      return { querySelectorAll: () => [] };
    }
  }
  const verification = loadVerification(async (url) => {
    const target = new URL(url);
    if (target.pathname === "/") {
      rootResponse = response(200, "text/html", "x".repeat(256 * 1024));
      return rootResponse;
    }
    return response(404);
  }, { DOMParser: EmptyDOMParser });

  const result = await verification.run(
    "https://site.example.test",
    [],
    undefined,
    { crawl: true }
  );

  assert.equal(result.crawlPages, 1);
  assert(rootResponse.readBytes <= 128 * 1024);
});
