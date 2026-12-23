const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync("src/popup/scripts/active-verification.js", "utf8");

function loadVerification(fetcher) {
  const context = vm.createContext({ window: {}, URL, TextDecoder, fetch: fetcher });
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
