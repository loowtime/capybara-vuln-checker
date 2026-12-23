const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const context = { window: {} };
vm.runInNewContext(
  fs.readFileSync("src/popup/scripts/coverage.js", "utf8"),
  context
);
const coverage = context.window.CapybaraCoverage;

const byLabel = (report, label) =>
  report.checks.find((check) => check.label === label);

test("marks a complete website scan with all sources available", () => {
  const report = coverage.build({
    mode: "website",
    headers: { server: ["nginx"], "content-security-policy": ["default-src 'self'"] },
    pageAnalysis: true,
    tls: { available: true, metadata: { protocolVersion: "TLSv1.3" }, issues: [] },
    nvd: { queries: 2, failed: 0 },
    osv: { queries: 1, failed: 0 },
    threatIntel: { required: true, kev: true, epss: true },
    advisory: { matches: 1 },
    activeChecks: {
      requested: true,
      requests: 8,
      failed: 0,
      skippedUnsafeSourceMaps: 1,
      maxRequests: 20,
      crawlPages: 2,
      maxCrawlPages: 10
    },
    history: { state: "recorded" }
  });

  assert.equal(report.checks.length, 9);
  assert.equal(byLabel(report, "HTTP response headers").state, "complete");
  assert.equal(byLabel(report, "Passive page analysis").state, "complete");
  assert.equal(byLabel(report, "TLS connection metadata").state, "complete");
  assert.equal(byLabel(report, "NVD CPE lookup").state, "complete");
  assert.equal(byLabel(report, "OSV package lookup").state, "complete");
  assert.equal(byLabel(report, "CISA KEV and FIRST EPSS").state, "complete");
  assert.equal(byLabel(report, "Opt-in low-impact HTTP checks").state, "complete");
  assert.match(
    byLabel(report, "Opt-in low-impact HTTP checks").detail,
    /8 of at most 20/
  );
  assert.match(
    byLabel(report, "Opt-in low-impact HTTP checks").detail,
    /robots\.txt/
  );
  assert.match(
    byLabel(report, "Opt-in low-impact HTTP checks").detail,
    /2 of at most 10 HTML pages, depth up to 2/
  );
  assert.equal(byLabel(report, "Curated advisory catalog").state, "complete");
  assert.equal(byLabel(report, "Local scan history").state, "complete");
});

test("keeps partial, failed and unavailable sources visible", () => {
  const report = coverage.build({
    headers: {},
    pageAnalysis: false,
    tls: { available: false, reason: "TLS permission is missing." },
    nvd: { queries: 3, failed: 1 },
    osv: { queries: 2, failed: 2 },
    threatIntel: { required: true, kev: true, epss: false },
    activeChecks: { requested: true, requests: 3, failed: 1, maxRequests: 10 },
    advisory: { matches: 0 },
    history: { state: "failed", detail: "Storage full" }
  });

  assert.equal(byLabel(report, "HTTP response headers").state, "unavailable");
  assert.equal(byLabel(report, "Passive page analysis").state, "unavailable");
  const tls = byLabel(report, "TLS connection metadata");
  assert.equal(tls.state, "unavailable");
  assert.match(tls.detail, /TLS permission is missing/);
  assert.equal(byLabel(report, "NVD CPE lookup").state, "partial");
  assert.equal(byLabel(report, "OSV package lookup").state, "unavailable");
  assert.equal(byLabel(report, "Opt-in low-impact HTTP checks").state, "partial");
  const intel = byLabel(report, "CISA KEV and FIRST EPSS");
  assert.equal(intel.state, "partial");
  assert.match(intel.detail, /FIRST EPSS/);
  assert.doesNotMatch(intel.detail, /CISA KEV and FIRST EPSS could not/);
  const history = byLabel(report, "Local scan history");
  assert.equal(history.state, "unavailable");
  assert.match(history.detail, /Storage full/);
});

test("marks missing queries and feeds as skipped instead of failed", () => {
  const report = coverage.build({
    headers: { server: ["nginx"] },
    pageAnalysis: true,
    tls: null,
    nvd: { queries: 0, failed: 0 },
    osv: { queries: 0, failed: 0 },
    threatIntel: { required: false },
    activeChecks: { requested: false, requests: 0, maxRequests: 10 },
    advisory: { matches: 0 },
    history: { state: "skipped" }
  });

  assert.equal(byLabel(report, "TLS connection metadata").state, "skipped");
  assert.equal(byLabel(report, "NVD CPE lookup").state, "skipped");
  assert.equal(byLabel(report, "OSV package lookup").state, "skipped");
  assert.equal(byLabel(report, "CISA KEV and FIRST EPSS").state, "skipped");
  assert.equal(byLabel(report, "Opt-in low-impact HTTP checks").state, "skipped");
  assert.equal(byLabel(report, "Local scan history").state, "skipped");
});

test("documents SBOM provenance and partial OSV coverage", () => {
  const report = coverage.build({
    mode: "sbom",
    sbom: { format: "CycloneDX 1.5", components: 4 },
    osv: { queries: 4, failed: 1 },
    threatIntel: { required: true, kev: true, epss: true }
  });

  assert.deepEqual(
    JSON.parse(JSON.stringify(report.checks.map((check) => check.label))),
    ["SBOM import", "SBOM version data", "OSV package lookup", "CISA KEV and FIRST EPSS"]
  );
  assert.equal(byLabel(report, "SBOM import").state, "complete");
  assert.equal(byLabel(report, "SBOM version data").state, "unverified");
  assert.equal(byLabel(report, "OSV package lookup").state, "partial");
});

test("defaults to a website report that makes missing data explicit", () => {
  const report = coverage.build();
  assert.equal(report.checks.length, 9);
  assert.equal(byLabel(report, "HTTP response headers").state, "unavailable");
  assert.equal(byLabel(report, "TLS connection metadata").state, "skipped");
  assert.equal(byLabel(report, "Opt-in low-impact HTTP checks").state, "skipped");
  assert.equal(byLabel(report, "Local scan history").state, "skipped");
});
