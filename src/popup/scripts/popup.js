const authorizationCheckbox = document.querySelector("#authorized");
const authorizationOriginElement = document.querySelector("#authorized-origin");
const activeChecksElement = document.querySelector("#active-checks");
const scanButton = document.querySelector("#scan");
const statusElement = document.querySelector("#status");
const serverElement = document.querySelector("#server");
const tlsElement = document.querySelector("#tls");
const componentsElement = document.querySelector("#components");
const postureElement = document.querySelector("#posture");
const resultsElement = document.querySelector("#results");
const historyElement = document.querySelector("#history");
const thirdPartiesElement = document.querySelector("#third-parties");
const coverageElement = document.querySelector("#coverage");
const findingsControls = document.querySelector("#finding-controls");
const findingSearch = document.querySelector("#finding-search");
const findingPriority = document.querySelector("#finding-priority");
const findingKevOnly = document.querySelector("#finding-kev");
const findingFilterStatus = document.querySelector("#finding-filter-status");
const sbomFileInput = document.querySelector("#sbom-file");
const sbomStatus = document.querySelector("#sbom-status");
const analyzeSbomButton = document.querySelector("#analyze-sbom");
const exportJsonButton = document.querySelector("#export-json");
const exportCsvButton = document.querySelector("#export-csv");
const printReportButton = document.querySelector("#print-report");
const clearHistoryButton = document.querySelector("#clear-history");
let activePage = null;
let currentReport = null;
let findingsState = null;
let scanInProgress = false;

function updateAuthorizationTarget() {
  authorizationOriginElement.textContent =
    activePage?.url.origin ?? "No HTTP or HTTPS website";
}

authorizationCheckbox.addEventListener("change", () => {
  if (authorizationCheckbox.checked && activePage) {
    CapybaraScanAuthorization.authorize(activePage.url.origin);
  } else {
    CapybaraScanAuthorization.revoke();
  }
  scanButton.disabled =
    scanInProgress || !authorizationCheckbox.checked || !activePage;
});

async function getActiveWebTab() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) {
    throw new Error("The active tab could not be found.");
  }
  const url = new URL(tab.url);
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only regular HTTP and HTTPS websites can be scanned.");
  }
  return { tab, url };
}

async function initializePopup() {
  authorizationCheckbox.checked = false;
  activeChecksElement.checked = false;
  CapybaraScanAuthorization.revoke();
  try {
    activePage = await getActiveWebTab();
    updateAuthorizationTarget();
    scanButton.disabled = true;
    await renderHistory(activePage.url.origin);
  } catch (error) {
    updateAuthorizationTarget();
    statusElement.textContent = error.message;
  }
}

function mergeProducts(headerProducts, pageComponents) {
  const products = [...headerProducts];
  const queryableComponents = pageComponents
    .filter((component) => component.cpe)
    .map((component) => ({
      ...component,
      raw: "",
      versions: [component.version]
    }));

  for (const component of queryableComponents) {
    const index = products.findIndex((product) => product.name === component.name);
    if (index < 0) {
      products.push(component);
    } else if (!products[index].version) {
      products[index] = component;
    }
  }
  return products;
}

function uniqueFindings(findings) {
  const unique = new Map();

  for (const finding of findings) {
    const key = `${finding.id}:${finding.product}`;
    const previous = unique.get(key);
    if (!previous) {
      unique.set(key, finding);
      continue;
    }
    const preferred = previous.score === null && finding.score !== null ? finding : previous;
    const secondary = preferred === previous ? finding : previous;
    unique.set(key, {
      ...secondary,
      ...preferred,
      relatedSources: [...new Set([
        ...(previous.relatedSources ?? []),
        ...(finding.relatedSources ?? []),
        previous.source,
        finding.source
      ])],
      relatedIds: [...new Set([
        ...(previous.relatedIds ?? []),
        ...(finding.relatedIds ?? [])
      ])]
    });
  }
  return [...unique.values()];
}

async function renderHistory(origin, change = null) {
  if (!change) {
    const snapshots = await CapybaraHistory.read(origin);
    if (!snapshots.length) {
      CapybaraUI.renderHistory(historyElement, null);
      clearHistoryButton.disabled = true;
      return;
    }
    clearHistoryButton.disabled = false;
    change = { baseline: true, scannedAt: snapshots.at(-1).scannedAt };
  }
  CapybaraUI.renderHistory(historyElement, change);
}

function setReport(report) {
  currentReport = report;
  const enabled = Boolean(report);
  exportJsonButton.disabled = !enabled;
  exportCsvButton.disabled = !enabled;
  printReportButton.disabled = !enabled;
}

function readFindingFilter() {
  return {
    query: findingSearch.value,
    priority: findingPriority.value,
    kevOnly: findingKevOnly.checked
  };
}

function renderFindingsSection() {
  if (!findingsState) return;
  const criteria = readFindingFilter();
  const visible = CapybaraFindingsView.filter(findingsState.findings, criteria);
  const filterActive = CapybaraFindingsView.isActive(criteria);
  CapybaraUI.renderFindings(
    resultsElement,
    visible,
    findingsState.queryCount,
    findingsState.failedCount,
    findingsState.sourceErrors,
    { allFindings: findingsState.findings, filterActive }
  );
  findingFilterStatus.textContent = filterActive
    ? `${visible.length} of ${findingsState.findings.length} candidate(s) shown.`
    : "";
}

function showFindings(findings, queryCount, failedCount, sourceErrors) {
  findingsState = { findings, queryCount, failedCount, sourceErrors };
  findingsControls.hidden = findings.length === 0;
  renderFindingsSection();
}

function resetFindingFilter() {
  findingSearch.value = "";
  findingPriority.value = "";
  findingKevOnly.checked = false;
  findingFilterStatus.textContent = "";
}

async function scanWebsite() {
  const confirmedOrigin = activePage?.url.origin;
  if (
    !confirmedOrigin ||
    !CapybaraScanAuthorization.consume(
      confirmedOrigin,
      authorizationCheckbox.checked
    )
  ) {
    authorizationCheckbox.checked = false;
    activeChecksElement.checked = false;
    CapybaraScanAuthorization.revoke();
    scanButton.disabled = true;
    statusElement.textContent =
      "Confirm again that you are authorized to assess this website before each scan.";
    return;
  }

  CapybaraScanAuthorization.revoke();
  scanInProgress = true;
  authorizationCheckbox.disabled = true;
  activeChecksElement.disabled = true;
  scanButton.disabled = true;
  try {
    statusElement.textContent = "Reading response headers…";
    setReport(null);
    findingsState = null;
    findingsControls.hidden = true;
    resetFindingFilter();
    serverElement.replaceChildren();
    tlsElement.replaceChildren();
    componentsElement.replaceChildren();
    thirdPartiesElement.replaceChildren();
    postureElement.replaceChildren();
    historyElement.replaceChildren();
    resultsElement.replaceChildren();
    coverageElement.replaceChildren();

    if (!activePage) {
      throw new Error("No scannable website tab was found. Reopen the popup.");
    }

    const { tab, url } = activePage;
    const hostOrigins = [
      `http://${url.hostname}/*`,
      `https://${url.hostname}/*`
    ];
    const permissionRequest = {
      origins: hostOrigins,
      permissions: ["scripting"]
    };
    if (url.protocol === "https:") {
      permissionRequest.permissions.push("webRequestBlocking");
    }
    await browser.permissions.request(permissionRequest);
    if (!(await browser.permissions.contains({ permissions: ["scripting"] }))) {
      throw new Error("Firefox requires the Scripting permission for passive page analysis.");
    }
    if (!(await browser.permissions.contains({ origins: hostOrigins }))) {
      throw new Error("Firefox requires website access to read response headers.");
    }
    const captureTls = url.protocol === "https:" &&
      await browser.permissions.contains({ permissions: ["webRequestBlocking"] });

    const pageInspection = await CapybaraDetection.inspectActivePage(tab.id);

    statusElement.textContent = captureTls
      ? "Reloading the page once to passively capture response headers and TLS connection data…"
      : "Reloading the page once to passively read the server header…";
    const response = await browser.runtime.sendMessage({
      type: "scan-server-header",
      tabId: tab.id,
      origin: url.origin,
      captureTls
    });
    const tlsReport = CapybaraTls.assess(response.tls, response.tlsError);
    tlsReport.observedAt = new Date().toISOString();
    tlsReport.source = "Firefox webRequest.getSecurityInfo";
    tlsReport.issues = CapybaraEvidence.attachAll(tlsReport.issues.map((issue) => ({
      ...issue,
      technicalEvidence: issue.evidence
    })), {
      observedAt: tlsReport.observedAt,
      source: tlsReport.source,
      detectionMethod: "Analysis of the negotiated TLS connection and leaf certificate from the main page request",
      confidence: "high"
    });
    CapybaraUI.renderTls(tlsElement, tlsReport, tlsReport.observedAt);
    const headers = response.headers ?? {};
    const inspection = CapybaraDetection.inspectResponseHeaders(headers);
    const components = pageInspection.components;
    const thirdParties = pageInspection.thirdParties ?? [];
    inspection.products = CapybaraCpeMatcher.assessAll(
      mergeProducts(inspection.products, components)
    );
    inspection.results = new Map();

    const queryable = inspection.products.filter((product) =>
      product.version && product.cpeAssessment?.valid
    );
    const findings = CapybaraNvd.advisoryFindings(components);
    const sourceErrors = [];
    const observedAt = new Date().toISOString();

    for (const [index, product] of queryable.entries()) {
      statusElement.textContent =
        `NVD query ${index + 1} of ${queryable.length}: ${product.name} ${product.version}…`;
      try {
        const result = await CapybaraNvd.fetchProductCves(product.cpe, {
          detectedVersion: product.version
        });
        inspection.results.set(product.name, {
          totalResults: result.totalResults,
          findingsCount: result.findings.length,
          truncated: result.truncated,
          highSeverityCount: result.highSeverityCount,
          versionMatchCounts: result.versionMatchCounts
        });
        findings.push(...result.findings.map((finding) => ({
          ...finding,
          product: product.name,
          productVersion: product.version,
          cpe: product.cpe,
          confidence: product.confidence ?? "medium",
          technicalEvidence: {
            ...(finding.technicalEvidence ?? {}),
            detectionSource: product.source,
            versionStatus: product.versionStatus ?? "observed-unverified",
            cpeAssessment: product.cpeAssessment,
            rawBanner: product.raw ?? null
          }
        })));
      } catch (error) {
        inspection.results.set(product.name, { error: error.message });
      }

      if (index < queryable.length - 1) {
        await new Promise((resolve) => setTimeout(resolve, 6200));
      }
    }

    // Products without a detected version are queried as unverified wildcard candidates.
    const wildcardProducts = inspection.products.filter((product) =>
      !product.version && product.wildcardCpe
    );
    for (const [index, product] of wildcardProducts.entries()) {
      statusElement.textContent =
        `NVD lookup without a version ${index + 1} of ${wildcardProducts.length}: ${product.name}…`;
      try {
        const result = await CapybaraNvd.fetchProductCves(product.wildcardCpe, { maxPages: 1 });
        inspection.results.set(product.name, {
          totalResults: result.totalResults,
          findingsCount: result.findings.length,
          truncated: result.truncated,
          highSeverityCount: result.highSeverityCount,
          versionMatchCounts: result.versionMatchCounts,
          versionUnknown: true
        });
        findings.push(...result.findings.map((finding) => ({
          ...finding,
          product: product.name,
          productVersion: "unknown",
          cpe: product.wildcardCpe,
          confidence: "low",
          technicalEvidence: {
            ...(finding.technicalEvidence ?? {}),
            detectionSource: product.source,
            versionStatus: "version-unknown-unverified"
          }
        })));
      } catch (error) {
        inspection.results.set(product.name, { error: error.message });
      }
      if (index < wildcardProducts.length - 1) {
        await new Promise((resolve) => setTimeout(resolve, 6200));
      }
    }

    const osvComponents = components.filter((component) =>
      component.osvPackage && /^\d+\.\d+\.\d+$/.test(component.version ?? "")
    );
    let osvFailed = 0;
    for (const [index, component] of osvComponents.entries()) {
      statusElement.textContent =
        `OSV query ${index + 1} of ${osvComponents.length}: ${component.name} ${component.version}…`;
      try {
        findings.push(...await CapybaraOsv.lookupPackage(component));
      } catch (error) {
        osvFailed += 1;
        sourceErrors.push(`${component.name}: ${error.message}`);
      }
    }

    statusElement.textContent = "Checking CISA KEV and FIRST EPSS…";
    const intel = await CapybaraThreatIntel.enrichFindings(findings);
    findings.splice(0, findings.length, ...intel.findings);
    sourceErrors.push(...intel.errors);

    const failed = [...inspection.results.values()].filter((result) => result.error).length;
    const componentsByName = new Map(components.map((component) => [component.name, component]));
    const enrichedFindings = CapybaraEvidence.attachAll(uniqueFindings(findings).map((finding) => {
      const component = componentsByName.get(finding.product) ??
        inspection.products.find((product) => product.name === finding.product);
      return {
        ...finding,
        confidence: finding.confidence ?? component?.confidence ?? "low",
        technicalEvidence: {
          ...(finding.technicalEvidence ?? {}),
          detectedVersion: finding.productVersion ?? component?.version ?? null,
          versionStatus: component?.versionStatus ?? finding.technicalEvidence?.versionStatus ?? "unknown",
          detectionSource: component?.source ?? finding.source
        }
      };
    }), { observedAt });
    const confidenceFindings = CapybaraConfidence.assessAll(enrichedFindings);
    const prioritizedFindings = CapybaraRisk.prioritizeAll(confidenceFindings, {
      exposure: "browser-observed"
    });
    const allFindings = CapybaraRemediation.enrichAll(prioritizedFindings, observedAt);
    let activeVerification = {
      findings: [],
      requests: 0,
      failedRequests: 0,
      skippedUnsafeSourceMaps: 0,
      crawlParseFailures: 0,
      maxRequests: CapybaraActiveVerification.MAX_TOTAL_REQUESTS,
      crawlPages: 0,
      maxCrawlPages: CapybaraActiveVerification.MAX_CRAWL_PAGES
    };
    if (activeChecksElement.checked) {
      statusElement.textContent =
        `Active checks: bounded anonymous same-origin crawl and fixed endpoints ` +
        `(up to ${activeVerification.maxRequests} requests)…`;
      activeVerification = await CapybaraActiveVerification.run(
        url.origin,
        pageInspection.sourceMapHints ?? [],
        undefined,
        { crawl: true }
      );
    }
    const posture = [
      ...CapybaraPosture.assessResponse(
        headers,
        response.cookieFlags ?? {
          count: 0,
          missingSecure: 0,
          missingHttpOnly: 0,
          missingSameSite: 0,
          invalidHostPrefix: 0,
          invalidSecurePrefix: 0
        },
        url.protocol === "https:"
      ),
      ...pageInspection.security,
      ...activeVerification.findings
    ].map((finding) => CapybaraEvidence.attach({
      ...finding,
      source: finding.source ?? "Passive HTTP header/DOM scan",
      detectionMethod: finding.detectionMethod ?? "Header and DOM analysis without additional website requests",
      confidence: finding.confidence ?? "medium",
      technicalEvidence: finding.technicalEvidence ?? {
        check: finding.title,
        observedCondition: finding.detail
      }
    }, { observedAt }));

    CapybaraUI.renderServer(serverElement, headers, inspection);
    CapybaraUI.renderComponents(componentsElement, components);
    CapybaraUI.renderThirdParties(thirdPartiesElement, thirdParties);
    CapybaraUI.renderPosture(postureElement, posture);
    showFindings(
      allFindings.slice(0, 100),
      queryable.length + osvComponents.length,
      failed,
      sourceErrors
    );

    let history = null;
    let historyState = { state: "skipped" };
    try {
      history = await CapybaraHistory.record(url.origin, {
        scannedAt: observedAt,
        findings: allFindings,
        components: [
          ...components,
          ...inspection.products.filter((product) =>
            !components.some((component) => component.name === product.name)
          )
        ],
        headers,
        tls: tlsReport.metadata
      });
      historyState = { state: "recorded" };
      clearHistoryButton.disabled = false;
      await renderHistory(url.origin, history);
    } catch (error) {
      historyState = { state: "failed", detail: error.message };
      sourceErrors.push(`Local history: ${error.message}`);
      renderFindingsSection();
    }

    const advisoryMatches = allFindings.filter((finding) =>
      finding.source === "Curated advisory" ||
      finding.relatedSources?.includes("Curated advisory")
    ).length;
    const coverage = CapybaraCoverage.build({
      mode: "website",
      headers,
      pageAnalysis: true,
      tls: tlsReport,
      nvd: { queries: queryable.length, failed },
      osv: { queries: osvComponents.length, failed: osvFailed },
      threatIntel: {
        required: intel.findings.some((finding) => /^CVE-\d{4}-\d+$/i.test(finding.id ?? "")),
        kev: intel.availability?.kev,
        epss: intel.availability?.epss
      },
      advisory: { matches: advisoryMatches },
      activeChecks: {
        requested: activeChecksElement.checked,
        requests: activeVerification.requests,
        failed: activeVerification.failedRequests,
        skippedUnsafeSourceMaps: activeVerification.skippedUnsafeSourceMaps,
        crawlParseFailures: activeVerification.crawlParseFailures,
        maxRequests: activeVerification.maxRequests,
        crawlPages: activeVerification.crawlPages,
        maxCrawlPages: activeVerification.maxCrawlPages
      },
      history: historyState
    });
    CapybaraUI.renderCoverage(coverageElement, coverage);

    const highCount = allFindings.filter((finding) =>
      ["critical", "high"].includes(finding.risk.level)
    ).length;
    const report = {
      format: "capybara-vuln-check-report",
      version: 1,
      scannedAt: observedAt,
      scanner: "Capybara Vuln Check",
      components: CapybaraEvidence.attachAll([
        ...components,
        ...inspection.products.filter((product) =>
          !components.some((component) => component.name === product.name)
        )
      ], { observedAt }),
      tls: tlsReport,
      thirdParties,
      posture,
      findings: allFindings,
      coverage,
      history: history ?? null,
      sourceErrors
    };
    setReport(report);
    statusElement.textContent =
      `${inspection.products.length + components.length} component(s), ${allFindings.length} CVE candidate(s), ` +
      `${highCount} high or critical priority finding(s)` +
      `${failed ? `; ${failed} NVD quer${failed === 1 ? "y" : "ies"} failed` : ""}` +
      `${sourceErrors.length ? `; ${sourceErrors.length} source or storage notice(s)` : ""}.`;
  } catch (error) {
    statusElement.textContent =
      error.message || "The server version could not be checked.";
  } finally {
    CapybaraScanAuthorization.revoke();
    authorizationCheckbox.checked = false;
    authorizationCheckbox.disabled = false;
    activeChecksElement.checked = false;
    activeChecksElement.disabled = false;
    scanInProgress = false;
    scanButton.disabled = true;
  }
}

sbomFileInput.addEventListener("change", () => {
  const file = sbomFileInput.files?.[0];
  const validSize = file && file.size <= 5 * 1024 * 1024;
  analyzeSbomButton.disabled = !validSize;
  sbomStatus.textContent = !file
    ? ""
    : validSize
      ? `${file.name} selected · processed locally`
      : "The SBOM exceeds the 5 MiB limit.";
});

analyzeSbomButton.addEventListener("click", async () => {
  const file = sbomFileInput.files?.[0];
  if (!file) return;
  analyzeSbomButton.disabled = true;
  sbomStatus.textContent = "Reading SBOM locally…";
  findingsState = null;
  findingsControls.hidden = true;
  resetFindingFilter();
  thirdPartiesElement.replaceChildren();
  coverageElement.replaceChildren();
  try {
    const parsed = CapybaraSbom.parse(await file.text());
    const errors = [];
    const queryableComponents = parsed.components.filter((item) => item.osvPackage && item.version);
    let findings = [];
    let osvFailed = 0;
    try {
      const results = await CapybaraOsv.lookupPackages(queryableComponents);
      findings = results.flat();
    } catch (error) {
      osvFailed = queryableComponents.length;
      errors.push(error.message);
    }
    const intel = await CapybaraThreatIntel.enrichFindings(findings);
    errors.push(...intel.errors);
    const observedAt = new Date().toISOString();
    const normalized = CapybaraEvidence.attachAll(uniqueFindings(intel.findings), {
      observedAt,
      detectionMethod: "Matching declared SBOM package coordinates with OSV",
      confidence: "medium"
    }).map((finding) => ({
      ...finding,
      technicalEvidence: {
        ...finding.technicalEvidence,
        sbomFormat: parsed.format,
        versionStatus: "declared-unverified"
      }
    }));
    const confidenceFindings = CapybaraConfidence.assessAll(normalized);
    const prioritized = CapybaraRemediation.enrichAll(
      CapybaraRisk.prioritizeAll(confidenceFindings, { exposure: "sbom" }),
      observedAt
    );
    const coverage = CapybaraCoverage.build({
      mode: "sbom",
      sbom: { format: parsed.format, components: parsed.components.length },
      osv: { queries: queryableComponents.length, failed: osvFailed },
      threatIntel: {
        required: prioritized.some((finding) => /^CVE-\d{4}-\d+$/i.test(finding.id ?? "")),
        kev: intel.availability?.kev,
        epss: intel.availability?.epss
      }
    });
    CapybaraUI.renderComponents(componentsElement, parsed.components);
    showFindings(prioritized, parsed.components.length, 0, errors);
    CapybaraUI.renderCoverage(coverageElement, coverage);
    setReport({
      format: "capybara-sbom-report",
      version: 1,
      scannedAt: observedAt,
      scanner: "Capybara Vuln Check",
      sbomFormat: parsed.format,
      components: parsed.components,
      findings: prioritized,
      coverage,
      sourceErrors: errors
    });
    sbomStatus.textContent =
      `${parsed.format}: ${parsed.components.length} component(s), ${prioritized.length} advisory candidate(s). ` +
      "Versions are declared in the SBOM and have not been verified against a deployment.";
  } catch (error) {
    sbomStatus.textContent = error.message || "The SBOM could not be analyzed.";
  } finally {
    analyzeSbomButton.disabled = false;
  }
});

exportJsonButton.addEventListener("click", () => {
  if (currentReport) CapybaraReports.exportJson(currentReport);
});
exportCsvButton.addEventListener("click", () => {
  if (currentReport) {
    CapybaraReports.exportCsv(currentReport.findings ?? [], currentReport.tls ?? null);
  }
});
printReportButton.addEventListener("click", () => {
  if (!currentReport) return;
  if (CapybaraFindingsView.isActive(readFindingFilter())) {
    resetFindingFilter();
    renderFindingsSection();
  }
  window.print();
});
for (const control of [findingSearch, findingPriority, findingKevOnly]) {
  control.addEventListener("input", renderFindingsSection);
}
clearHistoryButton.addEventListener("click", async () => {
  if (!activePage) return;
  try {
    await CapybaraHistory.clear(activePage.url.origin);
    clearHistoryButton.disabled = true;
    await renderHistory(activePage.url.origin);
  } catch (error) {
    statusElement.textContent = `Could not clear history: ${error.message}`;
  }
});

scanButton.addEventListener("click", scanWebsite);
initializePopup();