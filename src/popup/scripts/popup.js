const authorizationCheckbox = document.querySelector("#authorized");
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

authorizationCheckbox.addEventListener("change", () => {
  scanButton.disabled = !authorizationCheckbox.checked || !activePage;
});

async function getActiveWebTab() {
  const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) {
    throw new Error("Der aktive Tab konnte nicht gefunden werden.");
  }
  const url = new URL(tab.url);
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Nur normale HTTP- und HTTPS-Websites können geprüft werden.");
  }
  return { tab, url };
}

async function initializePopup() {
  try {
    activePage = await getActiveWebTab();
    scanButton.disabled = !authorizationCheckbox.checked;
    await renderHistory(activePage.url.origin);
  } catch (error) {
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

// Opt-in-Verifikation: max. 6 Head-/GET-Anfragen an die geprüfte Site.
async function runActiveChecks(origin, sourceMapHints) {
  const findings = [];
  let requests = 0;
  try {
    requests += 1;
    const response = await fetch(`${origin}/.well-known/security.txt`);
    if (response.ok) {
      const lines = (await response.text())
        .split("\n")
        .filter((line) => /^(?:Contact|Policy|Preferred-Languages):/i.test(line.trim()))
        .slice(0, 5);
      findings.push({
        level: "info",
        title: "security.txt gefunden",
        detail: `Die Site stellt /.well-known/security.txt bereit.${lines.length ? ` Felder: ${lines.join(" | ")}` : ""}`,
        source: "Aktive Verifikation (Opt-in)",
        detectionMethod: "Abruf von /.well-known/security.txt nach ausdrücklicher Zustimmung",
        confidence: "high",
        technicalEvidence: { request: "GET /.well-known/security.txt", statusCode: response.status, fields: lines }
      });
    } else {
      findings.push({
        level: "info",
        title: "security.txt nicht verfügbar",
        detail: `/.well-known/security.txt antwortet mit HTTP ${response.status}. Eine security.txt erleichtert das Melden von Sicherheitsproblemen, ist aber freiwillig.`,
        source: "Aktive Verifikation (Opt-in)",
        detectionMethod: "Abruf von /.well-known/security.txt nach ausdrücklicher Zustimmung",
        confidence: "high",
        technicalEvidence: { request: "GET /.well-known/security.txt", statusCode: response.status }
      });
    }
  } catch (error) {
    requests -= 1;
    findings.push({
      level: "info",
      title: "security.txt nicht prüfbar",
      detail: `Der Abruf schlug fehl: ${error.message}`,
      source: "Aktive Verifikation (Opt-in)",
      confidence: "low"
    });
  }

  const mapHints = (Array.isArray(sourceMapHints) ? sourceMapHints : []).slice(0, 5);
  for (const hint of mapHints) {
    if (requests >= 6) break;
    requests += 1;
    let mapUrl;
    try {
      mapUrl = new URL(hint, origin).href;
    } catch {
      continue;
    }
    try {
      let mapResponse = await fetch(mapUrl, { method: "HEAD" });
      if (!mapResponse.ok) {
        mapResponse = await fetch(mapUrl);
      }
      if (mapResponse.ok) {
        findings.push({
          level: "warning",
          title: "Source-Map öffentlich ausgeliefert",
          detail: `Die Source-Map unter ${mapUrl} ist öffentlich abrufbar. Original-Quellcode und interne Struktur sind dadurch offen zugänglich; Source-Maps aus Produktion entfernen.`,
          source: "Aktive Verifikation (Opt-in)",
          detectionMethod: "Head-/GET-Prüfung einer im DOM referenzierten Source-Map nach ausdrücklicher Zustimmung",
          confidence: "high",
          technicalEvidence: { request: `GET ${mapUrl}`, statusCode: mapResponse.status }
        });
      } else {
        findings.push({
          level: "info",
          title: "Source-Map nicht öffentlich ausgeliefert",
          detail: `Die referenzierte Source-Map (${mapUrl}) antwortet mit HTTP ${mapResponse.status} — im Produktionsdeployment vermutlich korrekt entfernt.`,
          source: "Aktive Verifikation (Opt-in)",
          detectionMethod: "Head-/GET-Prüfung einer im DOM referenzierten Source-Map nach ausdrücklicher Zustimmung",
          confidence: "medium",
          technicalEvidence: { request: mapUrl, statusCode: mapResponse.status }
        });
      }
    } catch (error) {
      findings.push({
        level: "info",
        title: "Source-Map nicht prüfbar",
        detail: `Der Abruf von ${mapUrl} schlug fehl: ${error.message}`,
        source: "Aktive Verifikation (Opt-in)",
        confidence: "low"
      });
    }
  }
  return findings;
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
    ? `${visible.length} von ${findingsState.findings.length} Kandidat(en) sichtbar.`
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
  scanButton.disabled = true;
  statusElement.textContent = "Antwort-Header werden gelesen …";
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

  try {
    if (!activePage) {
      throw new Error("Kein prüfbarer Website-Tab gefunden. Öffne das Popup erneut.");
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
      throw new Error("Firefox benötigt die Berechtigung „Scripting“ für die passive Seitenanalyse.");
    }
    if (!(await browser.permissions.contains({ origins: hostOrigins }))) {
      throw new Error("Firefox benötigt die Website-Berechtigung, um Antwort-Header zu lesen.");
    }
    const captureTls = url.protocol === "https:" &&
      await browser.permissions.contains({ permissions: ["webRequestBlocking"] });

    const pageInspection = await CapybaraDetection.inspectActivePage(tab.id);

    statusElement.textContent = captureTls
      ? "Seite wird einmal neu geladen; Response-Header und TLS-Verbindungsdaten werden passiv erfasst …"
      : "Seite wird einmal neu geladen, um den Server-Header passiv zu lesen …";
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
      detectionMethod: "Auswertung der ausgehandelten TLS-Verbindung und des Leaf-Zertifikats im Hauptseiten-Request",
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
        `NVD-Abfrage ${index + 1} von ${queryable.length}: ${product.name} ${product.version} …`;
      try {
        const result = await CapybaraNvd.fetchProductCves(product.cpe);
        inspection.results.set(product.name, {
          totalResults: result.totalResults,
          findingsCount: result.findings.length,
          truncated: result.truncated,
          highSeverityCount: result.highSeverityCount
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

    // Produkte ohne erkennbare Version: ein Wildcard-NVD-Abgleich als unbestätigte Kandidaten.
    const wildcardProducts = inspection.products.filter((product) =>
      !product.version && product.wildcardCpe
    );
    for (const [index, product] of wildcardProducts.entries()) {
      statusElement.textContent =
        `NVD-Abgleich ohne Version ${index + 1} von ${wildcardProducts.length}: ${product.name} …`;
      try {
        const result = await CapybaraNvd.fetchProductCves(product.wildcardCpe, { maxPages: 1 });
        inspection.results.set(product.name, {
          totalResults: result.totalResults,
          findingsCount: result.findings.length,
          truncated: result.truncated,
          highSeverityCount: result.highSeverityCount,
          versionUnknown: true
        });
        findings.push(...result.findings.map((finding) => ({
          ...finding,
          product: product.name,
          productVersion: "unbekannt",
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
        `OSV-Abfrage ${index + 1} von ${osvComponents.length}: ${component.name} ${component.version} …`;
      try {
        findings.push(...await CapybaraOsv.lookupPackage(component));
      } catch (error) {
        osvFailed += 1;
        sourceErrors.push(`${component.name}: ${error.message}`);
      }
    }

    statusElement.textContent = "CISA KEV und FIRST EPSS werden abgeglichen …";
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
    const activeChecks = [];
    if (activeChecksElement.checked) {
      statusElement.textContent =
        "Aktive Verifikation: security.txt und Source-Maps werden geprüft …";
      activeChecks.push(...await runActiveChecks(url.origin, pageInspection.sourceMapHints ?? []));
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
      ...activeChecks
    ].map((finding) => CapybaraEvidence.attach({
      ...finding,
      source: finding.source ?? "Passive HTTP-Header-/DOM-Prüfung",
      detectionMethod: finding.detectionMethod ?? "Header-/DOM-Auswertung ohne zusätzliche Website-Anfragen",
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
      sourceErrors.push(`Lokale Historie: ${error.message}`);
      renderFindingsSection();
    }

    const advisoryMatches = allFindings.filter((finding) =>
      finding.source === "Kuratiertes Advisory" ||
      finding.relatedSources?.includes("Kuratiertes Advisory")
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
      history: historyState
    });
    CapybaraUI.renderCoverage(coverageElement, coverage);

    const highCount = allFindings.filter((finding) =>
      ["kritisch", "hoch"].includes(finding.risk.level)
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
      `${inspection.products.length + components.length} Komponente(n), ${allFindings.length} CVE-Kandidat(en), ` +
      `${highCount} mit hoher/kritischer Priorität` +
      `${failed ? `; ${failed} NVD-Abfrage(n) fehlgeschlagen` : ""}` +
      `${sourceErrors.length ? `; ${sourceErrors.length} Quellen-/Speicherhinweis(e)` : ""}.`;
  } catch (error) {
    statusElement.textContent =
      error.message || "Die Server-Version konnte nicht geprüft werden.";
  } finally {
    scanButton.disabled = !authorizationCheckbox.checked || !activePage;
  }
}

sbomFileInput.addEventListener("change", () => {
  const file = sbomFileInput.files?.[0];
  const validSize = file && file.size <= 5 * 1024 * 1024;
  analyzeSbomButton.disabled = !validSize;
  sbomStatus.textContent = !file
    ? ""
    : validSize
      ? `${file.name} ausgewählt · lokal verarbeitet`
      : "SBOM überschreitet die Grenze von 5 MiB.";
});

analyzeSbomButton.addEventListener("click", async () => {
  const file = sbomFileInput.files?.[0];
  if (!file) return;
  analyzeSbomButton.disabled = true;
  sbomStatus.textContent = "SBOM wird lokal eingelesen …";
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
      detectionMethod: "Abgleich deklarierter SBOM-Paketkoordinaten mit OSV",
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
      `${parsed.format}: ${parsed.components.length} Komponente(n), ${prioritized.length} Advisory-Kandidat(en). ` +
      "Versionsangaben sind SBOM-Deklarationen und nicht gegen ein Deployment verifiziert.";
  } catch (error) {
    sbomStatus.textContent = error.message || "SBOM konnte nicht analysiert werden.";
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
    statusElement.textContent = `Verlauf konnte nicht gelöscht werden: ${error.message}`;
  }
});

scanButton.addEventListener("click", scanWebsite);
initializePopup();