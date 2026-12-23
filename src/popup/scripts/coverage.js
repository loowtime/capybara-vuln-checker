/* Builds a transparent per-run coverage report for the popup.
 * The result documents which passive sources ran completely, partially or not
 * at all. It is not a security score and never implies full vulnerability
 * coverage; missing sources keep the result explicitly incomplete.
 */
window.CapybaraCoverage = (() => {
  const STATE_LABELS = {
    complete: "Complete",
    partial: "Partial",
    unavailable: "Unavailable",
    skipped: "Skipped",
    unverified: "Unverified"
  };

  function entry(label, state, detail) {
    const normalized = Object.hasOwn(STATE_LABELS, state) ? state : "unavailable";
    return {
      label,
      state: normalized,
      statusLabel: STATE_LABELS[normalized],
      detail: typeof detail === "string" && detail.trim()
        ? detail.trim()
        : "No additional details."
    };
  }

  function count(value) {
    return Number.isInteger(value) && value >= 0 ? value : 0;
  }

  function headerCheck(headers) {
    const entries = headers && typeof headers === "object" && !Array.isArray(headers)
      ? Object.keys(headers).length
      : 0;
    return entries
      ? entry(
        "HTTP response headers",
        "complete",
        `Analyzed ${entries} selected response header(s) from the main page.`
      )
      : entry(
        "HTTP response headers",
        "unavailable",
        "No response headers were captured for analysis."
      );
  }

  function pageCheck(pageAnalysis) {
    return pageAnalysis === false
      ? entry(
        "Passive page analysis",
        "unavailable",
        "The DOM, forms, and loaded resources could not be analyzed during this run."
      )
      : entry(
        "Passive page analysis",
        "complete",
        "The DOM, forms, and already loaded resources were analyzed passively; no additional requests were sent."
      );
  }

  function tlsCheck(report) {
    if (!report || typeof report !== "object") {
      return entry(
        "TLS connection metadata",
        "skipped",
        "TLS metadata was not requested for this run."
      );
    }
    if (!report.available) {
      return entry(
        "TLS connection metadata",
        "unavailable",
        report.reason ?? "Firefox did not provide TLS metadata."
      );
    }
    const protocol = report.metadata?.protocolVersion ?? "Unknown protocol";
    const issues = Array.isArray(report.issues) ? report.issues.length : 0;
    return entry(
      "TLS connection metadata",
      "complete",
      `${protocol} analyzed; ${issues} TLS finding(s). Only the main page connection was checked.`
    );
  }

  function queryCheck(label, input, noun) {
    if (!input || typeof input !== "object") {
      return entry(label, "skipped", `${noun} was not queried during this run.`);
    }
    const queries = count(input.queries);
    const failed = Math.min(count(input.failed), queries);
    if (!queries) {
      return entry(
        label,
        "skipped",
        `No matching ${noun} query was possible; no requests were sent.`
      );
    }
    if (!failed) {
      return entry(label, "complete", `${queries} ${noun} quer${queries === 1 ? "y" : "ies"} completed without errors.`);
    }
    if (failed === queries) {
      return entry(
        label,
        "unavailable",
        `All ${queries} ${noun} quer${queries === 1 ? "y" : "ies"} failed; the result is incomplete.`
      );
    }
    return entry(
      label,
      "partial",
      `${failed} of ${queries} ${noun} quer${queries === 1 ? "y" : "ies"} failed; the result is incomplete.`
    );
  }

  function threatIntelCheck(input) {
    const label = "CISA KEV and FIRST EPSS";
    if (!input || input.required !== true) {
      return entry(
        label,
        "skipped",
        "No CVE IDs were available, so the feeds were not queried."
      );
    }
    const kev = input.kev === true;
    const epss = input.epss === true;
    if (kev && epss) {
      return entry(
        label,
        "complete",
        "The CISA KEV catalog and FIRST EPSS scores were queried successfully."
      );
    }
    if (!kev && !epss) {
      return entry(
        label,
        "unavailable",
        "CISA KEV and FIRST EPSS could not be queried; prioritization is based on CVSS and match confidence only."
      );
    }
    const missing = [!kev ? "CISA KEV" : null, !epss ? "FIRST EPSS" : null]
      .filter(Boolean);
    return entry(
      label,
      "partial",
      `${missing.join(" and ")} unavailable; the remaining signals were analyzed.`
    );
  }

  function advisoryCheck(input) {
    if (!input || typeof input !== "object") {
      return entry(
        "Curated advisory catalog",
        "skipped",
        "The local advisory catalog was not checked during this run."
      );
    }
    return entry(
      "Curated advisory catalog",
      "complete",
      `Checked ${count(input.matches)} candidate(s) from the locally maintained catalog; no external query was made.`
    );
  }

  function historyCheck(input) {
    if (!input || typeof input !== "object") {
      return entry(
        "Local scan history",
        "skipped",
        "Local history was not written during this run."
      );
    }
    if (input.state === "recorded") {
      return entry(
        "Local scan history",
        "complete",
        "Snapshot saved locally (up to 30 per website origin; not synced)."
      );
    }
    if (input.state === "failed") {
      return entry(
        "Local scan history",
        "unavailable",
        `The snapshot could not be saved: ${input.detail ?? "unknown error"}.`
      );
    }
    return entry(
      "Local scan history",
      "skipped",
      "Local history was not written during this run."
    );
  }

  function activeCheck(input) {
    if (!input || input.requested !== true) {
      return entry(
        "Opt-in low-impact HTTP checks",
        "skipped",
        "Not enabled; no additional website requests were sent."
      );
    }
    const requests = count(input.requests);
    const failed = Math.min(
      count(input.failed) + count(input.crawlParseFailures),
      requests
    );
    const maxRequests = count(input.maxRequests);
    const crawlPages = count(input.crawlPages);
    const maxCrawlPages = count(input.maxCrawlPages);
    const crawlDetails = maxCrawlPages
      ? ` Crawl: ${crawlPages} of at most ${maxCrawlPages} HTML pages, depth up to 2.`
      : "";
    const details =
      `${requests} of at most ${maxRequests} HTTP requests to the same origin;` +
      `${crawlDetails} robots.txt paths are not fetched; no cookies or credentials, payloads, form submissions, or followed redirects.`;
    if (!requests) {
      return entry(
        "Opt-in low-impact HTTP checks",
        "unavailable",
        "Checks were enabled, but no requests were made."
      );
    }
    const skipped = count(input.skippedUnsafeSourceMaps);
    const skippedDetail = skipped
      ? ` Skipped ${skipped} cross-origin or URL-authenticated source map reference(s).`
      : "";
    if (!failed) {
      return entry(
        "Opt-in low-impact HTTP checks",
        "complete",
        `${details}${skippedDetail}`
      );
    }
    if (failed === requests) {
      return entry(
        "Opt-in low-impact HTTP checks",
        "unavailable",
        `${failed} request(s) failed.${skippedDetail}`
      );
    }
    return entry(
      "Opt-in low-impact HTTP checks",
      "partial",
      `${failed} of ${requests} request(s) failed.${skippedDetail}`
    );
  }

  function sbomCheck(input) {
    if (!input || typeof input !== "object") {
      return entry(
        "SBOM import",
        "skipped",
        "No SBOM was analyzed."
      );
    }
    return entry(
      "SBOM import",
      "complete",
      `${input.format ?? "SBOM"} read locally; ${count(input.components)} component(s). The file was not uploaded.`
    );
  }

  function build(input = {}) {
    const source = input && typeof input === "object" && !Array.isArray(input) ? input : {};
    if (source.mode === "sbom") {
      return {
        checks: [
          sbomCheck(source.sbom),
          entry(
            "SBOM version data",
            "unverified",
            "Version data comes from the SBOM declaration and was not verified against a deployment."
          ),
          queryCheck("OSV package lookup", source.osv, "OSV"),
          threatIntelCheck(source.threatIntel)
        ]
      };
    }

    return {
      checks: [
        headerCheck(source.headers),
        pageCheck(source.pageAnalysis),
        tlsCheck(source.tls),
        activeCheck(source.activeChecks),
        queryCheck("NVD CPE lookup", source.nvd, "NVD"),
        queryCheck("OSV package lookup", source.osv, "OSV"),
        threatIntelCheck(source.threatIntel),
        advisoryCheck(source.advisory),
        historyCheck(source.history)
      ]
    };
  }

  return { build, STATE_LABELS };
})();
