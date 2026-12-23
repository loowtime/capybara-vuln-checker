window.CapybaraUI = {
  renderTls(element, report, observedAt) {
    element.replaceChildren();
    const heading = document.createElement("h2");
    heading.textContent = "TLS connection";
    const result = document.createElement("div");
    result.className = "tls-result";
    const status = document.createElement("strong");
    status.textContent = report.label;
    result.append(status);

    if (report.reason) {
      const reason = document.createElement("p");
      reason.textContent = report.reason;
      result.append(reason);
    }

    if (report.metadata) {
      const metadata = report.metadata;
      const facts = document.createElement("dl");
      const entries = [
        ["Protocol", metadata.protocolVersion],
        ["Cipher suite", metadata.cipherSuite],
        ["Key exchange", metadata.keaGroupName],
        ["Signature", metadata.signatureSchemeName],
        ["HSTS reported by Firefox", metadata.hsts === null ? null : metadata.hsts ? "enabled" : "not enabled"],
        ["Certificate Transparency", metadata.certificateTransparencyStatus],
        ["Certificate", metadata.certificate?.subject],
        ["Issuer", metadata.certificate?.issuer],
        ["Valid from", metadata.certificate?.validity?.start],
        ["Valid until", metadata.certificate?.validity?.end],
        ["SHA-256 fingerprint", metadata.certificate?.fingerprintSha256]
      ];
      for (const [label, value] of entries) {
        if (value === null || value === undefined || value === "") continue;
        const term = document.createElement("dt");
        term.textContent = label;
        const description = document.createElement("dd");
        description.textContent = value;
        facts.append(term, description);
      }
      result.append(facts);
    }

    if (report.issues.length) {
      const list = document.createElement("ul");
      list.className = "tls-issues";
      for (const issue of report.issues) {
        const item = document.createElement("li");
        const title = document.createElement("strong");
        title.textContent = issue.title;
        const detail = document.createElement("span");
        detail.textContent = `: ${issue.detail}`;
        const source = document.createElement("small");
        source.textContent =
          ` · ${issue.source} · ${issue.confidence} · ${issue.observedAt}`;
        item.append(title, detail, source);
        const evidence = document.createElement("details");
        const evidenceSummary = document.createElement("summary");
        evidenceSummary.textContent = "Technical evidence";
        const evidenceValue = document.createElement("pre");
        evidenceValue.textContent = JSON.stringify(issue.technicalEvidence ?? {}, null, 2);
        evidence.append(evidenceSummary, evidenceValue);
        item.append(evidence);
        list.append(item);
      }
      result.append(list);
    } else if (report.available && report.metadata.state === "secure") {
      const summary = document.createElement("p");
      summary.textContent =
        "Firefox reported no TLS issues in the captured connection and certificate data. This is not a full TLS configuration test.";
      result.append(summary);
    }

    const timestamp = document.createElement("small");
    timestamp.textContent =
      `Source: ${report.source ?? "Firefox webRequest"} · ` +
      `Observed: ${new Date(observedAt).toLocaleString("en-US")} · ` +
      "main page connection only; no additional TLS connections";
    result.append(timestamp);
    element.append(heading, result);
  },

  renderComponents(element, components) {
    element.replaceChildren();
    const disclosure = document.createElement("details");
    disclosure.className = "section-disclosure";
    const summary = document.createElement("summary");
    summary.textContent = `Detected CMS, plugins, and libraries · ${components.length}`;
    disclosure.append(summary);

    if (!components.length) {
      const empty = document.createElement("p");
      empty.textContent =
        "No CMS or plugin versions were detected in generator metadata or loaded resources.";
      disclosure.append(empty);
      element.append(disclosure);
      return;
    }

    for (const component of components) {
      const item = document.createElement("div");
      item.className = "component-info";
      const title = document.createElement("strong");
      title.textContent = component.name;
      const details = document.createElement("p");
      details.textContent = `${component.category} · ${
        component.version ? `Version hint ${component.version} (unverified)` : "Version unknown"
      } · ${component.source} · Confidence: ${component.confidence ?? "unknown"}`;
      item.append(title, details);

      if (component.note) {
        const note = document.createElement("p");
        note.className = "assessment";
        note.textContent = component.note;
        item.append(note);
      }
      disclosure.append(item);
    }
    element.append(disclosure);
  },

  renderThirdParties(element, thirdParties) {
    element.replaceChildren();
    const items = Array.isArray(thirdParties) ? thirdParties : [];
    if (!items.length) return;

    const disclosure = document.createElement("details");
    disclosure.className = "section-disclosure";
    const summary = document.createElement("summary");
    summary.textContent = `Third-party resources · ${items.length} origin(s)`;
    const intro = document.createElement("p");
    intro.className = "third-party-intro";
    intro.textContent =
      "Aggregated from scripts, stylesheets, and frames that are already loaded. No additional requests were sent. Only the origin is shown, not the full path.";
    disclosure.append(summary, intro);

    for (const item of items) {
      const box = document.createElement("div");
      box.className = "third-party";
      const title = document.createElement("strong");
      title.textContent = item.origin;
      const detail = document.createElement("p");
      const missingSri = (item.scriptsWithoutSri ?? 0) + (item.stylesheetsWithoutSri ?? 0);
      const notes = [];
      if (missingSri) notes.push(`${missingSri} without SRI`);
      if (item.framesWithoutSandbox) {
        notes.push(`${item.framesWithoutSandbox} frame(s) without sandbox`);
      }
      detail.textContent =
        `${item.scripts} script(s) · ${item.stylesheets} stylesheet(s) · ${item.frames} frame(s)` +
        (notes.length ? ` · ${notes.join(" · ")}` : "");
      box.append(title, detail);
      disclosure.append(box);
    }
    element.append(disclosure);
  },

  renderCoverage(element, coverage) {
    element.replaceChildren();
    const checks = Array.isArray(coverage?.checks) ? coverage.checks : [];
    if (!checks.length) return;

    const disclosure = document.createElement("details");
    disclosure.className = "section-disclosure coverage";
    const summary = document.createElement("summary");
    summary.textContent = `Scan coverage and limitations · ${checks.length} check(s)`;
    const intro = document.createElement("p");
    intro.className = "coverage-intro";
    intro.textContent =
      "Shows which passive sources and queries were actually analyzed. Complete coverage does not confirm security; a source failure makes the result incomplete.";
    disclosure.append(summary, intro);

    for (const check of checks) {
      const item = document.createElement("div");
      item.className = `coverage-item coverage-${check.state}`;
      const head = document.createElement("div");
      head.className = "coverage-head";
      const label = document.createElement("strong");
      label.textContent = check.label;
      const state = document.createElement("span");
      state.className = "coverage-state";
      state.textContent = check.statusLabel;
      head.append(label, state);
      const detail = document.createElement("p");
      detail.textContent = check.detail;
      item.append(head, detail);
      disclosure.append(item);
    }
    element.append(disclosure);
  },

  renderServer(element, headers, inspection) {
    element.replaceChildren();
    const heading = document.createElement("h2");
    heading.textContent = "Detected services";
    element.append(heading);

    if (!inspection.products.length && !inspection.infrastructure.length) {
      const empty = document.createElement("p");
      empty.textContent = "No known services were detected in the captured response headers.";
      element.append(empty);
    }

    for (const product of inspection.products) {
      const box = document.createElement("div");
      box.className = "server-info";
      const topLine = document.createElement("div");
      topLine.className = "service-topline";
      const title = document.createElement("strong");
      title.textContent = product.name;
      const result = product.version ? inspection.results.get(product.name) : null;
      const state = document.createElement("span");
      state.className = "service-state";
      if (!product.version) {
        if (result?.error) {
          state.textContent = "NVD unavailable";
          state.classList.add("service-state-error");
        } else if (result?.totalResults > 0) {
          state.textContent = `NVD: ${result.totalResults} CVE(s) · version unknown`;
          if (result.highSeverityCount > 0) state.classList.add("service-state-warning");
        } else if (result) {
          state.textContent = "No exact NVD CPE match";
        } else {
          state.textContent = "Version unknown";
        }
      } else if (!product.cpe) {
        state.textContent = "No NVD lookup";
      } else if (result?.error) {
        state.textContent = "NVD unavailable";
        state.classList.add("service-state-error");
      } else if (!result) {
        state.textContent = "NVD lookup pending";
      } else {
        state.textContent = result.totalResults === 0
          ? "No exact NVD CPE match"
          : `NVD: ${result.totalResults} CVE(s) · ${result.highSeverityCount} > 8.0`;
        if (result.highSeverityCount > 0) state.classList.add("service-state-warning");
      }
      topLine.append(title, state);

      const detail = document.createElement("p");
      detail.textContent = product.version
        ? `${product.category} · version hint ${product.version} (unverified) · detected in ${product.source}`
        : product.versions?.length > 1
          ? `${product.category} · conflicting version hints (${product.versions.join(", ")}); no CVE lookup`
          : `${product.category} · service detected, but no unambiguous version number was found in the header.`;
      box.append(topLine, detail);

      if (product.raw && /\b(?:debian|ubuntu|alpine|red hat|rhel|centos)\b/i.test(product.raw)) {
        box.append(this.createNote(
          "Distribution package note",
          "Security fixes may be backported. An upstream version and an NVD match alone do not prove a vulnerability."
        ));
      }

      if (product.version || result?.error || result?.totalResults > 0) {
        let explanation;
        if (result?.error) {
          explanation = `NVD query failed: ${result.error}`;
        } else if (!product.version && result?.totalResults > 0) {
          explanation =
            `No version was detected. The NVD query without a version filter found ${result.totalResults} CVE candidate(s) for this product; ${result.findingsCount} were analyzed${result.truncated ? " before the configured limit" : ""}. Many may affect other versions. Treat each result as a lead only.`;
        } else if (!product.cpe) {
          explanation = "A version was detected, but no product profile is available for NVD lookup.";
        } else if (!result) {
          explanation = "No NVD lookup is available for this product version yet.";
        } else if (result.totalResults === 0) {
          explanation =
            "NVD did not associate CVEs with this exact product and version. This does not confirm that the software is current or secure; an advisory candidate may still appear in the CVE list.";
        } else if (result.truncated) {
          explanation =
            `${result.totalResults} CVEs in total; ${result.findingsCount} analyzed. ${result.highSeverityCount} have a CVSS score above 8.0.`;
        } else {
          explanation =
            `${result.totalResults} CVEs are associated with this product and version in NVD; ${result.highSeverityCount} have a CVSS score above 8.0. Check the affected version and vendor guidance for each result.`;
        }
        box.append(this.createNote("Assessment", explanation));
      }
      element.append(box);
    }

    if (inspection.infrastructure.length) {
      element.append(this.createNote(
        `Proxy/CDN hint · ${inspection.infrastructure.length}`,
        `${inspection.infrastructure.join(", ")}. The visible server may be a proxy or CDN rather than the origin server.`
      ));
    }

    if (Object.keys(headers).length) {
      const disclosure = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = "Show captured response headers";
      const list = document.createElement("ul");
      for (const [name, values] of Object.entries(headers)) {
        const item = document.createElement("li");
        item.textContent = `${name}: ${values.join(", ")}`;
        list.append(item);
      }
      disclosure.append(summary, list);
      element.append(disclosure);
    }
  },

  renderPosture(element, findings) {
    element.replaceChildren();
    const disclosure = document.createElement("details");
    disclosure.className = "section-disclosure";
    const heading = document.createElement("summary");
    heading.textContent = `Security checks · ${findings.length} finding(s)`;
    disclosure.append(heading);

    if (!findings.length) {
      const item = document.createElement("p");
      item.textContent =
        "No issues were detected by these checks. This is not a complete security audit.";
      disclosure.append(item);
      element.append(disclosure);
      return;
    }

    for (const finding of findings) {
      const item = document.createElement("details");
      item.className = `posture-item posture-${finding.level}`;
      const title = document.createElement("strong");
      title.textContent = `${finding.level === "warning" ? "Review" : "Finding"}: ${finding.title}`;
      const summary = document.createElement("summary");
      summary.append(title);
      const detail = document.createElement("p");
      detail.textContent = finding.detail;
      item.append(summary, detail);
      if (finding.technicalEvidence) {
        item.append(this.createEvidenceDisclosure(finding));
      }
      disclosure.append(item);
    }
    element.append(disclosure);
  },

  renderFindings(element, findings, queryCount, failedCount, sourceErrors = [], meta = {}) {
    const allFindings = Array.isArray(meta.allFindings) ? meta.allFindings : findings;
    element.replaceChildren();
    const heading = document.createElement("h2");
    heading.textContent = `CVE and advisory candidates · ${allFindings.length}`;
    element.append(heading);

    if (meta.filterActive) {
      const filterNote = document.createElement("p");
      filterNote.className = "filter-note";
      filterNote.textContent =
        `${findings.length} of ${allFindings.length} candidate(s) match the current filter. The report export still includes all findings.`;
      element.append(filterNote);
    }

    if (allFindings.length) {
      const priority = document.createElement("div");
      priority.className = "finding-priority";
      const rootHints = allFindings.filter((finding) =>
        finding.impactHints?.includes("Root or admin access mentioned in advisory")
      ).length;
      const remoteUnauthenticated = allFindings.filter((finding) =>
        finding.attackHints?.includes("Network vector") &&
        (finding.attackHints.includes("No privileges required") ||
          finding.attackHints.includes("No authentication required")) &&
        finding.attackHints.includes("No user interaction required")
      ).length;
      const highSeverity = allFindings.filter((finding) =>
        finding.score !== null && finding.score > 8
      ).length;
      const summary = document.createElement("strong");
      summary.textContent = "Triage indicators";
      const stats = document.createElement("p");
      stats.textContent =
        `Root/admin mentioned in advisory: ${rootHints} · ` +
        `Network, no credentials or interaction required: ${remoteUnauthenticated} · ` +
        `CVSS > 8.0: ${highSeverity}`;
      const caveat = document.createElement("small");
      caveat.textContent = "Text and CVSS indicators for prioritization, not proof of exploitability.";
      priority.append(summary, stats, caveat);
      element.append(priority);
    }

    if (!findings.length) {
      const empty = document.createElement("p");
      const note = document.createElement("details");
      note.className = "inline-note";
      const summary = document.createElement("summary");
      summary.textContent = allFindings.length ? "Adjust filters" : "Why are there no results?";
      const explanation = document.createElement("p");
      if (allFindings.length) {
        empty.textContent = "No results match the current filter";
        explanation.textContent =
          "Adjust the search, priority, or KEV filter to show candidates. The underlying findings and report export are unchanged.";
      } else if (queryCount === 0) {
        empty.textContent = "No CVE query was possible";
        explanation.textContent =
          "No exactly supported product version was detected. The service overview shows which detection is missing.";
      } else if (failedCount === queryCount && failedCount > 0) {
        empty.textContent = "All CVE queries failed";
        explanation.textContent =
          "No reliable CVE results are available. Open the source notes for error details.";
      } else if (failedCount > 0) {
        empty.textContent = "At least one query failed";
        explanation.textContent =
          "The result is incomplete. Open the details for the affected service to review the error.";
      } else {
        empty.textContent = "No CVE candidates found";
        explanation.textContent =
          "NVD, OSV, and the advisory catalog returned no candidates for the detected products. This does not mean the components are secure or up to date.";
      }
      note.append(summary, explanation);
      element.append(empty, note);
      if (sourceErrors.length) {
        element.append(this.createNote("CVE source errors", sourceErrors.join(" · ")));
      }
      return;
    }

    for (const finding of findings) {
      const article = document.createElement("details");
      article.className = "finding";
      const summary = document.createElement("summary");
      summary.className = "finding-heading";
      const link = document.createElement("a");
      link.href = finding.sourceUrl ??
        `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(finding.id)}`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = finding.id;

      const score = document.createElement("span");
      score.className = `score ${
        finding.score === null
          ? ""
          : finding.score >= 9
            ? "score-critical"
            : finding.score > 8
              ? "score-high"
              : ""
      }`;
      score.textContent = finding.score === null
        ? finding.severity
          ? `CVSS unavailable · ${finding.severity}`
          : "No CVSS score"
        : `${this.severityLabel(finding.score)} · ${finding.score.toFixed(1)} · ${finding.version}`;
      summary.append(link, score);

      const description = document.createElement("p");
      description.textContent = finding.description.length > 300
        ? `${finding.description.slice(0, 297)}…`
        : finding.description;
      const provenance = document.createElement("small");
      const published = finding.published
        ? ` · published ${new Date(finding.published).toLocaleDateString("en-US")}`
        : "";
      provenance.textContent =
        `${finding.product} ${finding.productVersion ?? "Version unknown"} · ${finding.status} · ${finding.source}${published}`;
      article.append(summary, description, provenance);

      const priority = document.createElement("span");
      priority.className = `risk-label risk-${finding.risk?.level ?? "unknown"}`;
      priority.textContent = `Priority: ${finding.risk?.level ?? "unknown"}`;
      article.append(priority);
      const exploitReferenceNote = this.createExploitReferenceNote(
        finding.technicalEvidence?.nvdExploitReferences
      );
      if (exploitReferenceNote) article.append(exploitReferenceNote);
      if (finding.matchConfidence) {
        const confidence = document.createElement("small");
        confidence.className = "match-confidence";
        confidence.textContent =
          `Match confidence: ${finding.matchConfidence.label} (${finding.matchConfidence.score}/100)`;
        article.append(confidence);
      }
      if (finding.risk?.decision) {
        const rationale = document.createElement("p");
        rationale.textContent = finding.risk.decision;
        article.append(rationale);
      }

      const cpeAssessment = finding.technicalEvidence?.cpeAssessment;
      if (cpeAssessment) {
        const cpeInfo = document.createElement("p");
        cpeInfo.className = "assessment";
        cpeInfo.textContent =
          `CPE match: ${cpeAssessment.score}/100 (${cpeAssessment.level}) · ` +
          cpeAssessment.reasons.join(" ");
        article.append(cpeInfo);
      }

      const hints = [...(finding.impactHints ?? []), ...(finding.attackHints ?? [])];
      if (hints.length) {
        const badges = document.createElement("ul");
        badges.className = "finding-hints";
        for (const hint of hints) {
          const badge = document.createElement("li");
          badge.textContent = hint;
          badges.append(badge);
        }
        article.append(badges);
      }

      if (finding.assessment) {
        const assessment = document.createElement("p");
        assessment.className = "assessment";
        assessment.textContent = finding.assessment;
        article.append(assessment);
      }
      if (finding.epss) {
        const epss = document.createElement("p");
        epss.textContent =
          `FIRST EPSS: ${(finding.epss.score * 100).toFixed(2)}% exploitation probability` +
          `${finding.epss.percentile === null ? "" : ` · percentile ${(finding.epss.percentile * 100).toFixed(1)}%`}` +
          `${finding.epss.date ? ` · as of ${finding.epss.date}` : ""}`;
        article.append(epss);
      }
      if (finding.kev) {
        const kev = document.createElement("p");
        kev.textContent = finding.kev.known
          ? `CISA KEV: known exploited${finding.kev.dateAdded ? ` · added ${finding.kev.dateAdded}` : ""}${finding.kev.knownRansomwareCampaignUse ? ` · ransomware campaign use: ${finding.kev.knownRansomwareCampaignUse}` : ""}`
          : "CISA KEV: not listed in the retrieved catalog";
        article.append(kev);
      }
      if (finding.risk?.reasons?.length) {
        const reasons = document.createElement("ul");
        reasons.className = "risk-reasons";
        for (const reason of finding.risk.reasons) {
          const item = document.createElement("li");
          item.textContent = reason;
          reasons.append(item);
        }
        article.append(reasons);
      }
      const recommendation = document.createElement("p");
      recommendation.className = "recommendation";
      recommendation.textContent = finding.remediation
        ? `${finding.remediation.action} ${finding.remediation.verificationRequired ? "Version or installation verification required." : "Verify the fix after deployment."}${finding.remediation.dueDate ? ` Target date: ${new Date(finding.remediation.dueDate).toLocaleDateString("en-US")}.` : ""}`
        : finding.recommendation ??
          (finding.kev?.known
            ? "Prioritize vendor guidance and available security updates; verify the deployed version and possible backports."
            : "Review the vendor advisory, affected and fixed versions, and deployed patch level before choosing a remediation.");
      article.append(recommendation);
      if (finding.technicalEvidence) article.append(this.createEvidenceDisclosure(finding));
      if (finding.relatedIds?.length) {
        const aliases = document.createElement("small");
        aliases.textContent = `Additional advisory IDs: ${finding.relatedIds.join(", ")}`;
        article.append(aliases);
      }
      element.append(article);
    }

    element.append(this.createNote(
      "Interpreting CVE findings",
      "NVD, OSV, and advisory matches are candidates, not proof of a vulnerable installation. Version hints from asset URLs are uncertain. Check package versions, vendor advisories, distribution patches, and configuration."
    ));
    if (sourceErrors.length) {
      element.append(this.createNote("CVE source errors", sourceErrors.join(" · ")));
    }
  },

  renderHistory(element, change) {
    element.replaceChildren();
    const disclosure = document.createElement("details");
    disclosure.className = "section-disclosure";
    const summary = document.createElement("summary");
    summary.textContent = "Local scan history";
    disclosure.append(summary);
    const text = document.createElement("p");
    if (!change) {
      text.textContent = "No history is available for this website yet. Only short snapshots are stored locally.";
    } else if (change.baseline) {
      text.textContent = `Local history available · last scan ${new Date(change.scannedAt).toLocaleString("en-US")}.`;
    } else {
      text.textContent =
        `${change.newFindings.length} new · ${change.resolvedFindings.length} resolved CVE(s), ` +
        `${change.versionChanges.length} version change(s), ${change.headerChanges.length} header change(s), ` +
        `${change.tlsChanges?.length ?? 0} TLS change(s).`;
    }
    disclosure.append(text);
    if (change && !change.baseline) {
      const lists = [
        ["New CVE candidates", change.newFindings],
        ["Resolved candidates", change.resolvedFindings],
        ["Version changes", change.versionChanges.map((item) =>
          `${item.component}: ${item.from ?? "unknown"} → ${item.to ?? "unknown"}`
        )],
        ["Changed security headers", change.headerChanges]
      ];
      if (change.tlsChanges?.length) {
        lists.push(["Changed TLS properties", change.tlsChanges.map((item) =>
          `${item.field}: ${item.from ?? "unknown"} → ${item.to ?? "unknown"}`
        )]);
      }
      for (const [title, values] of lists) {
        if (!values.length) continue;
        const note = document.createElement("p");
        note.textContent = `${title}: ${values.map((item) =>
          typeof item === "string" ? item : item.id
        ).join(", ")}`;
        disclosure.append(note);
      }
      if (change.previousScanAt) {
        const timestamp = document.createElement("small");
        timestamp.textContent = `Compared with ${new Date(change.previousScanAt).toLocaleString("en-US")}`;
        disclosure.append(timestamp);
      }
    }
    element.append(disclosure);
  },

  createEvidenceDisclosure(finding) {
    const disclosure = document.createElement("details");
    disclosure.className = "evidence-disclosure";
    const summary = document.createElement("summary");
    summary.textContent = "Evidence and technical details";
    const facts = document.createElement("dl");
    const entries = [
      ["Source", finding.source],
      ["Detection", finding.detectionMethod],
      ["Observed", finding.observedAt],
      ["Confidence", finding.confidence],
      ["Other sources", finding.relatedSources?.filter((source) => source !== finding.source).join(", ") || "None"]
    ];
    for (const [label, value] of entries) {
      const term = document.createElement("dt");
      term.textContent = label;
      const description = document.createElement("dd");
      description.textContent = value ?? "Unknown";
      facts.append(term, description);
    }
    const raw = document.createElement("pre");
    raw.textContent = JSON.stringify(finding.technicalEvidence ?? {}, null, 2);
    disclosure.append(summary, facts, raw);
    return disclosure;
  },

  createExploitReferenceNote(references) {
    const links = (Array.isArray(references) ? references : []).flatMap((referenceUrl) => {
      try {
        const url = new URL(referenceUrl);
        if (url.protocol !== "https:" || url.username || url.password) return [];
        const link = document.createElement("a");
        link.href = url.href;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = url.hostname;
        link.setAttribute("aria-label", `Open exploit reference at ${url.hostname}`);
        return [link];
      } catch {
        return [];
      }
    });
    if (!links.length) return null;

    const note = document.createElement("p");
    note.className = "finding-exploit-references";
    note.append("NVD exploit reference(s), not independently verified: ");
    links.forEach((link, index) => {
      if (index) note.append(", ");
      note.append(link);
    });
    return note;
  },

  createNote(title, text) {
    const disclosure = document.createElement("details");
    disclosure.className = "inline-note";
    const summary = document.createElement("summary");
    summary.textContent = title;
    const detail = document.createElement("p");
    detail.textContent = text;
    disclosure.append(summary, detail);
    return disclosure;
  },

  severityLabel(score) {
    if (score >= 9) return "Critical";
    if (score >= 7) return "High";
    if (score >= 4) return "Medium";
    return "Low";
  }
};