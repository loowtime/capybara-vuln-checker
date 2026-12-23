window.CapybaraRisk = {
  prioritize(finding, context = {}) {
    const reasons = [];
    const score = typeof finding.score === "number" ? finding.score : null;
    const epss = typeof finding.epss?.score === "number" ? finding.epss.score : null;
    const kev = finding.kev === true || finding.kev?.known === true;
    const kevKnown = kev || finding.kev === false || finding.kev?.known === false;
    const confidence = finding.confidence ?? "unknown";
    const matchConfidence = finding.matchConfidence?.level ?? "unknown";
    const networkReachable = finding.attackHints?.includes("Network vector") ?? false;
    const observedInBrowser = context.exposure === "browser-observed";
    const exploitReferences = finding.technicalEvidence?.nvdExploitReferences;
    const hasExploitReference = Array.isArray(exploitReferences) &&
      exploitReferences.some((url) => typeof url === "string");

    if (kev) reasons.push("CISA lists this CVE in its Known Exploited Vulnerabilities catalog.");
    if (hasExploitReference) {
      reasons.push(
        "NVD lists at least one reference tagged as an exploit; availability and functionality are unverified."
      );
    }
    if (epss !== null) {
      reasons.push(`FIRST EPSS estimates an exploitation probability of ${(epss * 100).toFixed(2)}%.`);
    }
    if (score !== null) reasons.push(`CVSS ${finding.version ?? ""} scores the vulnerability at ${score.toFixed(1)}.`);
    if (networkReachable) reasons.push("The CVSS vector indicates network access.");
    if (observedInBrowser) reasons.push("The affected component was observed in the browser; this does not prove public reachability.");
    reasons.push(`Detection confidence: ${confidence}.`);
    if (finding.matchConfidence) {
      reasons.push(`Match confidence: ${finding.matchConfidence.level} (${finding.matchConfidence.score}/100), not proof of vulnerability.`);
    }

    let level = "unknown";
    const weakMatch = confidence === "low" ||
      matchConfidence === "low" ||
      matchConfidence === "unknown";
    if (kev && networkReachable && !weakMatch) {
      level = "critical";
    } else if (kev) {
      level = weakMatch ? "medium" : "high";
      if (weakMatch) reasons.push("The KEV status remains relevant, but a weak component or version match lowers the immediate triage priority.");
    } else if (score !== null && score >= 9 && !weakMatch) {
      level = "high";
    } else if (
      ((score !== null && score >= 7 && (epss === null || epss >= 0.01)) ||
        (epss !== null && epss >= 0.1 && networkReachable)) &&
      !weakMatch
    ) {
      level = "high";
    } else if ((score !== null && score >= 4) || (epss !== null && epss >= 0.01)) {
      level = "medium";
      if (weakMatch) {
        level = "low";
        reasons.push("A weak component or version match lowers priority until verified.");
      }
    } else if (score !== null || epss !== null || kevKnown) {
      level = "low";
    }

    if (score === null && epss === null && !kevKnown) {
      reasons.push("Quantitative CVSS, EPSS, and KEV data are unavailable for this assessment.");
    }
    const decision = level === "critical"
      ? "KEV status, a network attack vector, and sufficient match confidence."
      : level === "high"
        ? "High CVSS or EPSS signal, or KEV status, with sufficient match confidence."
        : level === "medium"
          ? "Moderate CVSS or EPSS signal, or KEV status with a weak product or version match."
          : level === "low"
            ? "Measurable data is available, but the medium-priority thresholds are not met or the match is weak."
            : "Reliable CVSS, EPSS, and KEV data is unavailable for this assessment.";
    return { level, reasons, decision, observedInBrowser };
  },

  prioritizeAll(findings, context = {}) {
    return findings.map((finding) => ({
      ...finding,
      risk: this.prioritize(finding, context)
    })).sort((left, right) => {
      const order = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
      return Number(right.kev === true || right.kev?.known === true) -
        Number(left.kev === true || left.kev?.known === true) ||
      (order[left.risk.level] ?? 4) - (order[right.risk.level] ?? 4) ||
      Number(Array.isArray(right.technicalEvidence?.nvdExploitReferences) &&
        right.technicalEvidence.nvdExploitReferences.length > 0) -
      Number(Array.isArray(left.technicalEvidence?.nvdExploitReferences) &&
        left.technicalEvidence.nvdExploitReferences.length > 0) ||
      (right.score ?? -1) - (left.score ?? -1);
    });
  }
};
