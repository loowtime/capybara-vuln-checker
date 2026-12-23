
window.CapybaraRemediation = (() => {
  const SLA_DAYS = {
    critical: 1,
    high: 7,
    medium: 30,
    low: 90,
    unknown: null
  };

  function plan(finding, observedAt = new Date().toISOString()) {
    const level = finding.risk?.level ?? "unknown";
    const days = SLA_DAYS[level];

    const kevKnown = finding.kev === true ||
      finding.kev?.known === true;

    const confidence = finding.confidence ?? "unknown";
    const versionStatus =
      finding.technicalEvidence?.versionStatus ?? "unknown";

    let action = "Perform a manual security assessment.";

    if (kevKnown) {
      action = "Prioritize remediation of the known exploited vulnerability. Review vendor and patch guidance.";
    } else if (level === "critical") {
      action = "Assess immediately and remediate as soon as possible.";
    } else if (level === "high") {
      action = "Update promptly to a version verified as safe.";
    } else if (level === "medium") {
      action = "Schedule the update for the next maintenance window.";
    } else if (level === "low") {
      action = "Include the update in the regular maintenance cycle.";
    }

    const baseDate = new Date(observedAt);
    const dueDate = days === null || Number.isNaN(baseDate.getTime())
      ? null
      : new Date(
          baseDate.getTime() + days * 24 * 60 * 60 * 1000
        ).toISOString();

    const verificationRequired =
      confidence === "low" ||
      versionStatus.includes("unverified") ||
      versionStatus === "unknown";

    return {
      priority: level,
      slaDays: days,
      dueDate,
      action,
      verificationRequired,
      status: "open",
      basis: kevKnown
        ? "CISA KEV"
        : "Risk prioritization",
      note: verificationRequired
        ? "Detected version or installation status requires manual verification."
        : "Validate the fix after deployment."
    };
  }

  function enrichAll(findings, observedAt) {
    return findings.map((finding) => ({
      ...finding,
      remediation: plan(finding, observedAt)
    }));
  }

  return {
    plan,
    enrichAll,
    SLA_DAYS
  };
})();
