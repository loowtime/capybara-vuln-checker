window.CapybaraNvd = (() => {
  const advisoryWatchlist = [
    {
      id: "CVE-2026-60137",
      product: "WordPress",
      score: 5.9,
      cvss: "CVSS 3.1",
      status: "Analyzed",
      description: "SQL injection risk in WP_Query due to insufficient sanitization of author__not_in.",
      versionRanges: [
        ["6.8.0", "6.8.6"],
        ["6.9.0", "6.9.5"],
        ["7.0.0", "7.0.2"]
      ]
    },
    {
      id: "CVE-2026-63030",
      product: "WordPress",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Analyzed",
      description: "REST API batch route confusion combined with CVE-2026-60137.",
      versionRanges: [
        ["6.9.0", "6.9.5"],
        ["7.0.0", "7.0.2"]
      ]
    },
    {
      id: "CVE-2026-109618",
      product: "PHP",
      score: 9.2,
      cvss: "CVSS 4.0",
      status: "Analyzed",
      description: "Improper handling of out-of-memory conditions may leave request memory in an unsafe state.",
      versionRanges: [
        ["7.3.0", "8.2.35"],
        ["8.3.0", "8.3.36"],
        ["8.4.0", "8.4.27"],
        ["8.5.0", "8.5.12"]
      ]
    },
    {
      id: "CVE-2026-109619",
      product: "PHP",
      score: 9.2,
      cvss: "CVSS 4.0",
      status: "Analyzed",
      description: "Improper global state handling may reference request memory after it has been freed.",
      versionRanges: [
        ["5.4.0", "8.2.35"],
        ["8.3.0", "8.3.36"],
        ["8.4.0", "8.4.27"],
        ["8.5.0", "8.5.12"]
      ]
    },
    {
      id: "CVE-2025-12057",
      product: "WordPress plugin: waveplayer",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Deferred",
      description: "Missing authorization and file validation checks in the WavePlayer plugin.",
      slug: ["waveplayer"],
      affected: "Versions before 3.8.0",
      versionRange: ["0", "3.8.0"]
    },
    {
      id: "CVE-2020-36847",
      product: "WordPress plugin: simple-file-list",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Analyzed",
      description: "The Simple File List plugin is affected by remote code execution through version 4.2.2.",
      slug: ["simple-file-list"],
      affected: "Versions through 4.2.2",
      versionRange: ["0", "4.2.3"]
    },
    {
      id: "CVE-2025-13486",
      product: "WordPress plugin: acf-extended",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Deferred",
      description: "Remote code execution in the Advanced Custom Fields: Extended plugin.",
      slug: ["acf-extended"],
      affected: "Versions 0.9.0.5 through 0.9.1.1",
      versionRange: ["0.9.0.5", "0.9.1.2"]
    },
    {
      id: "CVE-2025-6389",
      product: "WordPress plugin: sneeit-framework",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Deferred",
      description: "Remote code execution in the Sneeit Framework plugin.",
      slug: ["sneeit-framework", "sneeit"],
      affected: "Versions through 8.3",
      versionRange: ["0", "8.4"]
    },
    {
      id: "CVE-2026-48907",
      product: "Joomla JCE",
      score: 10.0,
      cvss: "CVSS 4.0",
      status: "Analyzed",
      description: "A JCE editor vulnerability may allow unauthorized profile creation and upload of executable code.",
      slug: ["jce"],
      affected: "Check the vendor advisory to identify affected JCE versions."
    }
  ];

  function getCvss(metrics) {
    if (!metrics || typeof metrics !== "object" || Array.isArray(metrics)) return null;
    const sources = [
      ["CVSS 4.0", metrics.cvssMetricV40],
      ["CVSS 3.1", metrics.cvssMetricV31],
      ["CVSS 3.0", metrics.cvssMetricV30],
      ["CVSS 2.0", metrics.cvssMetricV2]
    ];
    for (const [version, entries] of sources) {
      if (!Array.isArray(entries) || !entries.length) continue;
      const metric = entries.find((entry) => entry?.type === "Primary") ?? entries[0];
      if (!metric?.cvssData || typeof metric.cvssData !== "object") continue;
      const score = metric.cvssData?.baseScore;
      if (typeof score === "number") {
        return {
          score,
          version,
          vectorString: metric.cvssData?.vectorString ?? null
        };
      }
    }
    return null;
  }

  function assessImpact(description) {
    const text = description ?? "";
    const hints = [];
    if (/\bprivilege escalation\b|\b(?:escalate|elevate)(?:s|d)? (?:user )?privileges?\b/i.test(text)) {
      hints.push("Privilege escalation mentioned in advisory");
    }
    if (
      /\b(?:root|superuser|administrator|administrative|admin)\s+(?:access|privileges?|rights?)\b|\b(?:gain|obtain|achieve|escalate|elevate)(?:s|d)?\s+(?:to\s+)?(?:root|superuser|administrator|admin)\b|\b(?:execute|run)(?:s|ning)?\s+(?:arbitrary\s+)?(?:code|commands?)\s+as\s+root\b/i.test(text)
    ) {
      hints.push("Root or admin access mentioned in advisory");
    }
    return hints;
  }

  function getAttackHints(vectorString) {
    if (!vectorString) return [];
    const metrics = new Map(
      vectorString.split("/").filter((part) => part.includes(":")).map((part) => {
        const [name, value] = part.split(":");
        return [name, value];
      })
    );
    const hints = [];
    const attackVector = {
      N: "Network vector",
      A: "Adjacent network",
      L: "Local access required",
      P: "Physical access required"
    }[metrics.get("AV")];
    if (attackVector) hints.push(attackVector);
    if (metrics.get("PR") === "N") hints.push("No privileges required");
    else if (metrics.get("Au") === "N") hints.push("No authentication required");
    if (metrics.get("UI") === "N") hints.push("No user interaction required");
    return hints;
  }

  function getExploitReferences(references) {
    const urls = new Set();
    for (const reference of Array.isArray(references) ? references : []) {
      if (
        !Array.isArray(reference?.tags) ||
        !reference.tags.some((tag) => typeof tag === "string" && tag.toLowerCase() === "exploit") ||
        typeof reference.url !== "string" ||
        reference.url.length > 2048
      ) continue;
      try {
        const url = new URL(reference.url);
        if (url.protocol !== "https:" || url.username || url.password) continue;
        urls.add(url.href);
        if (urls.size === 5) break;
      } catch {
        continue;
      }
    }
    return [...urls];
  }

  function compareVersions(left, right) {
    const parse = (version) => {
      const match = String(version).trim().replace(/^v/i, "").match(
        /^(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/
      );
      return match
        ? {
          core: match[1].split(".").map((part) => Number(part)),
          prerelease: match[2]?.split(".") ?? null
        }
        : null;
    };
    const a = parse(left);
    const b = parse(right);
    if (!a || !b) return null;
    for (let index = 0; index < Math.max(a.core.length, b.core.length); index += 1) {
      const difference = (a.core[index] ?? 0) - (b.core[index] ?? 0);
      if (difference) return Math.sign(difference);
    }

    if (!a.prerelease && !b.prerelease) return 0;
    if (!a.prerelease) return 1;
    if (!b.prerelease) return -1;
    for (let index = 0; index < Math.max(a.prerelease.length, b.prerelease.length); index += 1) {
      if (a.prerelease[index] === undefined) return -1;
      if (b.prerelease[index] === undefined) return 1;
      const leftPart = a.prerelease[index];
      const rightPart = b.prerelease[index];
      if (leftPart === rightPart) continue;
      const leftNumeric = /^\d+$/.test(leftPart);
      const rightNumeric = /^\d+$/.test(rightPart);
      if (leftNumeric && rightNumeric) {
        return Math.sign(Number(leftPart) - Number(rightPart));
      }
      if (leftNumeric !== rightNumeric) return leftNumeric ? -1 : 1;
      return leftPart < rightPart ? -1 : 1;
    }
    return 0;
  }

  function versionIsAffected(version, advisory) {
    if (!version || !advisory || typeof advisory !== "object") return false;
    if (advisory.versionRanges !== undefined) {
      if (
        !Array.isArray(advisory.versionRanges) ||
        advisory.versionRanges.some((range) =>
          !Array.isArray(range) || range.length !== 2 ||
          range.some((bound) => typeof bound !== "string")
        )
      ) return null;
      const comparisons = advisory.versionRanges.map(([firstAffected, fixed]) => [
        compareVersions(version, firstAffected),
        compareVersions(version, fixed)
      ]);
      if (comparisons.some(([start, end]) => start === null || end === null)) return null;
      return comparisons.some(([start, end]) => start >= 0 && end < 0);
    }
    if (advisory.versionRange !== undefined) {
      if (
        !Array.isArray(advisory.versionRange) ||
        advisory.versionRange.length !== 2 ||
        advisory.versionRange.some((bound) => typeof bound !== "string")
      ) return null;
      const start = compareVersions(version, advisory.versionRange[0]);
      const end = compareVersions(version, advisory.versionRange[1]);
      return start === null || end === null ? null : start >= 0 && end < 0;
    }
    return false;
  }

  function splitCpeFields(value) {
    if (typeof value !== "string" || !value.startsWith("cpe:2.3:")) return null;
    const fields = value.split(":");
    return fields.length === 13 ? fields : null;
  }

  /* Evaluates NVD configuration cpeMatch version bounds against the detected
   * version. Ignores AND/OR node logic: any product-matching criterion that
   * is satisfied marks the CVE as potentially applicable.
   */
  function evaluateVersionCriteria(configurations, queryCpe, detectedVersion) {
    const reasons = [];
    const queryFields = splitCpeFields(queryCpe);
    if (!queryFields) {
      return { state: "unknown", matchedCriteria: [], reasons: ["Query CPE could not be parsed."] };
    }

    const matches = [];
    for (const configuration of Array.isArray(configurations) ? configurations : []) {
      for (const node of Array.isArray(configuration?.nodes) ? configuration.nodes : []) {
        for (const match of Array.isArray(node?.cpeMatch) ? node.cpeMatch : []) {
          if (typeof match?.criteria !== "string") continue;
          if (match.vulnerable === false) continue;
          const fields = splitCpeFields(match.criteria);
          if (!fields) continue;
          if (
            fields[3].toLowerCase() !== queryFields[3].toLowerCase() ||
            fields[4].toLowerCase() !== queryFields[4].toLowerCase()
          ) continue;
          matches.push(match);
        }
      }
    }
    if (!matches.length) {
      return {
        state: "unknown",
        matchedCriteria: [],
        reasons: ["NVD returned no configuration criteria for this product."]
      };
    }

    const matchedCriteria = [];
    let sawInRange = false;
    let sawOutOfRange = false;
    let sawUncomparable = false;
    for (const match of matches) {
      const fields = splitCpeFields(match.criteria) ?? [];
      const bounds = [
        ["versionStartIncluding", "ge"],
        ["versionStartExcluding", "gt"],
        ["versionEndIncluding", "le"],
        ["versionEndExcluding", "lt"]
      ].filter(([key]) => typeof match[key] === "string");
      if (!bounds.length && fields[5] && fields[5] !== "*" && fields[5] !== "-") {
        // Criterion pins a concrete version in the CPE version field.
        if (!detectedVersion) {
          sawUncomparable = true;
          reasons.push(`Criterion pins version ${fields[5]} but no version was detected.`);
          matchedCriteria.push(match.criteria);
          continue;
        }
        const cmp = compareVersions(detectedVersion, fields[5]);
        if (cmp === null) {
          sawUncomparable = true;
          reasons.push(`Detected version "${detectedVersion}" could not be compared against criterion version ${fields[5]}.`);
        } else if (cmp === 0) {
          sawInRange = true;
          reasons.push(`Detected version ${detectedVersion} matches the pinned criterion version.`);
        } else {
          sawOutOfRange = true;
          reasons.push(`Detected version ${detectedVersion} does not match the pinned criterion version ${fields[5]}.`);
        }
        matchedCriteria.push(match.criteria);
        continue;
      }
      if (!bounds.length) {
        sawInRange = true;
        reasons.push("A criterion for this product has no version bounds; it applies to all versions.");
        matchedCriteria.push(match.criteria);
        continue;
      }
      const detail = bounds.map(([key]) => `${key}: ${match[key]}`).join(", ");
      matchedCriteria.push(match.criteria);
      if (!detectedVersion) {
        sawUncomparable = true;
        reasons.push(`Version bounds exist (${detail}) but no version was detected to compare against.`);
        continue;
      }
      let matched = true;
      let comparable = true;
      for (const [key, op] of bounds) {
        const cmp = compareVersions(detectedVersion, match[key]);
        if (cmp === null) {
          comparable = false;
          break;
        }
        const ok = op === "ge" ? cmp >= 0
          : op === "gt" ? cmp > 0
          : op === "le" ? cmp <= 0
          : cmp < 0;
        if (!ok) matched = false;
      }
      if (!comparable) {
        sawUncomparable = true;
        reasons.push(`Version "${detectedVersion}" could not be compared against criterion bounds (${detail}).`);
        continue;
      }
      if (matched) {
        sawInRange = true;
        reasons.push(`Detected version ${detectedVersion} satisfies criterion (${detail}).`);
      } else {
        sawOutOfRange = true;
        reasons.push(`Detected version ${detectedVersion} does not satisfy criterion (${detail}).`);
      }
    }

    const state = sawInRange
      ? "in-range"
      : sawUncomparable
        ? "unknown"
        : sawOutOfRange ? "out-of-range" : "unknown";
    return { state, matchedCriteria, reasons };
  }

  function advisoryFindings(components) {
    if (!Array.isArray(components)) return [];
    const findings = [];
    for (const advisory of advisoryWatchlist) {
      const component = components.find((item) => {
        if (!item || typeof item !== "object" || Array.isArray(item)) return false;
        if (advisory.slug) {
          return advisory.slug.includes(item.slug) ||
            (advisory.slug.includes("jce") && item.name === "Joomla JCE");
        }
        return item.name === advisory.product;
      });
      if (!component) continue;

      const affected = versionIsAffected(component.version, advisory);
      const hasKnownRange = Boolean(advisory.versionRanges || advisory.versionRange);
      if (component.version && hasKnownRange && !affected) continue;
      const versionMessage = component.version
        ? affected
          ? `Version hint ${component.version} is within the listed range (${advisory.affected}); verify the version and patch level in the deployment.`
          : hasKnownRange
            ? affected === null
              ? `Version hint ${component.version} cannot be compared reliably; review range ${advisory.affected} manually.`
              : `Version hint ${component.version} is outside the listed range (${advisory.affected}); verify the version in the deployment.`
            : `Version hint ${component.version}; no reliable version range is available for this advisory. Review vendor guidance.`
        : `Version unknown. ${advisory.affected}`;
      findings.push({
        id: advisory.id,
        score: advisory.score,
        version: advisory.cvss,
        description: advisory.description,
        published: null,
        status: advisory.status,
        product: component.name,
        productVersion: component.version ?? "unknown",
        source: "Curated advisory",
        sourceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(advisory.id)}`,
        detectionMethod: "Matching the visible product identifier against the local advisory catalog",
        impactHints: assessImpact(advisory.description),
        assessment: versionMessage,
        confidence: "low",
        technicalEvidence: {
          detectedSlug: component.slug ?? null,
          detectedVersion: component.version ?? null,
          affectedRange: advisory.affected ?? null,
          versionStatus: "unverified-hint"
        },
        potentiallyAffected: component.version && hasKnownRange ? affected : null
      });
    }
    return findings;
  }

  const NVD_PAGE_SIZE = 100;
  const NVD_MAX_PAGES = 5;
  const NVD_PAGE_DELAY_MS = 6200;

  async function fetchProductCves(cpe, options = {}) {
    if (typeof cpe !== "string" || !cpe.startsWith("cpe:2.3:")) {
      throw new Error("NVD requires a valid CPE 2.3 name.");
    }
    const seenIds = new Set();
    const findings = [];
    let totalResults = null;
    const maxPages = Number.isInteger(options.maxPages) && options.maxPages > 0
      ? options.maxPages
      : NVD_MAX_PAGES;
    for (
      let startIndex = 0;
      startIndex < (totalResults ?? NVD_PAGE_SIZE) &&
        startIndex < maxPages * NVD_PAGE_SIZE;
      startIndex += NVD_PAGE_SIZE
    ) {
      if (startIndex > 0) {
        // NVD rate limit: without an API key, 5 requests are allowed per 30-second window.
        if (
          Number.isFinite(options.pageDelay)
            ? options.pageDelay > 0
            : true
        ) {
          await new Promise((resolve) =>
            setTimeout(resolve, Number.isFinite(options.pageDelay)
              ? options.pageDelay
              : NVD_PAGE_DELAY_MS)
          );
        }
      }
      const params = new URLSearchParams({
        cpeName: cpe,
        resultsPerPage: String(NVD_PAGE_SIZE),
        startIndex: String(startIndex)
      });
      const response = await fetch(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?${params.toString()}`
      );
      if (!response.ok) {
        throw new Error(response.status === 404
          ? "NVD did not accept the query parameters."
          : `NVD returned HTTP ${response.status}.`);
      }

      const data = await response.json();
      if (!data || !Array.isArray(data.vulnerabilities)) {
        throw new Error("NVD returned an unexpected response format.");
      }
      if (!data.vulnerabilities.length) break;
      totalResults = Number.isInteger(data.totalResults) && data.totalResults >= 0
        ? data.totalResults
        : (totalResults ?? 0);
      const mapped = data.vulnerabilities
      .filter((entry) => {
        const cve = entry?.cve;
        if (
          !cve ||
          typeof cve.id !== "string" ||
          /^rejected$/i.test(cve.vulnStatus ?? "") ||
          seenIds.has(cve.id)
        ) return false;
        seenIds.add(cve.id);
        return true;
      })
      .map(({ cve }) => {
        const cvss = getCvss(cve.metrics ?? {});
        const descriptions = Array.isArray(cve.descriptions) ? cve.descriptions : [];
        const description = descriptions.find((item) =>
          item?.lang === "en" && typeof item.value === "string"
        )?.value ??
          (typeof descriptions[0]?.value === "string" ? descriptions[0].value : null) ??
          "No description available.";
        const versionMatch = options.detectedVersion
          ? evaluateVersionCriteria(cve.configurations, cpe, options.detectedVersion)
          : {
            state: "unknown",
            matchedCriteria: [],
            reasons: ["No version was detected; NVD version criteria were not evaluated."]
          };
        const assessment = versionMatch.state === "in-range"
          ? `Detected version ${options.detectedVersion} falls within NVD's version criteria for this CVE; the deployment may be affected. Verify against vendor guidance.`
          : versionMatch.state === "out-of-range"
            ? `Detected version ${options.detectedVersion} is outside NVD's version criteria (${versionMatch.matchedCriteria[0] ?? "listed criteria"}); this CVE likely does not apply. Confirm the deployed patch level.`
            : "NVD version criteria could not be evaluated against a detected version. Review manually.";
        return {
          id: cve.id,
          score: cvss?.score ?? null,
          version: cvss?.version ?? null,
          vectorString: cvss?.vectorString ?? null,
          attackHints: getAttackHints(cvss?.vectorString),
          impactHints: assessImpact(description),
          description,
          published: cve.published,
          status: cve.vulnStatus ?? "Unknown",
          source: "NVD CPE lookup",
          detectionMethod: "CPE query for a passively observed product and version hint",
          confidence: versionMatch.state === "out-of-range" ? "low" : "medium",
          assessment,
          potentiallyAffected: versionMatch.state === "in-range"
            ? true
            : versionMatch.state === "out-of-range" ? false : null,
          technicalEvidence: {
            cveStatus: cve.vulnStatus ?? "Unknown",
            cpeMatch: "The CPE name was sent to NVD; an NVD entry does not prove that the deployment is vulnerable.",
            nvdExploitReferences: getExploitReferences(cve.references),
            versionCriteria: versionMatch
          }
        };
      });
      findings.push(...mapped);
    }
    return {
      findings,
      totalResults,
      truncated: totalResults !== null && findings.length < totalResults,
      highSeverityCount: findings.filter((finding) =>
        finding.score !== null && finding.score > 8
      ).length,
      versionMatchCounts: {
        inRange: findings.filter((finding) => finding.potentiallyAffected === true).length,
        outOfRange: findings.filter((finding) => finding.potentiallyAffected === false).length,
        unknown: findings.filter((finding) => finding.potentiallyAffected === null).length
      }
    };
  }

  return {
    advisoryFindings,
    assessImpact,
    compareVersions,
    evaluateVersionCriteria,
    getAttackHints,
    getExploitReferences,
    fetchProductCves,
    versionIsAffected
  };
})();
