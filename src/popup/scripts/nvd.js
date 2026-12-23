window.CapybaraNvd = (() => {
  const advisoryWatchlist = [
    {
      id: "CVE-2026-60137",
      product: "WordPress",
      score: 5.9,
      cvss: "CVSS 3.1",
      status: "Analyzed",
      description: "SQL-Injection-Risiko in WP_Query durch unzureichende Bereinigung von author__not_in.",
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
      description: "REST-API-Batch-Route-Confusion in Kombination mit CVE-2026-60137.",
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
      description: "Fehlerhafte Behandlung von Out-of-Memory-Zuständen kann zu unsicherem Request-Speicherzustand führen.",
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
      description: "Fehlerhafte globale Zustände können nach der Freigabe auf Request-Speicher verweisen.",
      versionRanges: [
        ["5.4.0", "8.2.35"],
        ["8.3.0", "8.3.36"],
        ["8.4.0", "8.4.27"],
        ["8.5.0", "8.5.12"]
      ]
    },
    {
      id: "CVE-2025-12057",
      product: "WordPress-Plugin: waveplayer",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Deferred",
      description: "Fehlende Autorisierungs- und Dateivalidierungsprüfungen im WavePlayer-Plugin.",
      slug: ["waveplayer"],
      affected: "Versionen vor 3.8.0",
      versionRange: ["0", "3.8.0"]
    },
    {
      id: "CVE-2020-36847",
      product: "WordPress-Plugin: simple-file-list",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Analyzed",
      description: "Simple File List Plugin ist bis einschließlich Version 4.2.2 von einer Remote-Code-Ausführung betroffen.",
      slug: ["simple-file-list"],
      affected: "Versionen bis einschließlich 4.2.2",
      versionRange: ["0", "4.2.3"]
    },
    {
      id: "CVE-2025-13486",
      product: "WordPress-Plugin: acf-extended",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Deferred",
      description: "Remote-Code-Ausführung im Advanced Custom Fields: Extended-Plugin.",
      slug: ["acf-extended"],
      affected: "Versionen 0.9.0.5 bis einschließlich 0.9.1.1",
      versionRange: ["0.9.0.5", "0.9.1.2"]
    },
    {
      id: "CVE-2025-6389",
      product: "WordPress-Plugin: sneeit-framework",
      score: 9.8,
      cvss: "CVSS 3.1",
      status: "Deferred",
      description: "Remote-Code-Ausführung im Sneeit-Framework-Plugin.",
      slug: ["sneeit-framework", "sneeit"],
      affected: "Versionen bis einschließlich 8.3",
      versionRange: ["0", "8.4"]
    },
    {
      id: "CVE-2026-48907",
      product: "Joomla JCE",
      score: 10.0,
      cvss: "CVSS 4.0",
      status: "Analyzed",
      description: "JCE-Editor-Schwachstelle kann das Anlegen unautorisierter Profile und das Hochladen ausführbaren Codes ermöglichen.",
      slug: ["jce"],
      affected: "Betroffene JCE-Version anhand des Hersteller-Advisory prüfen."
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
      hints.push("Privilege-Eskalation im Advisory erwähnt");
    }
    if (
      /\b(?:root|superuser|administrator|administrative|admin)\s+(?:access|privileges?|rights?)\b|\b(?:gain|obtain|achieve|escalate|elevate)(?:s|d)?\s+(?:to\s+)?(?:root|superuser|administrator|admin)\b|\b(?:execute|run)(?:s|ning)?\s+(?:arbitrary\s+)?(?:code|commands?)\s+as\s+root\b/i.test(text)
    ) {
      hints.push("Root-/Admin-Zugriff im Advisory erwähnt");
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
      N: "Netzwerk-Vektor",
      A: "Angrenzendes Netzwerk",
      L: "Lokaler Zugriff erforderlich",
      P: "Physischer Zugriff erforderlich"
    }[metrics.get("AV")];
    if (attackVector) hints.push(attackVector);
    if (metrics.get("PR") === "N") hints.push("Keine Privilegien erforderlich");
    else if (metrics.get("Au") === "N") hints.push("Keine Anmeldung erforderlich");
    if (metrics.get("UI") === "N") hints.push("Keine Nutzerinteraktion erforderlich");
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
          ? `Versionshinweis ${component.version} liegt im hinterlegten Bereich (${advisory.affected}); Version und Patchstand im Deployment verifizieren.`
          : hasKnownRange
            ? affected === null
              ? `Versionshinweis ${component.version} ist nicht sicher vergleichbar; Bereich ${advisory.affected} manuell prüfen.`
              : `Versionshinweis ${component.version} liegt nicht im hinterlegten Bereich (${advisory.affected}); Version im Deployment verifizieren.`
            : `Versionshinweis ${component.version}; für dieses Advisory ist kein verlässlicher Versionsbereich hinterlegt. Herstellerhinweise prüfen.`
        : `Version unbekannt. ${advisory.affected}`;
      findings.push({
        id: advisory.id,
        score: advisory.score,
        version: advisory.cvss,
        description: advisory.description,
        published: null,
        status: advisory.status,
        product: component.name,
        productVersion: component.version ?? "unbekannt",
        source: "Kuratiertes Advisory",
        sourceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(advisory.id)}`,
        detectionMethod: "Abgleich der sichtbaren Produktkennung mit dem lokalen Advisory-Katalog",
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
      throw new Error("NVD benötigt einen gültigen CPE-2.3-Namen.");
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
        // NVD-Drosselung: ohne API-Schlüssel gelten 5 Anfragen pro 30-Sekunden-Fenster.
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
          ? "Die NVD hat die Abfrageparameter nicht akzeptiert."
          : `NVD antwortet mit HTTP ${response.status}.`);
      }

      const data = await response.json();
      if (!data || !Array.isArray(data.vulnerabilities)) {
        throw new Error("NVD-Antwort hat ein unerwartetes Format.");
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
          "Keine Beschreibung verfügbar.";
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
          source: "NVD-CPE-Abgleich",
          detectionMethod: "CPE-Abfrage für passiv beobachtetes Produkt und Versionshinweis",
          confidence: "medium",
          technicalEvidence: {
            cveStatus: cve.vulnStatus ?? "Unknown",
            cpeMatch: "CPE-Name wurde an NVD übermittelt; NVD-Eintrag beweist keine tatsächliche Verwundbarkeit.",
            nvdExploitReferences: getExploitReferences(cve.references)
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
      ).length
    };
  }

  return {
    advisoryFindings,
    assessImpact,
    compareVersions,
    getAttackHints,
    getExploitReferences,
    fetchProductCves,
    versionIsAffected
  };
})();
