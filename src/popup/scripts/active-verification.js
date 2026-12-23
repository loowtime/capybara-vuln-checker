window.CapybaraActiveVerification = (() => {
  const MAX_REQUESTS = 10;
  const MAX_SECURITY_TXT_BYTES = 4096;
  const SOURCE_MAP_CONTENT_TYPES = [
    "application/json",
    "application/octet-stream",
    "text/json",
    "text/plain"
  ];
  const SENSITIVE_PATHS = [
    {
      path: "/.env",
      label: ".env-Umgebungsdatei",
      contentTypes: ["text/plain", "application/octet-stream"]
    },
    {
      path: "/.git/HEAD",
      label: "Git-Metadaten",
      contentTypes: ["text/plain"]
    },
    {
      path: "/backup.zip",
      label: "Backup-Archiv",
      contentTypes: ["application/zip", "application/x-zip-compressed", "application/octet-stream"]
    },
    {
      path: "/swagger.json",
      label: "Swagger-API-Beschreibung",
      contentTypes: ["application/json"]
    },
    {
      path: "/openapi.json",
      label: "OpenAPI-Beschreibung",
      contentTypes: ["application/json", "application/yaml", "text/yaml"]
    }
  ];

  function finding(
    level,
    title,
    detail,
    request,
    statusCode,
    contentType = null,
    evidence = {}
  ) {
    return {
      level,
      title,
      detail,
      source: "Aktive Verifikation (Opt-in)",
      detectionMethod: "Begrenzte same-origin HEAD-/GET-Prüfung ohne Payloads",
      confidence: level === "warning" ? "medium" : "low",
      technicalEvidence: {
        request,
        statusCode,
        contentType,
        ...evidence
      }
    };
  }

  function contentType(response) {
    return response.headers?.get("content-type")
      ?.split(";")[0]
      .trim()
      .toLowerCase() ?? "";
  }

  function redirectWasNotFollowed(response) {
    return response.type === "opaqueredirect" ||
      response.status === 0 ||
      (response.status >= 300 && response.status < 400);
  }

  async function readTextPrefix(response, maxBytes) {
    const reader = response.body?.getReader?.();
    if (!reader) {
      await response.body?.cancel();
      return "";
    }
    const chunks = [];
    let size = 0;
    try {
      while (size < maxBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = value.subarray(0, maxBytes - size);
        chunks.push(chunk);
        size += chunk.byteLength;
        if (size === maxBytes) {
          await reader.cancel();
          break;
        }
      }
    } finally {
      reader.releaseLock?.();
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(bytes);
  }

  async function run(origin, sourceMapHints = [], fetcher = fetch) {
    const base = new URL(origin);
    if (
      !["http:", "https:"].includes(base.protocol) ||
      base.origin !== origin
    ) {
      throw new Error("Aktive Prüfungen benötigen den bestätigten HTTP-/HTTPS-Origin.");
    }
    if (typeof fetcher !== "function") {
      throw new Error("Für die aktive Prüfung ist keine Fetch-Funktion verfügbar.");
    }

    const findings = [];
    let requests = 0;
    let failedRequests = 0;
    let skippedUnsafeSourceMaps = 0;

    const request = async (url, method) => {
      if (requests >= MAX_REQUESTS) return null;
      const target = new URL(url);
      if (target.origin !== base.origin) {
        throw new Error("Aktive Prüfung außerhalb des bestätigten Origins verweigert.");
      }
      requests += 1;
      try {
        return await fetcher(target.href, {
          method,
          credentials: "omit",
          cache: "no-store",
          redirect: "manual"
        });
      } catch (error) {
        failedRequests += 1;
        throw error;
      }
    };

    try {
      const path = "/.well-known/security.txt";
      const response = await request(new URL(path, base).href, "GET");
      if (response && redirectWasNotFollowed(response)) {
        findings.push(finding(
          "info",
          "security.txt wegen Redirect nicht verifiziert",
          "Der Redirect wurde aus Sicherheitsgründen nicht verfolgt.",
          `GET ${path}`,
          response.status
        ));
      } else if (response && response.status >= 200 && response.status < 300) {
        const lines = (await readTextPrefix(response, MAX_SECURITY_TXT_BYTES))
          .split("\n")
          .filter((line) => /^(?:Contact|Policy|Preferred-Languages):/i.test(line.trim()))
          .map((line) => line.trim().slice(0, 256))
          .slice(0, 5);
        findings.push(finding(
          "info",
          "security.txt gefunden",
          `Die Site stellt ${path} bereit.${lines.length ? ` Felder: ${lines.join(" | ")}` : ""}`,
          `GET ${path}`,
          response.status
        ));
      } else if (response) {
        findings.push(finding(
          "info",
          "security.txt nicht verfügbar",
          `${path} antwortet mit HTTP ${response.status}. Eine security.txt erleichtert das Melden von Sicherheitsproblemen, ist aber freiwillig.`,
          `GET ${path}`,
          response.status
        ));
      }
    } catch (error) {
      findings.push(finding(
        "info",
        "security.txt nicht prüfbar",
        `Der Abruf schlug fehl: ${error.message}`,
        "GET /.well-known/security.txt",
        null
      ));
    }

    try {
      const path = "/robots.txt";
      const response = await request(new URL(path, base).href, "GET");
      if (
        response &&
        response.status >= 200 &&
        response.status < 300 &&
        contentType(response) === "text/plain"
      ) {
        const text = await readTextPrefix(response, MAX_SECURITY_TXT_BYTES);
        const disallowedPaths = new Set();
        const sitemapHints = new Set();
        for (const line of text.split(/\r?\n/)) {
          const directive = line.match(/^\s*(Disallow|Sitemap)\s*:\s*(\S.*?)\s*$/i);
          if (!directive) continue;
          const value = directive[2];
          if (directive[1].toLowerCase() === "disallow") {
            if (!value.startsWith("/") || value.startsWith("//")) continue;
            try {
              const target = new URL(value, base);
              if (target.origin === base.origin && target.pathname !== "/") {
                disallowedPaths.add(target.pathname.slice(0, 160));
              }
            } catch {
              continue;
            }
          } else {
            try {
              const target = new URL(value, base);
              if (
                target.origin === base.origin &&
                !target.username &&
                !target.password &&
                ["http:", "https:"].includes(target.protocol)
              ) {
                sitemapHints.add(target.pathname.slice(0, 160));
              }
            } catch {
              continue;
            }
          }
          if (disallowedPaths.size >= 10 && sitemapHints.size >= 3) break;
        }
        const paths = [...disallowedPaths].slice(0, 10);
        const sitemaps = [...sitemapHints].slice(0, 3);
        if (paths.length || sitemaps.length) {
          const hints = [
            paths.length ? `Disallow-Pfade: ${paths.join(", ")}` : "",
            sitemaps.length ? `Sitemap-Pfade: ${sitemaps.join(", ")}` : ""
          ].filter(Boolean).join(". ");
          findings.push(finding(
            "info",
            "Robots.txt enthält Recon-Pfadhinweise",
            `${hints}. Diese Einträge sind kein Zugriffsschutz; die genannten Pfade wurden nicht abgerufen.`,
            `GET ${path}`,
            response.status,
            contentType(response),
            { disallowedPaths: paths, sitemapHints: sitemaps }
          ));
        }
      }
    } catch (error) {
      findings.push(finding(
        "info",
        "robots.txt nicht prüfbar",
        `Der Abruf schlug fehl: ${error.message}`,
        "GET /robots.txt",
        null
      ));
    }

    for (const endpoint of SENSITIVE_PATHS) {
      if (requests >= MAX_REQUESTS) break;
      let method = "HEAD";
      try {
        let response = await request(new URL(endpoint.path, base).href, method);
        if (response && [405, 501].includes(response.status) && requests < MAX_REQUESTS) {
          method = "GET";
          response = await request(new URL(endpoint.path, base).href, method);
          await response?.body?.cancel();
        }
        if (!response || redirectWasNotFollowed(response)) continue;
        const type = contentType(response);
        const requestDescription = `${method} ${endpoint.path}`;
        if ([401, 403].includes(response.status)) {
          findings.push(finding(
            "info",
            "Sensibler Endpunkt antwortet mit Zugriffsschutz",
            `${endpoint.label} antwortet mit HTTP ${response.status}. Das weist auf einen erreichbaren, aber zugriffsgeschützten Pfad hin; Berechtigungen bei autorisierter Prüfung manuell bewerten.`,
            requestDescription,
            response.status,
            type || null
          ));
        } else if (
          response.status >= 200 &&
          response.status < 300 &&
          endpoint.contentTypes.includes(type)
        ) {
          findings.push(finding(
            "warning",
            "Möglicherweise öffentlich erreichbarer sensibler Endpunkt",
            `${endpoint.label} antwortet mit HTTP ${response.status} und passendem Inhaltstyp. Der Antwortinhalt wurde nicht gelesen; prüfe den Endpunkt manuell und entferne versehentlich veröffentlichte Dateien.`,
            requestDescription,
            response.status,
            type
          ));
        }
      } catch (error) {
        findings.push(finding(
          "info",
          "Sensibler Endpunkt nicht prüfbar",
          `Die Prüfung von ${endpoint.path} schlug fehl: ${error.message}`,
          `${method} ${endpoint.path}`,
          null
        ));
      }
    }

    const checkedSourceMaps = new Set();
    for (const hint of (Array.isArray(sourceMapHints) ? sourceMapHints : []).slice(0, 20)) {
      if (requests >= MAX_REQUESTS) break;
      if (typeof hint !== "string") continue;
      let mapUrl;
      try {
        mapUrl = new URL(hint, base);
      } catch {
        continue;
      }
      if (
        mapUrl.origin !== base.origin ||
        !["http:", "https:"].includes(mapUrl.protocol) ||
        mapUrl.username ||
        mapUrl.password
      ) {
        skippedUnsafeSourceMaps += 1;
        continue;
      }
      mapUrl.search = "";
      mapUrl.hash = "";
      if (checkedSourceMaps.has(mapUrl.href)) continue;
      checkedSourceMaps.add(mapUrl.href);

      let method = "HEAD";
      try {
        let response = await request(mapUrl.href, method);
        if (response && [405, 501].includes(response.status) && requests < MAX_REQUESTS) {
          method = "GET";
          response = await request(mapUrl.href, method);
          await response?.body?.cancel();
        }
        if (!response) break;
        if (redirectWasNotFollowed(response)) {
          findings.push(finding(
            "info",
            "Source-Map wegen Redirect nicht verifiziert",
            "Der Redirect wurde nicht verfolgt; die Zieladresse wurde nicht kontaktiert.",
            `${method} ${mapUrl.pathname}`,
            response.status
          ));
        } else if (response.status >= 200 && response.status < 300) {
          const type = contentType(response);
          const isSourceMapContent = SOURCE_MAP_CONTENT_TYPES.includes(type);
          findings.push(finding(
            isSourceMapContent ? "warning" : "info",
            isSourceMapContent
              ? "Source-Map öffentlich ausgeliefert"
              : "Source-Map-Inhaltstyp nicht bestätigt",
            isSourceMapContent
              ? `Die Source-Map unter ${mapUrl.pathname} antwortet mit HTTP ${response.status}. Original-Quellcode und interne Struktur können dadurch offengelegt werden; prüfe die Datei manuell.`
              : `Die referenzierte URL antwortet mit HTTP ${response.status}, liefert aber keinen üblichen Source-Map-Inhaltstyp${type ? ` (${type})` : ""}. Ein Treffer ist nicht bestätigt.`,
            `${method} ${mapUrl.pathname}`,
            response.status,
            type || null
          ));
        } else {
          findings.push(finding(
            "info",
            "Source-Map nicht öffentlich ausgeliefert",
            `Die referenzierte Source-Map (${mapUrl.pathname}) antwortet mit HTTP ${response.status}.`,
            `${method} ${mapUrl.pathname}`,
            response.status
          ));
        }
      } catch (error) {
        findings.push(finding(
          "info",
          "Source-Map nicht prüfbar",
          `Der Abruf von ${mapUrl.pathname} schlug fehl: ${error.message}`,
          `${method} ${mapUrl.pathname}`,
          null
        ));
      }
    }

    return {
      findings,
      requests,
      failedRequests,
      skippedUnsafeSourceMaps,
      maxRequests: MAX_REQUESTS
    };
  }

  return { run, MAX_REQUESTS };
})();
