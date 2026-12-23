window.CapybaraActiveVerification = (() => {
  const MAX_REQUESTS = 10;
  const MAX_CRAWL_PAGES = 10;
  const MAX_CRAWL_DEPTH = 2;
  const MAX_TOTAL_REQUESTS = MAX_REQUESTS + MAX_CRAWL_PAGES;
  const MAX_CRAWL_PAGE_BYTES = 128 * 1024;
  const CRAWL_DELAY_MS = 250;
  const MAX_SECURITY_TXT_BYTES = 4096;
  const UNSAFE_CRAWL_PATH = /(?:^|\/)(?:logout|logoff|signout|delete|remove|destroy|unsubscribe|purchase|checkout|payment|submit|reset|confirm|send|transfer)(?:\/|$)/i;
  const NON_HTML_EXTENSION = /\.(?:7z|apk|avi|css|csv|docx?|eot|gif|gz|ico|jpe?g|js|json|map|mp[34]|pdf|png|pptx?|rar|svg|tar|txt|webp|woff2?|xlsx?|xml|ya?ml|zip)$/i;
  const SAFE_PATH_SEGMENTS = new Set([
    "api", "graphql", "oauth", "auth", "login", "admin", "manage", "internal",
    "debug", "actuator", "swagger", "openapi", "doc", "docs", "users", "user",
    "accounts", "account", "sessions", "session", "health", "status", "config",
    "metrics", "search", "products", "product", "about", "contact", "support",
    "help", "blog", "news", "services", "service", "security"
  ]);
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

  function isDisallowedByRobots(pathname, disallowedPaths) {
    return [...disallowedPaths].some((path) => {
      const wildcard = path.search(/[*$]/);
      const prefix = wildcard < 0 ? path : path.slice(0, wildcard);
      return Boolean(prefix) && pathname.startsWith(prefix);
    });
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

  async function run(origin, sourceMapHints = [], fetcher = fetch, options = {}) {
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

    const crawlEnabled = options?.crawl === true;
    const findings = [];
    let requests = 0;
    let fixedRequests = 0;
    let crawlRequests = 0;
    let failedRequests = 0;
    let skippedUnsafeSourceMaps = 0;
    let crawlParseFailures = 0;
    const crawlerDisallowedPaths = new Set();

    const request = async (url, method, purpose = "fixed") => {
      const purposeLimitReached = purpose === "crawl"
        ? crawlRequests >= MAX_CRAWL_PAGES
        : fixedRequests >= MAX_REQUESTS;
      if (requests >= MAX_TOTAL_REQUESTS || purposeLimitReached) return null;
      if (!["HEAD", "GET"].includes(method)) {
        throw new Error("Aktive Prüfungen erlauben ausschließlich HEAD und GET.");
      }
      const target = new URL(url);
      if (
        !["http:", "https:"].includes(target.protocol) ||
        target.origin !== base.origin ||
        target.username ||
        target.password
      ) {
        throw new Error("Aktive Prüfung außerhalb des bestätigten Origins verweigert.");
      }
      requests += 1;
      if (purpose === "crawl") crawlRequests += 1;
      else fixedRequests += 1;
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
              if (target.origin === base.origin) {
                const path = target.pathname.slice(0, 160);
                crawlerDisallowedPaths.add(path);
                if (path !== "/") disallowedPaths.add(path);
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
      if (fixedRequests >= MAX_REQUESTS) break;
      let method = "HEAD";
      try {
        let response = await request(new URL(endpoint.path, base).href, method);
        if (
          response &&
          [405, 501].includes(response.status) &&
          fixedRequests < MAX_REQUESTS
        ) {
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
      if (fixedRequests >= MAX_REQUESTS) break;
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
        if (
          response &&
          [405, 501].includes(response.status) &&
          fixedRequests < MAX_REQUESTS
        ) {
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

    let crawlPages = 0;
    let maxCrawlPages = 0;
    if (crawlEnabled) {
      maxCrawlPages = MAX_CRAWL_PAGES;
      const crawlRoot = new URL("/", base);
      const rootDisallowed = isDisallowedByRobots(
        crawlRoot.pathname,
        crawlerDisallowedPaths
      );
      const crawlQueue = rootDisallowed
        ? []
        : [{ url: crawlRoot.href, depth: 0 }];
      const queuedUrls = new Set(crawlQueue.map(({ url }) => url));
      const visitedUrls = new Set();
      const visitedPaths = new Set();
      let discoveredLinks = 0;
      let skippedQueryLinks = 0;
      let skippedUnsafePaths = 0;
      let skippedRobotsPaths = rootDisallowed ? 1 : 0;
      let skippedNonHtmlLinks = 0;
      let redirectsNotFollowed = 0;
      let loginFormsFound = 0;
      let crawlRequestFailures = 0;
      let parseFailures = 0;
      let depthLimitReached = false;
      const parser = typeof DOMParser === "undefined" ? null : new DOMParser();

      while (
        crawlQueue.length &&
        crawlRequests < MAX_CRAWL_PAGES &&
        requests < MAX_TOTAL_REQUESTS
      ) {
        const { url: pageUrl, depth } = crawlQueue.shift();
        if (visitedUrls.has(pageUrl)) continue;
        visitedUrls.add(pageUrl);
        if (crawlRequests) {
          await new Promise((resolve) => setTimeout(resolve, CRAWL_DELAY_MS));
        }

        let response;
        try {
          response = await request(pageUrl, "GET", "crawl");
        } catch {
          crawlRequestFailures += 1;
          continue;
        }
        if (!response) break;
        if (redirectWasNotFollowed(response)) {
          redirectsNotFollowed += 1;
          await response.body?.cancel();
          continue;
        }
        if (response.status < 200 || response.status >= 300) {
          await response.body?.cancel();
          continue;
        }
        if (!["text/html", "application/xhtml+xml"].includes(contentType(response))) {
          skippedNonHtmlLinks += 1;
          await response.body?.cancel();
          continue;
        }
        if (!parser) {
          parseFailures += 1;
          crawlParseFailures += 1;
          await response.body?.cancel();
          continue;
        }

        let page;
        try {
          const html = await readTextPrefix(response, MAX_CRAWL_PAGE_BYTES);
          page = parser.parseFromString(html, "text/html");
        } catch {
          parseFailures += 1;
          crawlParseFailures += 1;
          continue;
        }
        crawlPages += 1;
        const currentUrl = new URL(pageUrl);
        visitedPaths.add(redactedPath(currentUrl.pathname));

        for (const form of Array.from(page.querySelectorAll("form")).slice(0, 100)) {
          if (form.querySelector('input[type="password"]')) loginFormsFound += 1;
        }

        const anchors = Array.from(page.querySelectorAll("a[href]")).slice(0, 100);
        discoveredLinks += anchors.length;
        if (depth >= MAX_CRAWL_DEPTH) {
          depthLimitReached ||= anchors.length > 0;
          continue;
        }
        for (const anchor of anchors) {
          const href = anchor.getAttribute("href");
          if (typeof href !== "string" || !href.trim()) continue;
          let target;
          try {
            target = new URL(href, currentUrl);
          } catch {
            continue;
          }
          if (
            !["http:", "https:"].includes(target.protocol) ||
            target.origin !== base.origin ||
            target.username ||
            target.password
          ) {
            continue;
          }
          if (target.search) {
            skippedQueryLinks += 1;
            continue;
          }
          target.hash = "";
          if (isDisallowedByRobots(target.pathname, crawlerDisallowedPaths)) {
            skippedRobotsPaths += 1;
            continue;
          }
          if (UNSAFE_CRAWL_PATH.test(target.pathname)) {
            skippedUnsafePaths += 1;
            continue;
          }
          if (NON_HTML_EXTENSION.test(target.pathname)) {
            skippedNonHtmlLinks += 1;
            continue;
          }
          if (!queuedUrls.has(target.href) && !visitedUrls.has(target.href)) {
            crawlQueue.push({ url: target.href, depth: depth + 1 });
            queuedUrls.add(target.href);
          }
        }
      }

      if (crawlEnabled) {
        const truncated = (
          crawlQueue.length > 0 &&
          (crawlRequests >= MAX_CRAWL_PAGES || requests >= MAX_TOTAL_REQUESTS)
        ) || depthLimitReached;
        findings.push(finding(
          "info",
          "Begrenzter Same-Origin-Crawl abgeschlossen",
          `${crawlPages} HTML-Seite(n) gelesen, höchstens ${MAX_CRAWL_PAGES} angefragt, maximale Tiefe ${MAX_CRAWL_DEPTH}. ${crawlRequestFailures} Crawl-Anfrage(n) schlugen fehl, ${parseFailures} HTML-Seite(n) konnten nicht ausgewertet werden; Query-Links, robots.txt-Pfade und aktionsartige Pfade wurden ausgelassen.${truncated ? " Der Crawl wurde durch ein festes Limit begrenzt." : ""} Es wurden nur GET-Anfragen ohne Cookies/Credentials gesendet; Redirects wurden nicht verfolgt, Formulare und Payloads nicht übermittelt. Loginformulare wurden nur erkannt.`,
          "Anonymer HTML-Link-Crawl",
          null,
          null,
          {
            visitedPaths: [...visitedPaths].sort(),
            discoveredLinks,
            skippedQueryLinks,
            skippedRobotsPaths,
            skippedUnsafePaths,
            skippedNonHtmlLinks,
            redirectsNotFollowed,
            loginFormsFound,
            crawlRequestFailures,
            parseFailures,
            maxDepth: MAX_CRAWL_DEPTH,
            truncated,
            credentialsSent: false,
            formsSubmitted: false,
            payloadsSent: false
          }
        ));
      }
    }

    return {
      findings,
      requests,
      failedRequests,
      skippedUnsafeSourceMaps,
      crawlParseFailures,
      maxRequests: crawlEnabled ? MAX_TOTAL_REQUESTS : MAX_REQUESTS,
      crawlPages,
      maxCrawlPages
    };
  }

  function redactedPath(pathname) {
    return `/${pathname.split("/").filter(Boolean).map((segment) => {
      const normalized = segment.toLowerCase();
      return SAFE_PATH_SEGMENTS.has(normalized) || /^v\d+$/.test(normalized)
        ? segment
        : ":segment";
    }).join("/")}`.slice(0, 160);
  }

  return { run, MAX_REQUESTS, MAX_CRAWL_PAGES, MAX_TOTAL_REQUESTS };
})();
