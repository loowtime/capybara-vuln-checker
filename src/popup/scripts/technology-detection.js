window.CapybaraDetection = (() => {
  const serviceSignatures = [
    {
      name: "nginx",
      category: "Webserver",
      expression: /(?:^|[\s,(])nginx\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:f5:nginx:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Apache HTTP Server",
      category: "Webserver",
      expression: /(?:^|[\s,(])apache\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:apache:http_server:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Microsoft IIS",
      category: "Webserver",
      expression: /(?:^|[\s,(])microsoft-iis\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:microsoft:iis:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Apache Tomcat",
      category: "Java-Application-Server",
      expression: /(?:^|[\s,(])(?:apache[- ]?)?tomcat\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:apache:tomcat:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "PHP",
      category: "Runtime",
      expression: /(?:^|[\s,(])php\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:php:php:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "OpenSSL",
      category: "Kryptografie-Bibliothek",
      expression: /(?:^|[\s,(])openssl\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:openssl:openssl:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Node.js",
      category: "Runtime",
      expression: /(?:^|[\s,(])node\.?js\/v?(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:nodejs:node.js:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Caddy",
      category: "Webserver",
      expression: /(?:^|[\s,(])caddy\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:caddyserver:caddy:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Lighttpd",
      category: "Webserver",
      expression: /(?:^|[\s,(])lighttpd\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:lighttpd:lighttpd:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "OpenResty",
      category: "Webserver / Nginx-Derivat",
      expression: /(?:^|[\s,(])openresty\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:openresty:openresty:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "LiteSpeed",
      category: "Webserver",
      expression: /(?:^|[\s,(])litespeed(?: web server)?\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:litespeedtech:openlitespeed:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Varnish",
      category: "HTTP-Cache / Reverse-Proxy",
      expression: /(?:^|[\s,(])varnish\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:varnish-cache:varnish_cache:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Envoy",
      category: "HTTP-Proxy",
      expression: /(?:^|[\s,(])envoy\/v?(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:envoyproxy:envoy:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Traefik",
      category: "HTTP-Proxy",
      expression: /(?:^|[\s,(])traefik\/v?(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:traefik:traefik:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Gunicorn",
      category: "Python-Application-Server",
      expression: /(?:^|[\s,(])gunicorn\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:gunicorn:gunicorn:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "uWSGI",
      category: "Python-Application-Server",
      expression: /(?:^|[\s,(])uwsgi\/(\d+(?:\.\d+){1,3})(?:$|[\s,(])/i,
      cpe: (version) => `cpe:2.3:a:unbit:uwsgi:${version}:*:*:*:*:*:*:*`
    },
    {
      name: "Eclipse Jetty",
      category: "Java-Application-Server",
      expression: /(?:^|[\s,(])jetty(?:\(|\/)(\d+(?:\.\d+){1,3})(?:$|[\s,(.)])/i,
      cpe: (version) => `cpe:2.3:a:eclipse:jetty:${version}:*:*:*:*:*:*:*`
    }
  ];

  // Wildcard-CPE: Versionsabgleich ist dann ausdrücklich unbestimmt (siehe cpe-matching).
  const productsWithoutVersion = [
    ["Apache HTTP Server", /\bapache(?:\/\d| http server\b|$)/i, "Webserver", "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*"],
    ["nginx", /\bnginx\b/i, "Webserver", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*"],
    ["Microsoft IIS", /\bmicrosoft-iis\b|\biis\b/i, "Webserver", "cpe:2.3:a:microsoft:iis:*:*:*:*:*:*:*"],
    ["Apache Tomcat", /\b(?:tomcat|apache-coyote)\b/i, "Java-Application-Server", "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*"],
    ["PHP", /\bphp\b/i, "Runtime", "cpe:2.3:a:php:php:*:*:*:*:*:*:*"],
    ["OpenSSL", /\bopenssl\b/i, "Kryptografie-Bibliothek", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*"],
    ["Node.js", /\bnode\.?js\b/i, "Runtime", "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*"],
    ["Caddy", /\bcaddy\b/i, "Webserver", "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*"],
    ["Lighttpd", /\blighttpd\b/i, "Webserver", "cpe:2.3:a:lighttpd:lighttpd:*:*:*:*:*:*:*"],
    ["OpenResty", /\bopenresty\b/i, "Webserver / Nginx-Derivat", "cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*"],
    ["Microsoft ASP.NET", /\basp\.net\b|\bx-aspnet-version\b/i, "Web-Framework", "cpe:2.3:a:microsoft:asp.net:*:*:*:*:*:*:*"],
    ["Express", /\bexpress\b/i, "Node.js-Framework", "cpe:2.3:a:openjsf:express:*:*:*:*:*:*:*"],
    ["WordPress", /\bwordpress\b/i, "CMS", "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*"],
    ["Drupal", /\bdrupal\b/i, "CMS", "cpe:2.3:a:drupal:drupal:*:*:*:*:*:*:*"],
    ["Joomla", /\bjoomla\b/i, "CMS", "cpe:2.3:a:joomla:joomla:*:*:*:*:*:*:*"],
    ["Atlassian Confluence", /\bconfluence\b/i, "Collaboration-Software", "cpe:2.3:a:atlassian:confluence:*:*:*:*:*:*:*"],
    ["Atlassian Bitbucket", /\bbitbucket\b/i, "Developer-Platform", "cpe:2.3:a:atlassian:bitbucket:*:*:*:*:*:*:*"],
    ["Oracle WebLogic", /\bweblogic\b/i, "Java-Application-Server", "cpe:2.3:a:oracle:weblogic:*:*:*:*:*:*:*"],
    ["Microsoft Exchange", /\b(exchange|outlook web access|owa)\b/i, "Mail-Server", "cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*"]
  ];

  function normalizeHeaders(headers) {
    if (!headers || typeof headers !== "object" || Array.isArray(headers)) return {};
    return Object.fromEntries(Object.entries(headers).map(([name, values]) => [
      name.toLowerCase(),
      (Array.isArray(values) ? values : [values])
        .filter((value) => typeof value === "string")
    ]));
  }

  function inspectResponseHeaders(headers) {
    headers = normalizeHeaders(headers);
    const products = new Map();
    const text = Object.entries(headers)
      .map(([name, values]) => `${name}: ${values.join(", ")}`)
      .join("\n");

    for (const signature of serviceSignatures) {
      for (const [headerName, values] of Object.entries(headers)) {
        for (const value of values) {
          const match = value.match(signature.expression);
          if (!match) continue;

          const previous = products.get(signature.name);
          if (previous) {
            previous.versions = [...new Set([...previous.versions, match[1]])];
            previous.version = previous.versions.length === 1 ? match[1] : null;
            previous.cpe = previous.version ? signature.cpe?.(previous.version) : null;
            previous.versionStatus = previous.version ? "header-observed-unverified" : "ambiguous";
            previous.confidence = previous.version ? "medium" : "low";
            previous.source = [...new Set([...previous.source.split(", "), headerName])].join(", ");
            previous.raw = [...new Set([...previous.raw.split("\n"), value])].join("\n");
          } else {
            products.set(signature.name, {
              ...signature,
              version: match[1],
              versions: [match[1]],
              confidence: "medium",
              versionStatus: "header-observed-unverified",
              detectionMethod: `HTTP-Response-Header "${headerName}"`,
              cpe: signature.cpe?.(match[1]),
              source: headerName,
              raw: value
            });
          }
        }
      }
    }

    for (const [name, expression, category, wildcardCpe] of productsWithoutVersion) {
      if (!products.has(name) && expression.test(text)) {
        products.set(name, {
          name,
          category,
          version: null,
          confidence: "low",
          versionStatus: "unknown",
          detectionMethod: "Technologiebegriff in HTTP-Response-Headern",
          source: "HTTP-Header",
          wildcardCpe
        });
      }
    }

    return { products: [...products.values()], infrastructure: detectInfrastructure(headers) };
  }

  function detectInfrastructure(headers) {
    const text = Object.entries(headers)
      .map(([name, values]) => `${name}: ${values.join(", ")}`)
      .join("\n");
    const hints = [];

    if (/cloudflare/i.test(text) || headers["cf-ray"]) hints.push("Cloudflare/CDN oder Reverse-Proxy");
    if (/cloudfront/i.test(text) || headers["x-amz-cf-id"]) hints.push("Amazon CloudFront/CDN");
    if (/varnish/i.test(text) || headers["x-varnish"]) hints.push("Varnish-Cache/Reverse-Proxy");
    if (headers.via) hints.push("Proxy-Gateway (Via-Header)");

    return [...new Set(hints)];
  }

  async function inspectPage() {
    const clientLibraries = [
      {
        name: "JavaScript: jQuery",
        category: "JavaScript-Abhängigkeit",
        osvPackage: { name: "jquery", ecosystem: "npm" },
        assetPattern: /(?:^|\/)jquery(?:\.min)?\.js$/i,
        expression: /(?:^|\/)jquery(?:[-.]v?)(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i
      },
      {
        name: "JavaScript: Bootstrap",
        category: "JavaScript-Abhängigkeit",
        osvPackage: { name: "bootstrap", ecosystem: "npm" },
        assetPattern: /(?:^|\/)bootstrap(?:\.min)?\.js$/i,
        expression: /(?:^|\/)bootstrap(?:[-.]v?)(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i
      },
      {
        name: "JavaScript: Lodash",
        slug: "lodash",
        category: "JavaScript-Abhängigkeit",
        osvPackage: { name: "lodash", ecosystem: "npm" },
        assetPattern: /(?:^|\/)lodash(?:\.min)?\.js$/i,
        expression: /(?:^|\/)lodash(?:[-.]v?)(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i,
        cpe: (version) => `cpe:2.3:a:lodash:lodash:${version}:*:*:*:*:*:*:*`
      },
      {
        name: "JavaScript: AngularJS",
        category: "JavaScript-Abhängigkeit",
        osvPackage: { name: "angular", ecosystem: "npm" },
        assetPattern: /(?:^|\/)angular(?:\.min)?\.js$/i,
        expression: /(?:^|\/)angular(?:[-.]v?)(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i
      }
    ];
    const generator = document.querySelector('meta[name="generator" i]')?.content ?? "";
    const resourceUrls = Array.from(document.querySelectorAll("script[src], link[href]"))
      .slice(0, 500)
      .map((element) => element.src || element.href)
      .filter(Boolean);
    const components = new Map();
    const addComponent = (component) => {
      const current = components.get(component.name);
      if (!current || (!current.version && component.version)) {
        components.set(component.name, component);
      }
    };

    const wordpressVersion = generator.match(/\bWordPress\s+(\d+(?:\.\d+){1,2})/i)?.[1];
    if (wordpressVersion) {
      addComponent({
        name: "WordPress",
        category: "CMS",
        version: wordpressVersion,
        source: "Generator-Metadatum",
        confidence: "medium",
        versionStatus: "generator-unverified",
        detectionMethod: "Generator-Meta-Element im Seiten-DOM",
        cpe: `cpe:2.3:a:wordpress:wordpress:${wordpressVersion}:*:*:*:*:*:*:*`
      });
    }

    const joomlaVersion = generator.match(/\bJoomla!?\s*(\d+(?:\.\d+){1,2})/i)?.[1];
    if (joomlaVersion) {
      addComponent({
        name: "Joomla",
        category: "CMS",
        version: joomlaVersion,
        source: "Generator-Metadatum",
        confidence: "medium",
        versionStatus: "generator-unverified",
        detectionMethod: "Generator-Meta-Element im Seiten-DOM",
        cpe: `cpe:2.3:a:joomla:joomla:${joomlaVersion}:*:*:*:*:*:*:*`
      });
    }

    const drupalVersion = generator.match(/\bDrupal\s+(\d+(?:\.\d+){0,2})/i)?.[1];
    if (drupalVersion) {
      addComponent({
        name: "Drupal",
        category: "CMS",
        version: drupalVersion,
        source: "Generator-Metadatum",
        confidence: "medium",
        versionStatus: "generator-unverified",
        detectionMethod: "Generator-Meta-Element im Seiten-DOM",
        cpe: `cpe:2.3:a:drupal:drupal:${drupalVersion}:*:*:*:*:*:*:*`
      });
    }

    for (const resource of resourceUrls) {
      let url;
      try {
        url = new URL(resource, location.href);
      } catch {
        continue;
      }

      const pluginMatch = url.pathname.match(/\/wp-content\/plugins\/([^/]+)/i);
      if (pluginMatch) {
        const slug = pluginMatch[1].toLowerCase();
        const queryVersion = url.searchParams.get("ver");
        const version = /^\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?$/.test(queryVersion ?? "")
          ? queryVersion
          : null;
        addComponent({
          name: `WordPress-Plugin: ${slug}`,
          slug,
          category: "WordPress-Plugin",
          version,
          source: "geladene Plugin-Ressource",
          confidence: "low",
          versionStatus: version ? "asset-query-unverified" : "unknown",
          detectionMethod: "Plugin-Pfad und optionaler ver-Parameter einer bereits geladenen Ressource",
          note: version
            ? "Versionshinweis aus Asset-URL; kann eine Datei-/Cacheversion statt der installierten Plugin-Version sein."
            : "Plugin-Pfad sichtbar, Versionsnummer nicht erkennbar."
        });
      }

      if (/\/(?:components\/com_jce\/|plugins\/editors\/jce\/)/i.test(url.pathname)) {
        const queryVersion = url.searchParams.get("ver");
        addComponent({
          name: "Joomla JCE",
          slug: "jce",
          category: "Joomla-Editor-Plugin",
          version: /^\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?$/.test(queryVersion ?? "")
            ? queryVersion
            : null,
          source: "geladene JCE-Ressource",
          confidence: "low",
          versionStatus: "asset-query-unverified",
          detectionMethod: "Pfad einer bereits geladenen Joomla-JCE-Ressource",
          note: "JCE erkannt; aus öffentlichen Ressourcen ist die installierte Version oft nicht verlässlich ableitbar."
        });
      }

      for (const library of clientLibraries) {
        const match = url.pathname.match(library.expression);
        const queryVersion = url.searchParams.get("ver");
        const versionHint = match?.[1] ?? queryVersion;
        const version = /^\d+(?:\.\d+){1,2}$/.test(versionHint ?? "")
          ? versionHint
          : null;
        if (match || library.assetPattern.test(url.pathname)) {
          addComponent({
            name: library.name,
            slug: library.slug,
            category: library.category,
            osvPackage: library.osvPackage,
            version,
            source: "geladene JavaScript-Ressource",
            confidence: "low",
            versionStatus: version ? "asset-url-unverified" : "unknown",
            detectionMethod: "Dateiname/Query-Parameter einer bereits geladenen Ressource",
            cpe: version && library.cpe ? library.cpe(version) : null,
            note: version
              ? "Versionshinweis aus einer öffentlich eingebundenen Asset-URL; vor einer Update-Entscheidung im Deployment bestätigen."
              : "Bibliothek erkannt, aber keine verlässliche Versionsnummer in der geladenen Ressource gefunden."
          });
        }
      }
    }

    const security = [];
    const routeSources = [
      {
        kind: "Ressource",
        urls: resourceUrls
      },
      {
        kind: "Link",
        urls: Array.from(document.querySelectorAll("a[href]"))
          .slice(0, 500)
          .map((anchor) => anchor.href)
      },
      {
        kind: "Formular",
        urls: Array.from(document.forms)
          .slice(0, 200)
          .map((form) => form.action || location.href)
      }
    ];
    const routePattern = /(?:^|\/)(?:api|graphql|oauth|auth|login|logout|admin|manage|internal|debug|actuator|swagger|openapi|docs?|wp-admin|wp-login\.php|xmlrpc\.php)(?:\/|$)/i;
    const knownRouteSegments = new Set([
      "api", "graphql", "oauth", "auth", "login", "logout", "admin", "manage",
      "internal", "debug", "actuator", "swagger", "openapi", "doc", "docs",
      "wp-admin", "wp-login.php", "xmlrpc.php", "users", "user", "accounts",
      "account", "sessions", "session", "tokens", "token", "health", "status",
      "config", "metrics"
    ]);
    const routeHints = new Map();
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (
            !["http:", "https:"].includes(target.protocol) ||
            target.origin !== location.origin ||
            target.username ||
            target.password ||
            !routePattern.test(target.pathname)
          ) {
            continue;
          }
          const path = `/${target.pathname.split("/")
            .filter(Boolean)
            .map((segment) => {
              const normalized = segment.toLowerCase();
              return knownRouteSegments.has(normalized) || /^v\d+$/.test(normalized)
                ? segment
                : ":segment";
            })
            .join("/")}`.slice(0, 160);
          if (!routeHints.has(path) && routeHints.size >= 20) continue;
          const sources = routeHints.get(path) ?? new Set();
          sources.add(routeSource.kind);
          routeHints.set(path, sources);
        } catch {
          continue;
        }
      }
    }
    if (routeHints.size) {
      const paths = [...routeHints.keys()].sort();
      security.push({
        level: "info",
        title: "API- und Verwaltungsrouten im Seiten-DOM erkannt",
        detail: `${paths.length} gleich-origin Pfad-Hinweis(e) in bereits gerenderten Links, Formularen oder Ressourcen. Dynamische Segmente wurden redigiert; Query-Parameter und Fragmente wurden nicht übernommen. Die Pfade sind Recon-Hinweise, keine bestätigten Endpunkte; es wurden keine zusätzlichen Anfragen gesendet.`,
        source: "Passive DOM-Analyse",
        detectionMethod: "Same-Origin-Pfadabgleich in bereits gerenderten DOM-Referenzen ohne Netzwerkanfragen",
        confidence: "low",
        technicalEvidence: {
          paths,
          sourceKinds: [...new Set([...routeHints.values()].flatMap((sources) => [...sources]))].sort(),
          activeRequests: false
        }
      });
    }

    const isHttps = location.protocol === "https:";
    if (!isHttps) {
      security.push({
        level: "warning",
        title: "Website wird über HTTP geladen",
        detail: "HTTPS schützt die Verbindung vor Mitlesen und Manipulation. Prüfe, ob die Website vollständig auf HTTPS umgestellt werden kann."
      });
    }

    const resources = Array.from(document.querySelectorAll(
      "script[src], link[href], img[src], iframe[src], audio[src], video[src], source[src]"
    )).slice(0, 1000);
    let mixedContentCount = 0;
    let externalScriptCount = 0;
    let externalScriptsWithoutSri = 0;
    let externalStylesheetCount = 0;
    let externalStylesheetsWithoutSri = 0;
    let externalIframeCount = 0;
    let externalIframesWithoutSandbox = 0;
    const externalResources = new Map();
    const trackExternal = (origin) => {
      let entry = externalResources.get(origin);
      if (!entry) {
        entry = {
          origin,
          scripts: 0,
          stylesheets: 0,
          frames: 0,
          scriptsWithoutSri: 0,
          stylesheetsWithoutSri: 0,
          framesWithoutSandbox: 0
        };
        externalResources.set(origin, entry);
      }
      return entry;
    };
    for (const element of resources) {
      const rawUrl = element.src || element.href;
      if (!rawUrl) continue;
      let resourceUrl;
      try {
        resourceUrl = new URL(rawUrl, location.href);
      } catch {
        continue;
      }

      if (isHttps && resourceUrl.protocol === "http:") mixedContentCount += 1;
      if (
        ["http:", "https:"].includes(resourceUrl.protocol) &&
        resourceUrl.origin !== location.origin
      ) {
        if (element.tagName === "SCRIPT") {
          const entry = trackExternal(resourceUrl.origin);
          entry.scripts += 1;
          externalScriptCount += 1;
          if (!element.integrity) {
            entry.scriptsWithoutSri += 1;
            externalScriptsWithoutSri += 1;
          }
        } else if (element.tagName === "LINK" &&
          element.rel?.toLowerCase().split(/\s+/).includes("stylesheet")) {
          const entry = trackExternal(resourceUrl.origin);
          entry.stylesheets += 1;
          externalStylesheetCount += 1;
          if (!element.integrity) {
            entry.stylesheetsWithoutSri += 1;
            externalStylesheetsWithoutSri += 1;
          }
        } else if (element.tagName === "IFRAME") {
          const entry = trackExternal(resourceUrl.origin);
          entry.frames += 1;
          externalIframeCount += 1;
          if (!element.hasAttribute("sandbox")) {
            entry.framesWithoutSandbox += 1;
            externalIframesWithoutSandbox += 1;
          }
        }
      }
    }
    if (externalResources.size) {
      security.push({
        level: "info",
        title: "Drittanbieter-Ressourcen erkannt",
        detail: `${externalResources.size} externe Herkunft(en) über ${externalScriptCount} Skript(e), ${externalStylesheetCount} Stylesheet(s) und ${externalIframeCount} Frame(s). Prüfe Anbieter, Zweck und CSP-Freigaben; es wurden keine zusätzlichen Anfragen gesendet.`
      });
    }
    if (mixedContentCount) {
      security.push({
        level: "warning",
        title: "Gemischte Inhalte (Mixed Content)",
        detail: `${mixedContentCount} Ressource(n) werden per HTTP in die HTTPS-Seite eingebunden. Stelle die Ressourcen auf HTTPS um oder entferne sie.`
      });
    }
    if (externalScriptsWithoutSri || externalStylesheetsWithoutSri) {
      security.push({
        level: "warning",
        title: "Externe Skripte/Stylesheets ohne SRI",
        detail: `${externalScriptsWithoutSri} Skript(e) und ${externalStylesheetsWithoutSri} Stylesheet(s) haben keine Subresource Integrity (SRI). Bei stabil versionierten CDN-Dateien SRI erwägen; dynamische Ressourcen sind nicht immer dafür geeignet.`
      });
    }
    if (externalIframesWithoutSandbox) {
      security.push({
        level: "info",
        title: "Externe Frames ohne sandbox",
        detail: `${externalIframesWithoutSandbox} externe Frame(s) haben kein sandbox-Attribut. Prüfe, ob die Einbettung nötig ist und sich mit einer möglichst restriktiven Sandbox betreiben lässt.`
      });
    }

    let crossOriginFormCount = 0;
    for (const form of Array.from(document.forms).slice(0, 200)) {
      try {
        const actionUrl = new URL(form.action || location.href, location.href);
        if (
          ["http:", "https:"].includes(actionUrl.protocol) &&
          actionUrl.origin !== location.origin
        ) {
          crossOriginFormCount += 1;
        }
      } catch {
        continue;
      }
    }
    if (crossOriginFormCount) {
      security.push({
        level: "info",
        title: "Formulare mit Cross-Origin-Ziel",
        detail: `${crossOriginFormCount} Formular(e) senden an eine andere Herkunft. Das kann beabsichtigt sein, etwa bei Zahlungsdiensten; gleiche jedes Ziel mit einer bekannten Allowlist ab und übermittle keine unnötigen Daten.`
      });
    }

    const passwordForms = Array.from(document.forms).filter((form) =>
      form.querySelector('input[type="password"]')
    );
    const getPasswordForms = passwordForms.filter(
      (form) => (form.method || "get").toLowerCase() === "get"
    ).length;
    const insecurePasswordForms = passwordForms.filter((form) => {
      try {
        return new URL(form.action || location.href, location.href).protocol === "http:";
      } catch {
        return false;
      }
    }).length;
    if (getPasswordForms) {
      security.push({
        level: "warning",
        title: "Passwortformular mit GET-Methode",
        detail: `${getPasswordForms} Passwortformular(e) verwenden GET. Zugangsdaten dürfen nicht in URL, Browser-Verlauf oder Referrer gelangen; verwende POST über HTTPS.`
      });
    }
    if (insecurePasswordForms) {
      security.push({
        level: "warning",
        title: "Passwortformular sendet über HTTP",
        detail: `${insecurePasswordForms} Passwortformular(e) senden an eine HTTP-Adresse. Zieladresse auf HTTPS umstellen.`
      });
    }
    if (passwordForms.length) {
      let postFormCount = 0;
      let httpsActionCount = 0;
      let unknownActionCount = 0;
      let passwordAutocompleteCount = 0;
      let csrfNameHintCount = 0;
      for (const form of passwordForms) {
        if ((form.method || "get").toLowerCase() === "post") postFormCount += 1;
        try {
          if (new URL(form.action || location.href, location.href).protocol === "https:") {
            httpsActionCount += 1;
          }
        } catch {
          unknownActionCount += 1;
        }
        const passwordFields = Array.from(
          form.querySelectorAll('input[type="password"]')
        );
        if (passwordFields.some((field) =>
          ["current-password", "new-password"].includes(
            (field.autocomplete ?? "").toLowerCase()
          )
        )) {
          passwordAutocompleteCount += 1;
        }
        if (Array.from(form.querySelectorAll('input[type="hidden"]')).some((field) =>
          /(?:csrf|xsrf|authenticity|requestverificationtoken)/i.test(field.name ?? "")
        )) {
          csrfNameHintCount += 1;
        }
      }
      security.push({
        level: "info",
        title: "Passiver Loginformular-Audit",
        detail: `${passwordForms.length} Passwortformular(e) erkannt; ${postFormCount} verwenden POST, ${httpsActionCount} haben ein HTTPS-Ziel, ${unknownActionCount} haben ein nicht auswertbares Ziel, ${passwordAutocompleteCount} kennzeichnen das Passwortfeld mit autocomplete und ${csrfNameHintCount} enthalten einen CSRF-ähnlichen Hidden-Fieldnamen. Es wurden keine Formularwerte gelesen oder Formulare abgesendet; CSRF-Schutz und Authentifizierungslogik wurden nicht validiert.`,
        source: "Passive DOM-Analyse",
        detectionMethod: "Auswertung von Formularmethoden und Feldattributen ohne Formularübermittlung",
        confidence: "low",
        technicalEvidence: {
          passwordFormCount: passwordForms.length,
          postFormCount,
          httpsActionCount,
          unknownActionCount,
          passwordAutocompleteCount,
          csrfNameHintCount,
          formsSubmitted: false,
          fieldValuesRead: false
        }
      });
    }

    const sensitiveFieldTypes = new Set(["password", "email", "tel"]);
    const sensitiveAutocomplete = new Set([
      "cc-name", "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year",
      "cc-csc", "current-password", "new-password", "one-time-code",
      "transaction-amount", "transaction-currency"
    ]);
    const sensitiveNameParts = new Set([
      "account", "accountnumber", "bank", "card", "cc", "cvc", "cvv",
      "email", "iban", "password", "phone", "secret", "securitycode",
      "ssn", "taxid", "token"
    ]);
    let sensitiveGetForms = 0;
    let sensitiveHttpForms = 0;
    let sensitiveFormCount = 0;
    for (const form of Array.from(document.forms).slice(0, 200)) {
      const fields = Array.from(form.querySelectorAll("input, textarea, select"));
      const hasSensitiveField = fields.some((field) => {
        const type = (field.type ?? "").toLowerCase();
        const autocomplete = (field.autocomplete ?? "").toLowerCase().split(/\s+/);
        const nameParts = (field.name ?? "")
          .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
          .toLowerCase()
          .split(/[^a-z0-9]+/)
          .filter(Boolean);
        return sensitiveFieldTypes.has(type) ||
          autocomplete.some((value) => sensitiveAutocomplete.has(value)) ||
          nameParts.some((part) => sensitiveNameParts.has(part));
      });
      if (!hasSensitiveField) continue;

      sensitiveFormCount += 1;
      if ((form.method || "get").toLowerCase() === "get") sensitiveGetForms += 1;
      try {
        if (new URL(form.action || location.href, location.href).protocol === "http:") {
          sensitiveHttpForms += 1;
        }
      } catch {
        continue;
      }
    }

    if (sensitiveGetForms || sensitiveHttpForms) {
      const risks = [];
      if (sensitiveGetForms) risks.push(`${sensitiveGetForms} verwendet GET`);
      if (sensitiveHttpForms) risks.push(`${sensitiveHttpForms} sendet an HTTP`);
      security.push({
        level: "warning",
        title: "Sensible Formulardaten mit unsicherem Übertragungsweg",
        detail: `${sensitiveFormCount} Formular(e) enthalten anhand von Feldtyp, autocomplete oder Feldnamen sensible Eingaben; ${risks.join(" und ")}. Prüfe Methode und Ziel auf HTTPS. Es wurden weder Feldwerte gelesen noch Anfragen gesendet.`,
        technicalEvidence: {
          sensitiveFormCount,
          sensitiveGetForms,
          sensitiveHttpForms,
          inspectedFieldProperties: ["type", "autocomplete", "name"],
          fieldValuesRead: false
        }
      });
    }

    const pathInputNames = new Set([
      "file", "filepath", "filename", "path", "directory", "dir", "folder",
      "template", "include", "download", "document", "resource", "asset"
    ]);
    const hasPathInputName = (name) => name
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .some((part) => pathInputNames.has(part));
    const hasPathQueryParameter = (url) => {
      let found = false;
      url.searchParams.forEach((_value, name) => {
        if (hasPathInputName(name)) found = true;
      });
      return found;
    };
    const endpointsWithPathInputs = new Set();

    for (const form of Array.from(document.forms).slice(0, 200)) {
      const fieldNames = Array.from(form.querySelectorAll("[name]"))
        .map((field) => field.name)
        .filter(hasPathInputName);
      let actionUrl;
      try {
        actionUrl = new URL(form.action || location.href, location.href);
      } catch {
        continue;
      }

      if (fieldNames.length || hasPathQueryParameter(actionUrl)) {
        endpointsWithPathInputs.add("Formular");
      }
    }

    for (const link of Array.from(document.querySelectorAll("a[href]")).slice(0, 500)) {
      let linkUrl;
      try {
        linkUrl = new URL(link.href, location.href);
      } catch {
        continue;
      }
      if (hasPathQueryParameter(linkUrl)) {
        endpointsWithPathInputs.add("Link");
      }
    }

    if (endpointsWithPathInputs.size) {
      security.push({
        level: "info",
        title: "Datei-/Pfad-Eingaben zur manuellen Prüfung erkannt",
        detail: `Bereits gerenderte ${[...endpointsWithPathInputs].join(" und ")} enthalten Felder oder URL-Parameter mit Datei-/Pfadbezug. Das ist kein Nachweis für Path Traversal. Prüfe serverseitig feste Basisverzeichnisse, erlaubte Dateinamen und kanonische Pfadvalidierung. Es wurden keine Testwerte gesendet.`
      });
    }

    // Passiver Scan auf clientseitige Anti-Patterns. Werte und Schlüssel von
    // clientseitigen Stores werden nie gelesen oder übertragen.
    const pageText = (document.documentElement?.outerHTML ?? "").slice(0, 1000000);
    const inlineScripts = Array.from(
      document.querySelectorAll("script:not([src])")
    ).slice(0, 300);
    let postMessageWildcard = 0;
    let inlineWithoutNonce = 0;
    let domXssScriptCount = 0;
    let messageHandlersWithoutOriginCheck = 0;
    const domXssSources = new Set();
    const domXssSinks = new Set();
    const sourcePatterns = [
      ["URL-Daten", /\blocation\s*\.\s*(?:search|hash|href)\b|\bURLSearchParams\b/i],
      ["Referrer", /\bdocument\s*\.\s*referrer\b/i],
      ["Message-Daten", /\b[A-Za-z_$][\w$]*\.data\b/]
    ];
    const sinkPatterns = [
      ["innerHTML/outerHTML", /\.\s*(?:innerHTML|outerHTML)\s*=/i],
      ["insertAdjacentHTML", /\.insertAdjacentHTML\s*\(/i],
      ["document.write", /\bdocument\s*\.\s*write(?:ln)?\s*\(/i],
      ["eval/Function", /\beval\s*\(|\bnew\s+Function\s*\(/i]
    ];
    for (const script of inlineScripts) {
      const scriptText = (script.textContent ?? "").slice(0, 100000);
      if (/\.postMessage\s*\(/.test(scriptText) && /['"]\*['"]/.test(scriptText)) {
        postMessageWildcard += 1;
      }
      if (!script.nonce) inlineWithoutNonce += 1;

      const sourceIndicators = sourcePatterns
        .filter(([, pattern]) => pattern.test(scriptText))
        .map(([label]) => label);
      const sinkIndicators = sinkPatterns
        .filter(([, pattern]) => pattern.test(scriptText))
        .map(([label]) => label);
      if (sourceIndicators.length && sinkIndicators.length) {
        domXssScriptCount += 1;
        sourceIndicators.forEach((indicator) => domXssSources.add(indicator));
        sinkIndicators.forEach((indicator) => domXssSinks.add(indicator));
      }

      const hasMessageHandler =
        /\baddEventListener\s*\(\s*["']message["']|\.onmessage\s*=/.test(scriptText);
      if (hasMessageHandler) {
        const dataVariables = [...scriptText.matchAll(/\b([A-Za-z_$][\w$]*)\.data\b/g)]
          .map((match) => match[1]);
        const checksMessageOrigin = dataVariables.some((name) =>
          new RegExp(`\\b${name}\\.origin\\b`).test(scriptText)
        );
        if (dataVariables.length && !checksMessageOrigin) {
          messageHandlersWithoutOriginCheck += 1;
        }
      }
    }
    if (domXssScriptCount) {
      security.push({
        level: "info",
        title: "Möglicher DOM-XSS-Datenfluss im Inline-Skript",
        detail: `In ${domXssScriptCount} Inline-Skript(en) wurden Eingabequellen (${[...domXssSources].join(", ")}) und HTML-/Code-Sinks (${[...domXssSinks].join(", ")}) gemeinsam erkannt. Das ist eine statische Heuristik, kein nachgewiesener Datenfluss oder XSS. Prüfe Validierung, Escaping und sichere DOM-APIs; es wurden keine Payloads ausgeführt oder gesendet.`,
        technicalEvidence: {
          inlineScriptCount: domXssScriptCount,
          sourceIndicators: [...domXssSources],
          sinkIndicators: [...domXssSinks],
          scriptsExecuted: false
        }
      });
    }
    if (messageHandlersWithoutOriginCheck) {
      security.push({
        level: "info",
        title: "postMessage-Handler ohne erkennbaren event.origin-Zugriff",
        detail: `${messageHandlersWithoutOriginCheck} Inline-Skript(e) verarbeiten event.data in einem message-Handler, ohne für dieselbe Event-Variable einen Zugriff auf event.origin zu zeigen. Prüfe eine exakte Origin-Allowlist und validiere zusätzlich das Nachrichtenformat; dies ist kein bestätigter Exploit.`,
        technicalEvidence: {
          inlineScriptCount: messageHandlersWithoutOriginCheck,
          originCheckDetected: false
        }
      });
    }
    if (postMessageWildcard) {
      security.push({
        level: "info",
        title: "postMessage mit Wildcard-Ziel erkannt",
        detail: `${postMessageWildcard} Inline-Skript(e) rufen postMessage mit Ziel-Origin '*' auf. Das ist kein Nachweis einer Schwachstelle; prüfe, ob dabei sensible Daten versendet werden, und beschränke targetOrigin auf die Empfänger-Origin.`
      });
    }
    if (inlineWithoutNonce) {
      security.push({
        level: "info",
        title: "Inline-Skripte ohne Nonce",
        detail: `${inlineWithoutNonce} Inline-Skript(e) haben kein nonce-Attribut. Eine CSP mit Hashes oder Nonces könnte sie nicht ausführen; ohne schützende CSP sind sie Teil der XSS-Angriffsfläche.`
      });
    }

    try {
      const sensitiveStorageKeys = [];
      for (const [storeName, store] of [["localStorage", localStorage], ["sessionStorage", sessionStorage]]) {
        for (const name of Object.keys(store)) {
          if (/token|session|auth|jwt|secret|credential|api[-_]?key/i.test(name)) {
            sensitiveStorageKeys.push(`${storeName}: ${name}`);
          }
        }
      }
      if (sensitiveStorageKeys.length) {
        security.push({
          level: "info",
          title: "Sensible Schlüsselnamen im clientseitigen Speicher",
          detail: `${sensitiveStorageKeys.length} Schlüsselname(n) deuten auf Authentifizierungs- oder Geheimnisdaten hin. Es wurden nur Namen gelesen, keine Werte. XSS-lesbare Tokens im Web-Storage sind ein häufiger Fund; prüfe Server-Authentifizierung und Ausgabe.`,
          technicalEvidence: { keyNames: sensitiveStorageKeys.slice(0, 10) }
        });
      }
    } catch {
      // Speicherzugriff kann durch Browser-Einstellungen blockiert sein.
    }

    const debugMarkers = resourceUrls.filter((resource) =>
      /react[-.]development\.js|@vite\/client|webpack-dev-server|livereload|\bdev-server\b|\bng\/_dev\b/i.test(resource)
    );
    if (debugMarkers.length) {
      security.push({
        level: "info",
        title: "Entwicklungs-/Debug-Build erkannt",
        detail: `${debugMarkers.length} geladene Ressource(n) stammen aus einer Entwicklungsumgebung (z. B. React Development, Vite/webpack-Dev-Server). Development-Builds sind größer, langsamer und geben interne Struktur preis.`
      });
    }

    const sourceMapHints = [
      ...pageText.match(/sourceMappingURL=[^\s'"]+/g) ?? [],
      ...resourceUrls.filter((resource) => /\.map(?:$|[?#])/i.test(resource))
    ];
    if (sourceMapHints.length) {
      security.push({
        level: "info",
        title: "Source-Map-Hinweis im Seitenquelltext",
        detail: `${sourceMapHints.length} Hinweis(e) auf Source-Maps im bereits gerenderten Quelltext. Öffentlich erreichbare Source-Maps geben Original-Quellcode und interne Struktur preis. Prüfe, ob .map-Dateien in Produktion ausgeliefert werden; es wurden keine zusätzlichen Anfragen gesendet.`
      });
    }

    try {
      if (globalThis.indexedDB?.databases) {
        const databases = await Promise.race([
          Promise.resolve(globalThis.indexedDB.databases()),
          new Promise((resolve) => setTimeout(() => resolve(null), 2000))
        ]);
        const sensitiveNames = Array.isArray(databases)
          ? databases
            .map((database) => database?.name)
            .filter((name) => typeof name === "string" &&
              /token|session|auth|jwt|secret|credential|api[-_]?key/i.test(name))
            .slice(0, 10)
          : [];
        if (sensitiveNames.length) {
          security.push({
            level: "info",
            title: "Sensible IndexedDB-Datenbanknamen",
            detail: `${sensitiveNames.length} IndexedDB-Datenbank(en) deuten anhand des Namens auf Authentifizierungs- oder Geheimnisdaten hin. Es wurden nur Namen gelesen, keine Einträge.`,
            technicalEvidence: { databaseNames: sensitiveNames }
          });
        }
      }
    } catch {
      // Datenbankauflistung kann durch Browser-Einstellungen blockiert sein.
    }

    // Passiver DOM-Scan auf offengelegte Geheimnisse. Werte werden nie vollständig
    // übertragen: nur Typ, Anzahl und eine maskierte Vorschau.
    const secretPageText = pageText;
    const secretPatterns = [
      ["warning", "AWS-Zugriffsschlüssel (AKIA)", /\bAKIA[0-9A-Z]{16}\b/g],
      ["warning", "Privater Schlüssel im Seitenquelltext", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g],
      ["warning", "Google-API-Schlüssel", /\bAIza[0-9A-Za-z_-]{35}\b/g],
      ["warning", "Stripe-Live-Schlüssel", /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g],
      ["warning", "GitHub-Token", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g],
      ["warning", "SendGrid-API-Schlüssel", /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g],
      ["info", "Slack-Token", /\bxox[bpars]-[0-9a-zA-Z-]{10,}\b/g],
      ["info", "Bearer-Token im Seitenquelltext", /\bBearer\s+[A-Za-z0-9._~-]{24,}/g],
      ["info", "JSON-Web-Token im Seitenquelltext", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g]
    ];
    const secretFindings = [];
    for (const [level, label, pattern] of secretPatterns) {
      const matches = [...new Set(secretPageText.match(pattern) ?? [])];
      if (!matches.length) continue;
      secretFindings.push({
        level,
        title: `Offengelegtes Geheimnis: ${label}`,
        detail: `${matches.length} Treffer im bereits gerenderten Seitenquelltext. Prüfe das Deployment: Schlüssel rotieren, aus dem Quelltext entfernen und über Geheimnisverwaltung ausliefern. Der vollständige Wert wurde nicht übertragen.`,
        source: "Passive DOM-Analyse",
        detectionMethod: "Musterabgleich im gerenderten DOM ohne zusätzliche Anfragen",
        confidence: matches.length === 1 && level === "info" ? "low" : "medium",
        technicalEvidence: {
          matchCount: matches.length,
          maskedPreviews: matches.slice(0, 3).map((match) =>
            `${match.slice(0, 4)}… (Länge ${match.length})`
          )
        }
      });
    }
    security.push(...secretFindings);

    const jwtMetadataPattern = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.(?:[A-Za-z0-9_-]+)?(?=$|[^A-Za-z0-9_-])/g;
    const jwtMatches = [...new Set(secretPageText.match(jwtMetadataPattern) ?? [])];
    let unsignedJwtCount = 0;
    let missingExpiryCount = 0;
    let expiredExpiryCount = 0;
    for (const token of jwtMatches.slice(0, 50)) {
      try {
        const [encodedHeader, encodedPayload] = token.split(".");
        const decodeSegment = (segment) => {
          const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
          const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
          const bytes = Uint8Array.from(atob(padded), (character) =>
            character.charCodeAt(0)
          );
          return JSON.parse(new TextDecoder().decode(bytes));
        };
        const header = decodeSegment(encodedHeader);
        const payload = decodeSegment(encodedPayload);
        if (!header || typeof header !== "object" || Array.isArray(header) ||
            !payload || typeof payload !== "object" || Array.isArray(payload)) {
          continue;
        }
        if (header.alg === "none") unsignedJwtCount += 1;
        if (!Object.prototype.hasOwnProperty.call(payload, "exp")) {
          missingExpiryCount += 1;
        } else if (
          typeof payload.exp === "number" &&
          Number.isFinite(payload.exp) &&
          payload.exp * 1000 <= Date.now()
        ) {
          expiredExpiryCount += 1;
        }
      } catch {
        continue;
      }
    }
    if (unsignedJwtCount || missingExpiryCount || expiredExpiryCount) {
      security.push({
        level: "info",
        title: "JWT-Metadaten mit Prüfansätzen erkannt",
        detail: `${unsignedJwtCount} Token(s) mit alg=none, ${missingExpiryCount} ohne exp-Claim und ${expiredExpiryCount} mit abgelaufenem exp-Claim gemäß lokaler Browseruhr unter den lokal auswertbaren JWTs. Header und Claims wurden nicht signaturverifiziert; serverseitige Akzeptanz ist unbekannt. Token- und Claim-Werte werden nicht exportiert.`,
        source: "Passive DOM-Analyse",
        detectionMethod: "Lokale Dekodierung ausgewählter JWT-Metadaten ohne Signaturprüfung oder Netzwerkanfragen",
        confidence: "low",
        technicalEvidence: {
          analyzedTokenCount: Math.min(jwtMatches.length, 50),
          truncated: jwtMatches.length > 50,
          unsignedJwtCount,
          missingExpiryCount,
          expiredExpiryCount,
          signatureVerified: false,
          claimValuesIncluded: false
        }
      });
    }

    const thirdParties = [...externalResources.values()]
      .sort((left, right) => {
        const total = (item) => item.scripts + item.stylesheets + item.frames;
        return total(right) - total(left) || left.origin.localeCompare(right.origin);
      });

    return {
      components: [...components.values()],
      security,
      thirdParties,
      sourceMapHints: [...new Set(sourceMapHints)].slice(0, 20)
    };
  }

  async function inspectActivePage(tabId) {
    if (!browser.scripting?.executeScript) {
      throw new Error("Firefox unterstützt die erforderliche Seitenanalyse-API nicht.");
    }
    const [injection] = await browser.scripting.executeScript({
      target: { tabId },
      func: inspectPage
    });
    if (!injection?.result) {
      throw new Error("Firefox hat kein Ergebnis für die passive Seitenanalyse zurückgegeben.");
    }
    return injection.result;
  }

  return { inspectResponseHeaders, inspectActivePage };
})();
