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

  // A wildcard CPE has no definitive version match (see cpe-matching).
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

    if (/cloudflare/i.test(text) || headers["cf-ray"]) hints.push("Cloudflare/CDN or reverse proxy");
    if (/cloudfront/i.test(text) || headers["x-amz-cf-id"]) hints.push("Amazon CloudFront/CDN");
    if (/varnish/i.test(text) || headers["x-varnish"]) hints.push("Varnish-Cache/Reverse-Proxy");
    if (headers.via) hints.push("Proxy-Gateway (Via-Header)");

    return [...new Set(hints)];
  }

  async function inspectPage() {
    const clientLibraries = [
      {
        name: "JavaScript: jQuery",
        category: "JavaScript dependency",
        osvPackage: { name: "jquery", ecosystem: "npm" },
        assetPattern: /(?:^|\/)jquery(?:\.min)?\.js$/i,
        expression: /(?:^|\/)jquery(?:[-.]v?)(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i
      },
      {
        name: "JavaScript: Bootstrap",
        category: "JavaScript dependency",
        osvPackage: { name: "bootstrap", ecosystem: "npm" },
        assetPattern: /(?:^|\/)bootstrap(?:\.min)?\.js$/i,
        expression: /(?:^|\/)bootstrap(?:[-.]v?)(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i
      },
      {
        name: "JavaScript: Lodash",
        slug: "lodash",
        category: "JavaScript dependency",
        osvPackage: { name: "lodash", ecosystem: "npm" },
        assetPattern: /(?:^|\/)lodash(?:\.min)?\.js$/i,
        expression: /(?:^|\/)lodash(?:[-.]v?)(\d+\.\d+(?:\.\d+)?)(?:[./-]|$)/i,
        cpe: (version) => `cpe:2.3:a:lodash:lodash:${version}:*:*:*:*:*:*:*`
      },
      {
        name: "JavaScript: AngularJS",
        category: "JavaScript dependency",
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
          name: `WordPress plugin: ${slug}`,
          slug,
          category: "WordPress plugin",
          version,
          source: "loaded plugin resource",
          confidence: "low",
          versionStatus: version ? "asset-query-unverified" : "unknown",
          detectionMethod: "Plugin path and optional ver parameter from an already loaded resource",
          note: version
            ? "Version hint from an asset URL; it may be a file or cache version rather than the installed plugin version."
            : "Plugin path is visible, but no version number was detected."
        });
      }

      if (/\/(?:components\/com_jce\/|plugins\/editors\/jce\/)/i.test(url.pathname)) {
        const queryVersion = url.searchParams.get("ver");
        addComponent({
          name: "Joomla JCE",
          slug: "jce",
          category: "Joomla editor plugin",
          version: /^\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?$/.test(queryVersion ?? "")
            ? queryVersion
            : null,
          source: "loaded JCE resource",
          confidence: "low",
          versionStatus: "asset-query-unverified",
          detectionMethod: "Path of an already loaded Joomla JCE resource",
          note: "JCE detected; the installed version often cannot be reliably determined from public resources."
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
            source: "loaded JavaScript resource",
            confidence: "low",
            versionStatus: version ? "asset-url-unverified" : "unknown",
            detectionMethod: "File name or query parameter of an already loaded resource",
            cpe: version && library.cpe ? library.cpe(version) : null,
            note: version
              ? "Version hint from a publicly loaded asset URL; verify it against the deployment before making an update decision."
              : "Library detected, but no reliable version number was found in the loaded resource."
          });
        }
      }
    }

    const security = [];
    const routeSources = [
      {
        kind: "Resource",
        urls: resourceUrls
      },
      {
        kind: "Link",
        urls: Array.from(document.querySelectorAll("a[href]"))
          .slice(0, 500)
          .map((anchor) => anchor.href)
      },
      {
        kind: "Form",
        urls: Array.from(document.forms)
          .slice(0, 200)
          .map((form) => form.action || location.href)
      }
    ];
    const sensitiveQueryPatterns = [
      ["credential", /(?:token|secret|password|passwd|credential|apikey|clientkey|privatekey|authorization|jwt)$/],
      ["session", /(?:session|sessionid|jsessionid)$|^sid$/],
      ["personal-data", /(?:email|phone|mobile|ssn|socialsecurity(?:number)?|iban|accountnumber|cardnumber|dateofbirth|birthdate|passport|taxid)/],
      ["verification-code", /(?:otp|onetimecode|verificationcode|authcode|authorizationcode|codeverifier)$/]
    ];
    const sensitiveQueryReferences = new Set();
    const sensitiveQuerySources = new Set();
    const sensitiveQueryCategoryCounts = Object.fromEntries(
      sensitiveQueryPatterns.map(([category]) => [category, 0])
    );
    let sensitiveQueryReferenceCount = 0;
    let sameOriginSensitiveQueryReferences = 0;
    let crossOriginSensitiveQueryReferences = 0;
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (
            !["http:", "https:"].includes(target.protocol) ||
            target.username ||
            target.password
          ) {
            continue;
          }
          const matchedParameters = new Map();
          for (const name of target.searchParams.keys()) {
            const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
            const match = sensitiveQueryPatterns.find(([, pattern]) => pattern.test(normalized));
            if (match) matchedParameters.set(normalized, match[0]);
          }
          if (!matchedParameters.size) continue;

          const signature = JSON.stringify([
            routeSource.kind,
            target.origin,
            target.pathname,
            [...matchedParameters.keys()].sort()
          ]);
          if (sensitiveQueryReferences.has(signature)) continue;
          sensitiveQueryReferences.add(signature);
          sensitiveQueryReferenceCount += 1;
          sensitiveQuerySources.add(routeSource.kind);
          if (target.origin === location.origin) {
            sameOriginSensitiveQueryReferences += 1;
          } else {
            crossOriginSensitiveQueryReferences += 1;
          }
          for (const category of matchedParameters.values()) {
            sensitiveQueryCategoryCounts[category] += 1;
          }
        } catch {
          continue;
        }
      }
    }
    const sensitiveQueryParameterCount = Object.values(sensitiveQueryCategoryCounts)
      .reduce((total, count) => total + count, 0);
    if (sensitiveQueryParameterCount) {
      const categories = Object.entries(sensitiveQueryCategoryCounts)
        .filter(([, count]) => count > 0)
        .map(([category, count]) => `${category}: ${count}`)
        .join(", ");
      security.push({
        level: "warning",
        title: "Sensitive-looking query parameters in rendered URLs",
        detail: `${sensitiveQueryParameterCount} parameter name(s) across ${sensitiveQueryReferenceCount} rendered URL reference(s) matched credential, session, personal-data, or verification-code patterns (${categories}). Query values and full URLs are not included. URLs can expose data through browser history, referrers, and server logs; review them manually. This heuristic does not confirm that values are sensitive. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Name-only matching of query parameters in rendered links, forms, and already-loaded resources",
        confidence: "low",
        technicalEvidence: {
          categoryCounts: sensitiveQueryCategoryCounts,
          urlReferenceCount: sensitiveQueryReferenceCount,
          sameOriginReferences: sameOriginSensitiveQueryReferences,
          crossOriginReferences: crossOriginSensitiveQueryReferences,
          sourceKinds: [...sensitiveQuerySources].sort(),
          queryValuesIncluded: false,
          fullUrlsIncluded: false,
          activeRequests: false
        }
      });
    }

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
        title: "API and administration routes found in the page DOM",
        detail: `${paths.length} same-origin path hint(s) found in rendered links, forms, or resources. Dynamic segments were redacted; query parameters and fragments were omitted. These paths are reconnaissance hints, not confirmed endpoints. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Same-origin path matching in already rendered DOM references without network requests",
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
        title: "Website loaded over HTTP",
        detail: "HTTPS protects the connection from eavesdropping and tampering. Consider whether the website can be served entirely over HTTPS."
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
        title: "Third-party resources detected",
        detail: `${externalResources.size} external origin(s) across ${externalScriptCount} script(s), ${externalStylesheetCount} stylesheet(s), and ${externalIframeCount} frame(s). Review the providers, purpose, and CSP allowlists. No additional requests were sent.`
      });
    }
    if (mixedContentCount) {
      security.push({
        level: "warning",
        title: "Mixed content",
        detail: `${mixedContentCount} resource(s) are loaded over HTTP on an HTTPS page. Serve these resources over HTTPS or remove them.`
      });
    }
    if (externalScriptsWithoutSri || externalStylesheetsWithoutSri) {
      security.push({
        level: "warning",
        title: "External scripts or stylesheets without SRI",
        detail: `${externalScriptsWithoutSri} script(s) and ${externalStylesheetsWithoutSri} stylesheet(s) have no Subresource Integrity (SRI). Consider SRI for versioned CDN files; dynamic resources may not be suitable.`
      });
    }
    if (externalIframesWithoutSandbox) {
      security.push({
        level: "info",
        title: "External frames without sandbox",
        detail: `${externalIframesWithoutSandbox} external frame(s) have no sandbox attribute. Check whether embedding is required and whether a restrictive sandbox can be used.`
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
        title: "Forms with a cross-origin destination",
        detail: `${crossOriginFormCount} form(s) submit to another origin. This may be intentional, for example for a payment provider; verify each destination against a known allowlist and avoid sending unnecessary data.`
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
        title: "Password form uses GET",
        detail: `${getPasswordForms} password form(s) use GET. Credentials should not appear in URLs, browser history, or referrers; use POST over HTTPS.`
      });
    }
    if (insecurePasswordForms) {
      security.push({
        level: "warning",
        title: "Password form submits over HTTP",
        detail: `${insecurePasswordForms} password form(s) submit to an HTTP address. Use an HTTPS destination.`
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
        title: "Passive login form audit",
        detail: `${passwordForms.length} password form(s) detected; ${postFormCount} use POST, ${httpsActionCount} have an HTTPS destination, ${unknownActionCount} have an unreadable destination, ${passwordAutocompleteCount} label the password field with autocomplete, and ${csrfNameHintCount} contain a CSRF-like hidden field name. No form values were read or submitted; CSRF protection and authentication logic were not validated.`,
        source: "Passive DOM analysis",
        detectionMethod: "Inspection of form methods and field attributes without submitting forms",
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
      if (sensitiveGetForms) risks.push(`${sensitiveGetForms} use GET`);
      if (sensitiveHttpForms) risks.push(`${sensitiveHttpForms} submit to HTTP`);
      security.push({
        level: "warning",
        title: "Sensitive form data uses an insecure transport",
        detail: `${sensitiveFormCount} form(s) contain sensitive inputs based on field type, autocomplete, or field names; ${risks.join(" and ")}. Check that the method and destination use HTTPS. No field values were read and no requests were sent.`,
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
        endpointsWithPathInputs.add("Form");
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
        title: "File or path inputs found for manual review",
        detail: `Rendered ${[...endpointsWithPathInputs].join(" and ")} contain fields or URL parameters related to files or paths. This does not prove path traversal. Review server-side base directories, allowed filenames, and canonical path validation. No test values were sent.`
      });
    }

    // Passively scan for client-side anti-patterns. Values and keys from
    // client-side stores are never read or transmitted.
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
      ["URL data", /\blocation\s*\.\s*(?:search|hash|href)\b|\bURLSearchParams\b/i],
      ["Referrer", /\bdocument\s*\.\s*referrer\b/i],
      ["message data", /\b[A-Za-z_$][\w$]*\.data\b/]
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
        title: "Potential DOM XSS data flow in an inline script",
        detail: `Both input sources (${[...domXssSources].join(", ")}) and HTML/code sinks (${[...domXssSinks].join(", ")}) were found in ${domXssScriptCount} inline script(s). This is a static heuristic, not a confirmed data flow or XSS. Review validation, escaping, and safe DOM APIs. No payloads were executed or sent.`,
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
        title: "postMessage handler with no detected event.origin check",
        detail: `${messageHandlersWithoutOriginCheck} inline script(s) process event.data in a message handler without a detected access to event.origin for the same event variable. Check for an exact origin allowlist and validate the message format. This is not a confirmed exploit.`,
        technicalEvidence: {
          inlineScriptCount: messageHandlersWithoutOriginCheck,
          originCheckDetected: false
        }
      });
    }
    if (postMessageWildcard) {
      security.push({
        level: "info",
        title: "postMessage with a wildcard target detected",
        detail: `${postMessageWildcard} inline script(s) call postMessage with target origin '*'. This does not prove a vulnerability; check whether sensitive data is sent and restrict targetOrigin to the recipient origin.`
      });
    }
    if (inlineWithoutNonce) {
      security.push({
        level: "info",
        title: "Inline scripts without a nonce",
        detail: `${inlineWithoutNonce} inline script(s) have no nonce attribute. A CSP using hashes or nonces may block them; without a protective CSP, they are part of the XSS attack surface.`,
        technicalEvidence: { scriptCount: inlineWithoutNonce, valuesIncluded: false, activeRequests: false }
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
          title: "Sensitive key names in client-side storage",
          detail: `${sensitiveStorageKeys.length} key name(s) suggest authentication or secret data. Only names were read, not values. Tokens accessible to XSS in web storage are a common finding; review server-side authentication and token delivery.`,
          technicalEvidence: { keyNames: sensitiveStorageKeys.slice(0, 10) }
        });
      }
    } catch {
      // Browser settings may block access to storage.
    }

    const debugMarkers = resourceUrls.filter((resource) =>
      /react[-.]development\.js|@vite\/client|webpack-dev-server|livereload|\bdev-server\b|\bng\/_dev\b/i.test(resource)
    );
    if (debugMarkers.length) {
      security.push({
        level: "info",
        title: "Development or debug build detected",
        detail: `${debugMarkers.length} loaded resource(s) appear to come from a development environment (for example, React Development or a Vite/webpack dev server). Development builds are larger, slower, and may reveal internal structure.`
      });
    }

    const sourceMapHints = [
      ...pageText.match(/sourceMappingURL=[^\s'"]+/g) ?? [],
      ...resourceUrls.filter((resource) => /\.map(?:$|[?#])/i.test(resource))
    ];
    if (sourceMapHints.length) {
      security.push({
        level: "info",
        title: "Source map reference in page source",
        detail: `${sourceMapHints.length} source map reference(s) were found in already rendered source. Publicly accessible source maps can expose original source code and internal structure. Check whether .map files are served in production. No additional requests were sent.`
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
            title: "Sensitive IndexedDB database names",
            detail: `${sensitiveNames.length} IndexedDB database name(s) suggest authentication or secret data. Only names were read, not entries.`,
            technicalEvidence: { databaseNames: sensitiveNames }
          });
        }
      }
    } catch {
      // Browser settings may block database enumeration.
    }

    // Passively scan the DOM for exposed secrets. Full values are never
    // transmitted; only the type, count, and a masked preview are included.
    const secretPageText = pageText;
    const secretPatterns = [
      ["warning", "AWS access key (AKIA)", /\bAKIA[0-9A-Z]{16}\b/g],
      ["warning", "Private key in page source", /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g],
      ["warning", "Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
      ["warning", "Stripe live key", /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g],
      ["warning", "GitHub-Token", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g],
      ["warning", "SendGrid API key", /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g],
      ["info", "Slack-Token", /\bxox[bpars]-[0-9a-zA-Z-]{10,}\b/g],
      ["warning", "Twilio account SID", /\bAC[0-9a-f]{32}\b/g],
      ["info", "Mailgun API key", /\bkey-[0-9a-fA-F]{32}\b/g],
      ["warning", "Resend API key", /\bre_[A-Za-z0-9]{24,}\b/g],
      ["info", "Bearer token in page source", /\bBearer\s+[A-Za-z0-9._~-]{24,}/g],
      ["info", "JSON web token in page source", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g]
    ];
    const secretFindings = [];
    for (const [level, label, pattern] of secretPatterns) {
      const matches = [...new Set(secretPageText.match(pattern) ?? [])];
      if (!matches.length) continue;
      secretFindings.push({
        level,
        title: `Exposed secret: ${label}`,
        detail: `${matches.length} match(es) in already rendered page source. Review the deployment, rotate the key, remove it from source, and provide it through a secrets manager. The full value was not transmitted.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: matches.length === 1 && level === "info" ? "low" : "medium",
        technicalEvidence: {
          matchCount: matches.length,
          maskedPreviews: matches.slice(0, 3).map((match) =>
            `${match.slice(0, 4)}… (length ${match.length})`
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
        title: "JWT metadata with review indicators detected",
        detail: `Among locally parsed JWTs, ${unsignedJwtCount} use alg=none, ${missingExpiryCount} lack an exp claim, and ${expiredExpiryCount} have an exp claim that is expired according to the local browser clock. Headers and claims were not signature-verified; server-side acceptance is unknown. Token and claim values are not exported.`,
        source: "Passive DOM analysis",
        detectionMethod: "Local decoding of selected JWT metadata without signature verification or network requests",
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

    // Red-team hints, derived from offensive testing methodologies. All
    // checks are passive pattern observations on already rendered source;
    // they are manual review hints, not confirmed vulnerabilities.
    const errorFingerprintGroups = [
      ["warning", "Possible SQL error message exposed in rendered source", [
        /you have an error in your sql syntax/i,
        /warning: mysql(?:i)?_[a-z_]+\(\)/i,
        /unclosed quotation mark after the character string/i,
        /pg_query\(\):?\s*(?:query failed|error)/i,
        /fatal(?: error)?:\s*(?:uncaught )?pg_/i,
        /\bORA-\d{5}\b/,
        /psycopg2\.(?:operational|programming)error/i,
        /\bSQLSTATE\[[0-9A-Z]{5}\]/,
        /\bSQLite3?::query\(\):?:?\s/i,
        /uncaught mysqli_sql_exception/i
      ]],
      ["warning", "Framework or application debug output exposed", [
        /traceback \(most recent call last\)/i,
        /\bwerkzeug debugger\b/i,
        /you're seeing this page because DEBUG=True/i,
        /\bwhoops,\s*(?:we|it) looks like something went wrong/i,
        /\blaravel\b.*\bexception\b.*\bignition\b/i,
        /\btwig error\b/i,
        /\bjinja2?\b.*\berror\b.*\btraceback\b/i,
        /\bfatal error:\s*uncaught exception/i,
        /\bat (?:[a-z0-9_$.]+\.)?[A-Z][A-Za-z0-9_$]*\.[a-zA-Z0-9_$]+\([A-Za-z]+\.java:\d+\)/,
        /\bjava\.lang\.(?:NullPointer|ClassCast|IllegalArgument)Exception\b/,
        /\bSystem\.[A-Za-z]\w*Exception:/
      ]],
      ["info", "Directory listing pattern in rendered source", [
        /\bindex of\s*\/(?:[a-z0-9._~-]+\/?)*\b/i,
        /\bDirectory listing for\s/i
      ]]
    ];
    for (const [level, label, patterns] of errorFingerprintGroups) {
      const matched = patterns.filter((pattern) => pattern.test(pageText));
      if (!matched.length) continue;
      security.push({
        level,
        title: label,
        detail: `Error or debug fingerprints matched in already rendered page source. Framework error output can reveal stack traces, file paths, and framework versions that guide targeted attacks. Verify the affected endpoint manually and disable verbose error output in production. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Error fingerprint matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: {
          matchedPatternCount: matched.length,
          samplesExcluded: true,
          fullMatchesIncluded: false
        }
      });
    }

    const redirectParamNames = new Set([
      "redirect", "redirect_uri", "redirect_url", "return", "returnurl",
      "returnurl", "next", "goto", "url", "uri", "target", "dest",
      "destination", "callback", "continue", "rurl", "r", "u"
    ]);
    const ssrfParamNames = new Set([
      "url", "uri", "target", "dest", "destination", "proxy", "proxyhost",
      "fetch", "fetchurl", "image", "img", "imgsrc", "path", "file",
      "load", "source", "domain", "host", "webhook", "feed", "template"
    ]);
    const redirectParamHits = new Map();
    const ssrfParamHits = new Map();
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (!["http:", "https:"].includes(target.protocol)) continue;
          for (const name of target.searchParams.keys()) {
            const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
            if (redirectParamNames.has(normalized)) redirectParamHits.set(normalized, (redirectParamHits.get(normalized) ?? 0) + 1);
            if (ssrfParamNames.has(normalized)) ssrfParamHits.set(normalized, (ssrfParamHits.get(normalized) ?? 0) + 1);
          }
        } catch {
          continue;
        }
      }
    }
    if (redirectParamHits.size) {
      security.push({
        level: "info",
        title: "Open-redirect candidate parameters in rendered URLs",
        detail: `Rendered URL references use parameter names commonly used for redirects (${[...redirectParamHits.keys()].sort().join(", ")}). Open redirect behavior depends on how the server validates these values; probe values and full URLs are not included. Confirm manually whether the parameter is reflected into a redirect without validation. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Name-only matching of redirect-like query parameters in rendered links, forms, and resources",
        confidence: "low",
        technicalEvidence: {
          parameterNames: [...redirectParamHits.keys()].sort(),
          referenceCounts: Object.fromEntries(redirectParamHits),
          valuesIncluded: false,
          activeRequests: false
        }
      });
    }
    if (ssrfParamHits.size) {
      security.push({
        level: "info",
        title: "SSRF candidate parameters in rendered URLs",
        detail: `Rendered URL references use parameter names commonly used for server-side URL fetching (${[...ssrfParamHits.keys()].sort().join(", ")}). SSRF applicability depends on server-side handling; the heuristic matches names only and does not observe server behavior. Verify manually whether the parameter controls a server-side request. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Name-only matching of fetch-like query parameters in rendered links, forms, and resources",
        confidence: "low",
        technicalEvidence: {
          parameterNames: [...ssrfParamHits.keys()].sort(),
          referenceCounts: Object.fromEntries(ssrfParamHits),
          valuesIncluded: false,
          activeRequests: false
        }
      });
    }

    // OAuth/OIDC flow parameters, derived from offensive-oauth methodology.
    // Flow parameters in rendered URLs reveal the authorization design and the
    // parameters an attacker targets in redirect-uri and CSRF-binding probes.
    const oauthParamNames = new Set([
      "clientid", "redirecturi", "responsetype", "nonce",
      "codechallenge", "codechallengemethod", "idtoken",
      "accesstoken", "requesturi"
    ]);
    const oauthParamHits = new Map();
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (!["http:", "https:"].includes(target.protocol)) continue;
          for (const name of target.searchParams.keys()) {
            const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
            if (oauthParamNames.has(normalized)) oauthParamHits.set(normalized, (oauthParamHits.get(normalized) ?? 0) + 1);
          }
        } catch {
          continue;
        }
      }
    }
    if (oauthParamHits.size) {
      security.push({
        level: "info",
        title: "OAuth/OIDC flow parameters in rendered URLs",
        detail: `Rendered URL references use parameter names from OAuth/OIDC authorization flows (${[...oauthParamHits.keys()].sort().join(", ")}). These parameters are the target of redirect_uri manipulation, CSRF-state omission, and PKCE-downgrade probes. Verify manually that redirect_uri is allowlisted, state is validated, and PKCE is enforced. Parameter values are not included. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Name-only matching of OAuth/OIDC query parameters in rendered links, forms, and resources",
        confidence: "low",
        technicalEvidence: {
          parameterNames: [...oauthParamHits.keys()].sort(),
          referenceCounts: Object.fromEntries(oauthParamHits),
          valuesIncluded: false,
          activeRequests: false
        }
      });
    }

    const multipartForms = Array.from(document.forms)
      .filter((form) => /multipart\/form-data/i.test(form.enctype ?? ""))
      .slice(0, 50);
    if (multipartForms.length) {
      security.push({
        level: "info",
        title: "Multipart upload forms detected",
        detail: `${multipartForms.length} form(s) submit multipart/form-data, the encoding used by file uploads. Upload handling (allowed types, storage location, content-type validation) cannot be assessed passively; unauthorized or unrestricted upload endpoints are a common high-severity finding. Verify manually that uploads validate type, size, and content, and never trust client-provided filenames.`,
        source: "Passive DOM analysis",
        detectionMethod: "Form enctype inspection in the rendered DOM without additional requests",
        confidence: "medium",
        technicalEvidence: {
          formCount: multipartForms.length,
          actionSchemes: [...new Set(multipartForms.map((form) => {
            try {
              return new URL(form.action || location.href, location.href).protocol;
            } catch {
              return "invalid";
            }
          }))],
          fieldValuesIncluded: false
        }
      });
    }

    const graphqlMatches = [...new Set(pageText.match(/https?:\/\/[^\s"'<>]+\/graphql(?:\/[a-z0-9_-]*)?/gi) ?? [])];
    const graphqlPaths = [...new Set((pageText.match(/["'`]\/(?:api\/)?graphql\b/gi) ?? []))];
    if (graphqlMatches.length || graphqlPaths.length) {
      security.push({
        level: "info",
        title: "GraphQL endpoint referenced in rendered source",
        detail: `A GraphQL endpoint reference was found in already rendered source. GraphQL deployments commonly expose introspection and field suggestions that allow schema enumeration; check whether introspection is disabled in production and whether the API authorizes per-field. No probe was sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching for GraphQL endpoint references in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: {
          absoluteReferenceCount: graphqlMatches.length,
          pathReferenceCount: graphqlPaths.length,
          endpointValuesIncluded: false
        }
      });
    }

        const commentMatches = [...pageText.matchAll(/<!--([\s\S]{0,300}?)-->/g)]
      .map((match) => match[1])
      .filter((content) => /(?:todo|fixme|password|secret|internal|staging|dev|admin|root)/i.test(content))
      .slice(0, 50);
    if (commentMatches.length) {
      security.push({
        level: "info",
        title: "Internal references in HTML comments",
        detail: `${commentMatches.length} HTML comment(s) contain development or internal references. Comments remain visible to every visitor and can leak internal names, credentials, or planning notes. Review manually and remove comments from production output. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Comment content matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { matchCount: commentMatches.length, commentValuesIncluded: false, activeRequests: false }
      });
    }

    let basicAuthReferenceCount = 0;
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (target.username || target.password) basicAuthReferenceCount += 1;
        } catch {
          continue;
        }
      }
    }
    if (basicAuthReferenceCount) {
      security.push({
        level: "warning",
        title: "Basic-auth credentials in rendered URLs",
        detail: `${basicAuthReferenceCount} rendered URL reference(s) embed credentials in the userinfo component. Credentials in URLs end up in browser history, referrers, and server logs. Move authentication to headers or session handling and remove the embedded credentials. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Userinfo component detection in rendered links, forms, and resources",
        confidence: "medium",
        technicalEvidence: { referenceCount: basicAuthReferenceCount, credentialValuesIncluded: false, activeRequests: false }
      });
    }

    const emailMatches = [...new Set(pageText.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) ?? [])];
    if (emailMatches.length > 3) {
      security.push({
        level: "info",
        title: "Email addresses in rendered source",
        detail: `${emailMatches.length} distinct email address pattern(s) appear in already rendered source. Exposed addresses support enumeration, phishing, and social engineering. Verify manually which addresses are intended to be public. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: emailMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const privateIpMatches = [...new Set(pageText.match(/\b(?:10\.\d{1,3}|192\.168\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3})\.\d{1,3}\b/g) ?? [])];
    if (privateIpMatches.length) {
      security.push({
        level: "info",
        title: "Private IP addresses in rendered source",
        detail: `${privateIpMatches.length} private/internal IP address pattern(s) appear in already rendered source. Internal addressing supports network mapping during an attack. Verify manually whether the disclosure is intended. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: privateIpMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const internalHostMatches = [...new Set(pageText.match(/\b[A-Za-z0-9-]+\.(?:local|internal|intra|corp|lan)\b/gi) ?? [])];
    if (internalHostMatches.length) {
      security.push({
        level: "info",
        title: "Internal hostnames in rendered source",
        detail: `${internalHostMatches.length} internal-suffix hostname pattern(s) appear in already rendered source. Internal naming reveals network structure and potential pivot targets. Verify manually whether the disclosure is intended. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: internalHostMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const backupFileMatches = [...new Set(pageText.match(/\b[\w.-]+\.(?:bak|old|swp|sql|sqlite|dmp|orig|save|DS_Store)\b/gi) ?? [])];
    if (backupFileMatches.length) {
      security.push({
        level: "info",
        title: "Backup and development file references in rendered source",
        detail: `${backupFileMatches.length} backup or development file reference(s) appear in already rendered source. Leftover backup, dump, and editor files can expose source code, credentials, or data when served. Verify manually whether the referenced files are publicly reachable. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "File extension pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: backupFileMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const phpinfoMatches = [...new Set(pageText.match(/phpinfo(?:\(\)|\.php|_link)?/gi) ?? [])];
    if (phpinfoMatches.length) {
      security.push({
        level: "info",
        title: "phpinfo reference in rendered source",
        detail: `${phpinfoMatches.length} phpinfo reference(s) appear in already rendered source. An exposed phpinfo() page reveals configuration, paths, module lists, and environment variables useful for further exploitation. Verify manually whether a phpinfo endpoint is reachable. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: phpinfoMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const debugEndpointMatches = [...new Set(pageText.match(/(?:\/server-status|\/server-info|\/_profiler|\/_debugbar|\/_debug|\/wp-content\/debug\.log)/gi) ?? [])];
    if (debugEndpointMatches.length) {
      security.push({
        level: "info",
        title: "Debug endpoint references in rendered source",
        detail: `${debugEndpointMatches.length} debug or profiler endpoint reference(s) appear in already rendered source. Apache server-status, profiler toolbars, and debug logs expose request internals, sessions, and configuration when publicly reachable. Verify manually whether the endpoints respond without authorization. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Path pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: debugEndpointMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const deserializationMatches = [...new Set(pageText.match(/\b(?:unserialize\s*\(|pickle\.|ObjectInputStream|enableDefaultTyping|Runtime\.getRuntime\(\)\.exec|eval\s*\(\s*base64_decode)/gi) ?? [])];
    if (deserializationMatches.length) {
      security.push({
        level: "info",
        title: "Deserialization API references in rendered source",
        detail: `${deserializationMatches.length} deserialization or process-execution API reference(s) appear in already rendered source. Deserialization of untrusted input and command execution are high-impact injection classes; server-side usage cannot be assessed passively. Verify manually whether user input reaches these APIs. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "API name pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: deserializationMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const xxeMatches = [...new Set(pageText.match(/<!ENTITY|\.wsdl\b|SOAPAction/gi) ?? [])];
    if (xxeMatches.length) {
      security.push({
        level: "info",
        title: "XXE or SOAP references in rendered source",
        detail: `${xxeMatches.length} external entity, WSDL, or SOAP reference(s) appear in already rendered source. XML endpoints that process external entities are exposed to XXE file disclosure and SSRF; WSDL services are a common enumeration target. Verify manually whether the endpoints sanitize external entities. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "XML feature pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: xxeMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    let duplicateParamReferenceCount = 0;
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (!["http:", "https:"].includes(target.protocol)) continue;
          const names = [...target.searchParams.keys()];
          if (names.length && names.length !== new Set(names).size) {
            duplicateParamReferenceCount += 1;
          }
        } catch {
          continue;
        }
      }
    }
    if (duplicateParamReferenceCount) {
      security.push({
        level: "info",
        title: "Duplicate query parameters in rendered URLs",
        detail: `${duplicateParamReferenceCount} rendered URL reference(s) repeat one or more query parameter names. Duplicate parameters are handled differently across frameworks, proxies, and WAFs, which can enable HTTP parameter pollution and request smuggling-style parsing differences. Verify manually which value the server accepts. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Query parameter repetition check in rendered links, forms, and resources",
        confidence: "low",
        technicalEvidence: { referenceCount: duplicateParamReferenceCount, valuesIncluded: false, activeRequests: false }
      });
    }

    const businessParamHits = new Map();
    const businessParamNames = new Set([
      "price", "amount", "qty", "quantity", "discount", "total", "cost",
      "charge", "value", "credit", "balance", "points"
    ]);
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (!["http:", "https:"].includes(target.protocol)) continue;
          for (const name of target.searchParams.keys()) {
            const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
            if (businessParamNames.has(normalized)) {
              businessParamHits.set(normalized, (businessParamHits.get(normalized) ?? 0) + 1);
            }
          }
        } catch {
          continue;
        }
      }
    }
    if (businessParamHits.size) {
      security.push({
        level: "info",
        title: "Business-logic parameter names in rendered URLs",
        detail: `Rendered URL references use parameter names commonly tied to pricing, quantities, or balances (${[...businessParamHits.keys()].sort().join(", ")}). Client-controlled business values are a common business-logic finding class: negative quantities, unit changes, or manipulated totals may bypass server validation. Verify manually how the server treats these parameters. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Name-only matching of business-logic query parameters in rendered links, forms, and resources",
        confidence: "low",
        technicalEvidence: {
          parameterNames: [...businessParamHits.keys()].sort(),
          referenceCounts: Object.fromEntries(businessParamHits),
          valuesIncluded: false,
          activeRequests: false
        }
      });
    }

    const commandParamHits = new Map();
    const commandParamNames = new Set([
      "cmd", "exec", "command", "run", "shell", "execute", "cmdline",
      "process", "script", "bin", "pathexec"
    ]);
    for (const routeSource of routeSources) {
      for (const candidate of routeSource.urls) {
        try {
          const target = new URL(candidate, location.href);
          if (!["http:", "https:"].includes(target.protocol)) continue;
          for (const name of target.searchParams.keys()) {
            const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, "");
            if (commandParamNames.has(normalized)) {
              commandParamHits.set(normalized, (commandParamHits.get(normalized) ?? 0) + 1);
            }
          }
        } catch {
          continue;
        }
      }
    }
    if (commandParamHits.size) {
      security.push({
        level: "info",
        title: "Command-execution parameter names in rendered URLs",
        detail: `Rendered URL references use parameter names commonly tied to command or process execution (${[...commandParamHits.keys()].sort().join(", ")}). Parameters that reach shell or process APIs are a classic injection surface; the heuristic matches names only and cannot confirm server behavior. Verify manually how the server handles these parameters. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Name-only matching of execution-like query parameters in rendered links, forms, and resources",
        confidence: "low",
        technicalEvidence: {
          parameterNames: [...commandParamHits.keys()].sort(),
          referenceCounts: Object.fromEntries(commandParamHits),
          valuesIncluded: false,
          activeRequests: false
        }
      });
    }

    const slackWebhookMatches = [...new Set(pageText.match(/hooks\.slack\.com\/services\/[A-Za-z0-9]+\/[A-Za-z0-9]+\/[A-Za-z0-9]+/g) ?? [])];
    if (slackWebhookMatches.length) {
      security.push({
        level: "warning",
        title: "Slack webhook URL exposed in rendered source",
        detail: `${slackWebhookMatches.length} Slack webhook URL pattern(s) appear in already rendered source. Webhook URLs allow unauthenticated message posting into a workspace channel. Rotate the webhook and deliver it through configuration or a secrets manager. The full value was not transmitted.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "medium",
        technicalEvidence: { matchCount: slackWebhookMatches.length, maskedPreviews: slackWebhookMatches.slice(0, 3).map((match) => `${match.slice(0, 22)}… (length ${match.length})`), activeRequests: false }
      });
    }

    const inlineHandlerMatches = [...new Set(pageText.match(/\son[a-z]+\s*=\s*(?:"[^"]{1,200}"|'[^']{1,200}'|[a-z][^\s>]{1,200})/gi) ?? [])];
    if (inlineHandlerMatches.length) {
      security.push({
        level: "info",
        title: "Inline event handlers detected in rendered source",
        detail: `${inlineHandlerMatches.length} inline event handler attribute(s) appear in already rendered source. Inline handlers require 'unsafe-inline' script exceptions and weaken Content Security Policy; combined with any injection flaw they become an XSS sink. Prefer external handlers bound from script. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Attribute pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: inlineHandlerMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const redTeamInlineScripts = Array.from(document.querySelectorAll("script:not([src])"))
      .slice(0, 100)
      .map((script) => script.textContent ?? "")
      .filter(Boolean);
    const dynamicCodeCount = redTeamInlineScripts.filter((source) =>
      /\beval\s*\(|\bnew\s+Function\s*\(|\bdocument\.write\s*\(/i.test(source)
    ).length;
    if (dynamicCodeCount) {
      security.push({
        level: "info",
        title: "Dynamic code execution in inline scripts",
        detail: `${dynamicCodeCount} inline script(s) use eval, new Function, or document.write. These APIs turn any data flow into a code-injection sink, block strict CSP, and make injection findings higher impact. Review data flow into these calls manually. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Inline script content analysis without additional requests",
        confidence: "low",
        technicalEvidence: { scriptCount: dynamicCodeCount, valuesIncluded: false, activeRequests: false }
      });
    }

    const ngBindHtmlMatches = [...new Set(pageText.match(/\bng-bind-html\b|\bng-include\b/gi) ?? [])];
    if (ngBindHtmlMatches.length) {
      security.push({
        level: "info",
        title: "AngularJS HTML-injection surface detected",
        detail: `${ngBindHtmlMatches.length} AngularJS HTML-injection directive reference(s) appear in already rendered source. ng-bind-html and ng-include render markup and depend on sanitization; with unsanitized data they become XSS sinks. AngularJS itself is end-of-life. Verify data flow into these directives manually. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Directive pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: ngBindHtmlMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const cookieWriteMatches = [...new Set(pageText.match(/\bdocument\.cookie\s*=/g) ?? [])];
    if (cookieWriteMatches.length) {
      security.push({
        level: "info",
        title: "JavaScript cookie writes detected",
        detail: `${cookieWriteMatches.length} document.cookie write(s) appear in already rendered source. Script-set cookies cannot use HttpOnly and often lack Secure and SameSite attributes, which weakens session handling and enables tampering through any XSS. Prefer server-set, HttpOnly session cookies. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Inline script content analysis without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: cookieWriteMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const apiDocMatches = [...new Set(pageText.match(/\bswagger-ui\b|\bredoc\b|\bscalar-api-reference\b|\bopenapi-explorer\b|\bstoplight-elements\b/gi) ?? [])];
    if (apiDocMatches.length) {
      security.push({
        level: "info",
        title: "API documentation UI references in rendered source",
        detail: `${apiDocMatches.length} API documentation UI reference(s) appear in already rendered source. Publicly reachable Swagger, Redoc, or Stoplight interfaces enumerate endpoints, parameters, and schemas, and often accept unauthenticated try-it-out requests. Verify manually whether the UI and its specification are restricted. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: apiDocMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const redirectSinkMatches = [...new Set(pageText.match(/(?:window|document)\.location(?:\.href)?\s*=\s*[^;\n]{0,120}(?:URLSearchParams|params\.|params\[|query\.|location\.search|searchParams)/g) ?? [])];
    if (redirectSinkMatches.length) {
      security.push({
        level: "info",
        title: "Potential client-side redirect sinks in inline scripts",
        detail: `${redirectSinkMatches.length} dynamic location assignment(s) appear in already rendered source with expressions suggesting URL input. A client-side redirect that takes its target from query input is an open-redirect and tabnabbing surface. Verify data flow into these assignments manually. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Inline script content analysis without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: redirectSinkMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const adminAjaxMatches = [...new Set(pageText.match(/\badmin-ajax\.php\b/gi) ?? [])];
    if (adminAjaxMatches.length) {
      security.push({
        level: "info",
        title: "WordPress admin-ajax endpoint references in rendered source",
        detail: `${adminAjaxMatches.length} admin-ajax.php reference(s) appear in already rendered source. The AJAX endpoint is reachable without wp-admin authentication and dispatches actions for any authenticated user; unauthenticated or privilege-lacking actions are a common WordPress finding class. Verify manually which actions are exposed and whether they authorize. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: adminAjaxMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const bucketMatches = [...new Set(pageText.match(/\b(?:s3[.-](?:[a-z]{2,}-[a-z]{2,}-)?\d?\.?amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net)\b/gi) ?? [])];
    if (bucketMatches.length) {
      security.push({
        level: "info",
        title: "Cloud storage endpoint references in rendered source",
        detail: `${bucketMatches.length} cloud storage endpoint reference(s) appear in already rendered source. Exposed S3, GCS, or Azure blob endpoints are a common enumeration target for public buckets, object listing, and misconfigured access policies. Verify manually whether the referenced containers require authorization. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: bucketMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    const templateOutputMatches = [...new Set(pageText.match(/\{\{[^{}]{1,80}\}\}/g) ?? [])];
    if (templateOutputMatches.length) {
      security.push({
        level: "info",
        title: "Client-side template delimiter output in rendered source",
        detail: `${templateOutputMatches.length} client-side template delimiter pattern(s) appear in already rendered source. Unrendered or attacker-influenced template expressions are an SSTI-adjacent surface: depending on the engine, expressions can evaluate into markup injection. Verify that template input is escaped and that no raw user content reaches templates. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: templateOutputMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    // OIDC discovery references, from offensive-oauth methodology. Discovery
    // and JWKS endpoints expose provider metadata useful for issuer
    // confusion and key-injection probes.
    const oidcMatches = [...new Set(pageText.match(/\/\.well-known\/(?:openid-configuration|jwks(?:\.json)?)|\bjwks_uri\b/g) ?? [])];
    if (oidcMatches.length) {
      security.push({
        level: "info",
        title: "OIDC discovery endpoint references in rendered source",
        detail: `${oidcMatches.length} OIDC discovery/JWKS reference(s) appear in already rendered source. These endpoints publish issuer, authorization, and signing-key metadata an attacker uses to craft issuer-confusion or key-injection probes. Verify the issuer allowlist and that jwks_uri keys are validated against expected kid/alg values. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: oidcMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    // CI pipeline references, from cicd supply-chain methodology. Leaked
    // pipeline paths reveal build infrastructure an attacker probes for
    // public repositories, artifacts, and workflow secrets.
    const ciMatches = [...new Set(pageText.match(/(?:\.github\/workflows|\.gitlab-ci\.yml|jenkinsfile|\.circleci|azure-pipelines\.yml|\.travis\.yml|bitbucket-pipelines\.yml|\.drone\.yml)/gi) ?? [])];
    if (ciMatches.length) {
      security.push({
        level: "info",
        title: "CI pipeline configuration references in rendered source",
        detail: `${ciMatches.length} CI pipeline reference(s) appear in already rendered source (${ciMatches.slice(0, 3).join(", ")}). Pipeline file paths hint at the CI provider and repository layout; if such files are actually served, workflow logic and secret usage become enumerable. Verify none of the referenced paths are publicly reachable. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: ciMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    // Lockfile references, from supply-chain methodology. Lockfile paths in
    // rendered source indicate dependency manifests that enumerate the exact
    // dependency graph, a supply-chain analysis input.
    const lockfileMatches = [...new Set(pageText.match(/\b(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|pipfile\.lock|poetry\.lock|cargo\.lock|composer\.lock|go\.sum)\b/gi) ?? [])];
    if (lockfileMatches.length) {
      security.push({
        level: "info",
        title: "Dependency lockfile references in rendered source",
        detail: `${lockfileMatches.length} dependency lockfile reference(s) appear in already rendered source. Lockfiles enumerate the exact dependency graph — the primary input for dependency-confusion and known-CVE supply-chain analysis. Verify lockfiles are not publicly served and review the dependency list. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: lockfileMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    // Container platform traces, from container/infrastructure methodology.
    // Pod, service, and service-account traces expose internal topology that
    // informs lateral-movement planning during authorized testing.
    const containerMatches = [...new Set(pageText.match(/docker\.sock|\.svc\.cluster\.local\b|serviceaccount\/kubernetes\.io|KUBERNETES_SERVICE_HOST/g) ?? [])];
    if (containerMatches.length) {
      security.push({
        level: "info",
        title: "Container platform traces in rendered source",
        detail: `${containerMatches.length} container-platform trace(s) appear in already rendered source (docker socket, Kubernetes DNS suffixes, or service-account paths). These reveal internal topology and, for socket or service-account references, high-value SSRF targets. Verify container control planes are not reachable from the page origin. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: containerMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    // Cloud metadata service references, from cloud methodology. References
    // to instance metadata endpoints mark pages whose SSRF surface reaches
    // cloud credentials — the highest-value SSRF target in cloud estates.
    const metadataMatches = [...new Set(pageText.match(/\b169\.254\.169\.254\b|metadata\.google\.internal/g) ?? [])];
    if (metadataMatches.length) {
      security.push({
        level: "info",
        title: "Cloud metadata service references in rendered source",
        detail: `${metadataMatches.length} cloud metadata service reference(s) appear in already rendered source. Instance metadata endpoints serve short-lived cloud credentials; any reachable server-side fetch of these addresses is a credential-theft vector. Verify server-side fetchers block metadata addresses and IMDSv2 token requirements are in place. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: metadataMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    // Spring Boot Actuator references, from api methodology. Actuator paths
    // expose build-in health, environment, and heap endpoints that leak
    // configuration and secrets when misconfigured.
    const actuatorMatches = [...new Set(pageText.match(/\/actuator(?:\/(?:health|env|heapdump|beans|mappings|threaddump|configprops|prometheus))?/g) ?? [])];
    if (actuatorMatches.length) {
      security.push({
        level: "info",
        title: "Spring Boot Actuator endpoint references in rendered source",
        detail: `${actuatorMatches.length} Spring Boot Actuator endpoint reference(s) appear in already rendered source. Misconfigured actuators expose environment properties, heap dumps, and route mappings — including embedded secrets. Verify actuator endpoints require authentication or are disabled in production. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Pattern matching in the rendered DOM without additional requests",
        confidence: "low",
        technicalEvidence: { distinctMatchCount: actuatorMatches.length, valuesIncluded: false, activeRequests: false }
      });
    }

    // Database connection strings with embedded credentials, from api and
    // recon methodology. Credential-bearing scheme URLs in source code are
    // direct key material, not merely hints.
    const dbCredMatches = [...new Set(pageText.match(/\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|amqps?|rediss?):\/\/[^\s'"<>@/]+:[^\s'"<>@]+@/g) ?? [])];
    if (dbCredMatches.length) {
      security.push({
        level: "warning",
        title: "Database connection string with embedded credentials in rendered source",
        detail: `${dbCredMatches.length} database connection string(s) with embedded credentials appear in already rendered source. The credential was not transmitted, but the pattern indicates connection strings are assembled in or shipped with client-side code. Rotate the credential, move it to server-side configuration or a secrets manager, and audit history for other copies. The full value was not transmitted.`,
        source: "Passive DOM analysis",
        detectionMethod: "Scheme-URL pattern matching in the rendered DOM without additional requests",
        confidence: "medium",
        technicalEvidence: {
          matchCount: dbCredMatches.length,
          maskedPreviews: dbCredMatches.slice(0, 3).map((match) => `${match.split("://")[0]}://… (length ${match.length})`),
          valuesIncluded: false,
          activeRequests: false
        }
      });
    }

    // Weak crypto algorithm references, from crypto methodology. MD5/SHA-1/
    // RC4/DES/ECB mentions near hashing or signing context indicate dated
    // cryptographic design worth a manual look.
    const weakCryptoScripts = redTeamInlineScripts.filter((source) =>
      /(?:\b(?:md5|sha-?1|rc4|des|ecb)\b).*(?:hash|digest|password|encrypt|signature|hmac)|(?:hash|digest|password|encrypt|signature|hmac).*(?:\b(?:md5|sha-?1|rc4|des|ecb)\b)/i.test(source)
    ).length;
    if (weakCryptoScripts) {
      security.push({
        level: "info",
        title: "Weak crypto algorithm references in inline scripts",
        detail: `${weakCryptoScripts} inline script(s) reference MD5, SHA-1, RC4, DES, or ECB mode alongside hashing, encryption, or password context. These primitives are broken or discouraged for most purposes; the reference may be legacy-compatible rather than active use. Review the actual algorithm choice manually. No additional requests were sent.`,
        source: "Passive DOM analysis",
        detectionMethod: "Inline script content analysis without additional requests",
        confidence: "low",
        technicalEvidence: { scriptCount: weakCryptoScripts, valuesIncluded: false, activeRequests: false }
      });
    }

    // JWT-shaped cookies readable by JavaScript, from offensive-jwt
    // methodology. Session tokens the page can read are exposed to any XSS
    // payload; HttpOnly cookies remove that exfiltration path.
    const jwtCookies = (document.cookie || "")
      .split(/;\s*/)
      .filter(Boolean)
      .filter((pair) => /eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.?|$)/.test(pair.split("=").slice(1).join("=")))
      .map((pair) => pair.split("=")[0])
      .filter(Boolean);
    if (jwtCookies.length) {
      security.push({
        level: "warning",
        title: "JWT-shaped session cookie readable by JavaScript",
        detail: `${jwtCookies.length} cookie(s) carry JWT-shaped values that document.cookie exposes. JavaScript-readable session tokens are exfiltratable by any XSS payload; HttpOnly cookies remove that path. Cookie values were not stored or transmitted. Consider HttpOnly for session cookies and keep authorization state server-side.`,
        source: "Passive DOM analysis",
        detectionMethod: "Shape matching of cookie values available to document.cookie without additional requests",
        confidence: "medium",
        technicalEvidence: { cookieNames: jwtCookies.slice(0, 10), valuesIncluded: false, activeRequests: false }
      });
    }

// red-team checks end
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
      throw new Error("Firefox does not support the required page analysis API.");
    }
    const [injection] = await browser.scripting.executeScript({
      target: { tabId },
      func: inspectPage
    });
    if (!injection?.result) {
      throw new Error("Firefox returned no result for passive page analysis.");
    }
    return injection.result;
  }

  return { inspectResponseHeaders, inspectActivePage };
})();
