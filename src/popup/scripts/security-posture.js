window.CapybaraPosture = {
  assessResponse(headers, cookieFlags, isHttps) {
    const findings = [];
    const header = (name) => headers[name]?.join(", ") ?? "";
    const csp = header("content-security-policy");
    const cspReportOnly = header("content-security-policy-report-only");

    if (!isHttps) {
      findings.push({
        level: "warning",
        title: "HSTS cannot be meaningfully checked over HTTP",
        detail: "Open the website over HTTPS. Browsers consider Strict-Transport-Security only on secure connections."
      });
    } else {
      const hsts = header("strict-transport-security");
      if (!hsts) {
        findings.push({
          level: "warning",
          title: "HSTS is missing",
          detail: "Strict-Transport-Security can keep browsers on HTTPS. Check that max-age is appropriate and that includeSubDomains suits your subdomains."
        });
      } else {
        const directives = hsts.split(";")
          .map((part) => part.trim())
          .filter(Boolean);
        const directiveNames = directives.map((part) => part.split("=")[0].trim().toLowerCase());
        const maxAgeDirective = directives.find((part) => /^max-age\b/i.test(part));
        const maxAgeMatch = maxAgeDirective?.match(/^max-age\s*=\s*(\d+)\s*$/i);
        const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : null;
        const hasIncludeSubDomains = directiveNames.includes("includesubdomains");
        const hasPreload = directiveNames.includes("preload");
        const duplicateDirectives = [...new Set(
          directiveNames.filter((name, index) => directiveNames.indexOf(name) !== index)
        )];

        if (duplicateDirectives.length) {
          findings.push({
            level: "warning",
            title: "HSTS contains duplicate directives",
            detail: `Duplicate HSTS directive(s): ${duplicateDirectives.join(", ")}. Remove ambiguity and check the header actually served.`,
            technicalEvidence: { duplicateDirectives }
          });
        }
        if (maxAge === null) {
          findings.push({
            level: "warning",
            title: "HSTS max-age is missing or invalid",
            detail: "The HSTS header does not contain a valid, unambiguous numeric max-age. Browsers may ignore the policy.",
            technicalEvidence: { observedHeader: hsts }
          });
        } else if (maxAge === 0) {
          findings.push({
            level: "warning",
            title: "HSTS is being disabled",
            detail: "max-age=0 removes a previously stored HSTS policy for this host. Check whether this is intentional.",
            technicalEvidence: { maxAge }
          });
        } else if (maxAge < 15_552_000) {
          findings.push({
            level: "warning",
            title: "HSTS max-age is shorter than six months",
            detail: "Consider whether a longer max-age is appropriate. Consider HSTS preload only after reviewing all subdomains.",
            technicalEvidence: { maxAge }
          });
        }

        if (hasPreload && (maxAge === null || maxAge < 31_536_000 || !hasIncludeSubDomains)) {
          findings.push({
            level: "warning",
            title: "HSTS preload declaration does not meet common requirements",
            detail: "The header includes preload, but max-age is less than one year or includeSubDomains is missing. Review preload requirements and confirm that all subdomains can permanently support HTTPS.",
            technicalEvidence: { maxAge, includeSubDomains: hasIncludeSubDomains }
          });
        }
      }
    }

    if (!csp) {
      findings.push({
        level: cspReportOnly ? "info" : "warning",
        title: cspReportOnly ? "CSP is in Report-Only mode" : "Content Security Policy is missing",
        detail: cspReportOnly
          ? "Content-Security-Policy-Report-Only does not enforce the policy. After reviewing reports, a CSP can be enforced gradually."
          : "An appropriate CSP can limit the impact of some injection flaws. Test it in Report-Only mode first and adapt it to the application."
      });
    } else {
      const directives = new Map();
      for (const part of csp.split(";")) {
        const [name, ...values] = part.trim().split(/\s+/);
        const directive = name?.toLowerCase();
        if (directive && !directives.has(directive)) {
          directives.set(directive, values.join(" "));
        }
      }
      if (!directives.has("default-src")) {
        findings.push({
          level: "info",
          title: "CSP has no default-src",
          detail: "Consider a restrictive default-src as a fallback for resource types that are not explicitly configured."
        });
      }
      if (directives.get("object-src")?.trim() !== "'none'") {
        findings.push({
          level: "info",
          title: "CSP does not restrict object-src to none",
          detail: "If the website does not need legacy plugins, consider object-src 'none' to restrict embedded plugin content."
        });
      }
      if (!directives.has("base-uri")) {
        findings.push({
          level: "info",
          title: "CSP has no base-uri",
          detail: "Consider base-uri 'self' or 'none' to restrict unexpected changes to the base URL."
        });
      }
    }

    const cspPolicies = headers["content-security-policy"] ?? [];
    const duplicateDirectives = new Set();
    const scriptPolicyIssues = new Set();
    for (const policy of cspPolicies) {
      const policyDirectives = new Map();
      for (const part of policy.split(";")) {
        const [rawName, ...values] = part.trim().split(/\s+/);
        const name = rawName?.toLowerCase();
        if (!name) continue;
        if (policyDirectives.has(name)) {
          duplicateDirectives.add(name);
        } else {
          policyDirectives.set(name, values);
        }
      }

      const sources = policyDirectives.get("script-src") ??
        policyDirectives.get("default-src") ??
        [];
      const normalizedSources = sources.map((source) => source.toLowerCase());
      const hasNonceOrHash = normalizedSources.some((source) =>
        /^'(?:nonce-|sha256-|sha384-|sha512-)/.test(source)
      );
      if (normalizedSources.includes("'unsafe-eval'")) {
        scriptPolicyIssues.add("unsafe-eval");
      }
      if (normalizedSources.includes("'unsafe-inline'") && !hasNonceOrHash) {
        scriptPolicyIssues.add("unsafe-inline");
      }
      if (normalizedSources.some((source) =>
        ["*", "http:", "https:", "data:", "blob:"].includes(source)
      )) {
        scriptPolicyIssues.add("broad-source");
      }
    }

    if (duplicateDirectives.size) {
      findings.push({
        level: "warning",
        title: "CSP contains duplicate directives",
        detail: `Duplicate CSP directive(s): ${[...duplicateDirectives].join(", ")}. Browsers ignore later occurrences of the same directive; check the effective policy.`,
        technicalEvidence: { duplicateDirectives: [...duplicateDirectives] }
      });
    }
    if (scriptPolicyIssues.has("unsafe-eval") || scriptPolicyIssues.has("unsafe-inline")) {
      const issues = [...scriptPolicyIssues]
        .filter((issue) => issue === "unsafe-eval" || issue === "unsafe-inline");
      findings.push({
        level: "warning",
        title: "CSP allows unsafe script exceptions",
        detail: `The effective script source list includes ${issues.join(" and ")}. Remove the exception if the application does not need it; consider nonces or hashes for inline scripts.`,
        technicalEvidence: { scriptPolicyIssues: issues }
      });
    }
    if (scriptPolicyIssues.has("broad-source")) {
      findings.push({
        level: "warning",
        title: "CSP script sources are broad",
        detail: "script-src (or its default-src fallback) allows a broad source such as *, http:, https:, data:, or blob:. Restrict scripts to required origins and assess potential impact before making changes.",
        technicalEvidence: { scriptPolicyIssue: "broad-source" }
      });
    }

    if (!header("x-content-type-options").split(",").some((value) => value.trim().toLowerCase() === "nosniff")) {
      findings.push({
        level: "warning",
        title: "X-Content-Type-Options: nosniff is missing",
        detail: "nosniff reduces MIME type sniffing by browsers."
      });
    }
    if (!header("x-frame-options") && !/frame-ancestors\b/i.test(csp)) {
      findings.push({
        level: "warning",
        title: "No clickjacking protection detected",
        detail: "If framing is not required, consider an appropriate CSP frame-ancestors policy or X-Frame-Options."
      });
    }
    const referrerPolicy = header("referrer-policy");
    if (!referrerPolicy) {
      findings.push({
        level: "info",
        title: "Referrer-Policy is missing",
        detail: "An explicit Referrer-Policy, such as strict-origin-when-cross-origin, makes referrer sharing more predictable."
      });
    } else {
      const supportedPolicies = new Set([
        "no-referrer",
        "no-referrer-when-downgrade",
        "same-origin",
        "origin",
        "strict-origin",
        "origin-when-cross-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url"
      ]);
      const effectivePolicy = referrerPolicy.split(",")
        .map((policy) => policy.trim().toLowerCase())
        .filter((policy) => supportedPolicies.has(policy))
        .at(-1);
      if (!effectivePolicy) {
        findings.push({
          level: "warning",
          title: "Referrer-Policy is invalid or unknown",
          detail: "No supported Referrer-Policy was found in the header. Check the spelling and effective policy.",
          technicalEvidence: { observedHeader: referrerPolicy }
        });
      } else if (["unsafe-url", "no-referrer-when-downgrade"].includes(effectivePolicy)) {
        findings.push({
          level: "warning",
          title: "Referrer-Policy exposes extensive URL information",
          detail: `The effective policy "${effectivePolicy}" may send more referrer information than necessary during secure cross-origin navigation. Consider strict-origin-when-cross-origin or a more restrictive policy.`,
          technicalEvidence: { effectivePolicy }
        });
      }
    }
    const permissionsPolicy = header("permissions-policy");
    if (!permissionsPolicy) {
      findings.push({
        level: "info",
        title: "Permissions-Policy is missing",
        detail: "Consider restricting browser features such as the camera or microphone if the website does not need them."
      });
    } else {
      const sensitiveFeatures = new Set([
        "camera", "microphone", "geolocation", "usb", "serial",
        "bluetooth", "hid", "payment"
      ]);
      const unrestrictedFeatures = [];
      for (const directive of permissionsPolicy.split(",")) {
        const match = directive.trim().match(/^([a-z-]+)\s*=\s*(?:\(\s*\*\s*\)|\*)$/i);
        const feature = match?.[1]?.toLowerCase();
        if (feature && sensitiveFeatures.has(feature)) unrestrictedFeatures.push(feature);
      }
      if (unrestrictedFeatures.length) {
        findings.push({
          level: "warning",
          title: "Permissions-Policy globally allows sensitive features",
          detail: `A wildcard permission is configured for ${[...new Set(unrestrictedFeatures)].join(", ")}. Restrict the allowlist to required origins and review embedded content.`,
          technicalEvidence: { unrestrictedFeatures: [...new Set(unrestrictedFeatures)] }
        });
      }
    }
    if (!header("cross-origin-opener-policy")) {
      findings.push({
        level: "info",
        title: "Cross-Origin-Opener-Policy is missing",
        detail: "COOP may help applications that need browser isolation; review its potential effects on pop-ups and sign-in flows."
      });
    }
    if (!header("cross-origin-embedder-policy")) {
      findings.push({
        level: "info",
        title: "Cross-Origin-Embedder-Policy is missing",
        detail: "COEP can strengthen isolation alongside COOP for applications that need SharedArrayBuffer. Check compatibility before enabling it."
      });
    }

    if (
      header("access-control-allow-origin").trim() === "*" &&
      /^true$/i.test(header("access-control-allow-credentials").trim())
    ) {
      findings.push({
        level: "info",
        title: "Review the CORS header combination",
        detail: "Access-Control-Allow-Origin: * cannot be combined with Access-Control-Allow-Credentials: true. Browsers do not allow credentialed cross-origin responses with a wildcard origin."
      });
    }

    if (cookieFlags.count) {
      if (cookieFlags.invalidHostPrefix) {
        findings.push({
          level: "warning",
          title: "Invalid __Host- cookie attributes",
          detail: `${cookieFlags.invalidHostPrefix} cookie(s) with the __Host- prefix do not meet all requirements (Secure, Path=/, and no Domain attribute). Cookie values are not stored.`
        });
      }
      if (cookieFlags.invalidSecurePrefix) {
        findings.push({
          level: "warning",
          title: "Invalid __Secure- cookie attributes",
          detail: `${cookieFlags.invalidSecurePrefix} cookie(s) with the __Secure- prefix do not have the Secure attribute. Cookie values are not stored.`
        });
      }
      if (isHttps && cookieFlags.missingSecure) {
        findings.push({
          level: "warning",
          title: "Cookies without the Secure attribute",
          detail: `${cookieFlags.missingSecure} of ${cookieFlags.count} cookies lack the Secure attribute. Enable it for session cookies served over HTTPS.`
        });
      }
      if (cookieFlags.missingHttpOnly) {
        findings.push({
          level: "info",
          title: "Cookies without the HttpOnly attribute",
          detail: `${cookieFlags.missingHttpOnly} of ${cookieFlags.count} cookies are accessible to JavaScript. Consider HttpOnly for session cookies.`
        });
      }
      if (cookieFlags.missingSameSite) {
        findings.push({
          level: "info",
          title: "Cookies without an explicit SameSite attribute",
          detail: `${cookieFlags.missingSameSite} of ${cookieFlags.count} cookies do not set SameSite explicitly. Consider Lax or Strict for session cookies; cross-site flows may require None; Secure.`
        });
      }
    }

    if (/\b(?:nginx|apache|microsoft-iis|caddy|lighttpd)\/\d/i.test(header("server"))) {
      findings.push({
        level: "info",
        title: "Detailed server banner exposed",
        detail: "The response reveals the product and version. Reducing banners can make passive fingerprinting harder, but does not replace updates."
      });
    }
    if (header("x-powered-by")) {
      findings.push({
        level: "info",
        title: "X-Powered-By header exposed",
        detail: `The response header reveals "${header("x-powered-by")}". Consider whether this technology detail is needed; removing it does not replace updates.`
      });
    }

    // WAF / reverse-proxy identification, derived from WAF-fingerprinting
    // methodology. Knowing the edge technology informs bypass methodology,
    // payload tuning, and rule-set assumptions during authorized testing.
    const wafSignals = {
      Cloudflare: [
        headers["cf-ray"],
        headers["cf-request-id"],
        /cloudflare/i.test(header("server"))
      ],
      Akamai: [
        headers["x-akamai-transformed"],
        /akamai/i.test(header("server"))
      ],
      "Sucuri Cloudproxy": [
        headers["x-sucuri-id"],
        headers["x-sucuri-cache"]
      ],
      "Imperva/Incapsula": [
        headers["x-iinfo"],
        /incapsula|imperva/i.test(header("server"))
      ],
      "F5 BIG-IP": [
        /big-?ip/i.test(header("server")),
        /bigipserver/i.test(header("set-cookie"))
      ],
      ModSecurity: [
        /mod_?security/i.test(header("server")),
        headers["x-modsec"] !== undefined
      ],
      Fastly: [
        headers["fastly-io-info"],
        headers["x-fastly-request-id"],
        /fastly/i.test(header("x-served-by") ?? "")
      ],
      Varnish: [
        headers["x-varnish"],
        /varnish/i.test(header("server"))
      ],
      "AWS CloudFront": [
        headers["x-amz-cf-id"],
        /cloudfront/i.test(header("via") ?? "")
      ]
    };
    const wafDetected = [];
    for (const [name, signals] of Object.entries(wafSignals)) {
      if (signals.filter(Boolean).length) wafDetected.push(name);
    }
    if (wafDetected.length) {
      findings.push({
        level: "info",
        title: "WAF or edge proxy identified",
        detail: `Response headers identify edge technologies: ${wafDetected.join(", ")}. Edge identification informs bypass methodology, header normalization quirks, and rule-set assumptions during authorized testing. Identification is heuristic; absence of signals does not imply absence of a WAF.`,
        source: "Passive HTTP header analysis",
        detectionMethod: "Header pattern matching for known WAF/CDN fingerprints without additional requests",
        confidence: "low",
        technicalEvidence: {
          detected: wafDetected,
          heuristicOnly: true
        }
      });
    }

    if (header("content-length") && header("transfer-encoding")) {
      findings.push({
        level: "warning",
        title: "Conflicting HTTP body delimiting headers",
        detail: "The response carries both Content-Length and Transfer-Encoding. Frontends and backends resolve this ambiguity differently, which is the precondition for HTTP request smuggling between proxies and the application. Verify which component sets which header and keep body delimiting unambiguous.",
        source: "Passive HTTP header analysis",
        detectionMethod: "Header co-occurrence check without additional requests",
        confidence: "low",
        technicalEvidence: {
          observedHeaders: ["content-length", "transfer-encoding"],
          heuristicOnly: true
        }
      });
    }

    const contentLengths = [...new Set(headers["content-length"] ?? [])];
    if (contentLengths.length > 1) {
      findings.push({
        level: "warning",
        title: "Multiple conflicting Content-Length values",
        detail: `The response advertises ${contentLengths.length} different Content-Length values. Conflicting lengths are an HTTP request-smuggling and response-splitting precondition because proxies and servers disagree on where the body ends. Verify which component duplicates the header.`,
        source: "Passive HTTP header analysis",
        detectionMethod: "Header duplication check without additional requests",
        confidence: "low",
        technicalEvidence: { distinctValues: contentLengths.length, valuesIncluded: false, heuristicOnly: true }
      });
    }

    const allowHeader = header("allow");
    if (/\bTRACE\b/i.test(allowHeader)) {
      findings.push({
        level: "info",
        title: "TRACE method advertised in Allow header",
        detail: `The Allow header advertises TRACE (${allowHeader}). TRACE can leak cookies and internal headers when combined with header reflection (Cross-Site Tracing). Verify whether the method is actually enabled and disable it if unused.`,
        source: "Passive HTTP header analysis",
        detectionMethod: "Header pattern check without additional requests",
        confidence: "low",
        technicalEvidence: { method: "TRACE", heuristicOnly: true }
      });
    }

    if (/\b(?:PROPFIND|MKCOL)\b/i.test(allowHeader)) {
      findings.push({
        level: "info",
        title: "WebDAV methods advertised in Allow header",
        detail: `The Allow header advertises WebDAV methods (${allowHeader}). Enabled WebDAV on authoring endpoints enables file upload and property manipulation when unauthenticated; it is also a staging ground for malware drops. Verify that write methods require authorization.`,
        source: "Passive HTTP header analysis",
        detectionMethod: "Header pattern check without additional requests",
        confidence: "low",
        technicalEvidence: { advertisedMethods: allowHeader, heuristicOnly: true }
      });
    }

    if (/(?:mod_[a-z_]+|php\/|openssl\/|unix\s)/i.test(header("server"))) {
      findings.push({
        level: "info",
        title: "Verbose server banner with module list",
        detail: "The Server header includes module or runtime details. Banner enumeration is the first step of attack-surface mapping because it narrows CVE and exploit selection. Reduce banner verbosity where possible; this does not replace updates.",
        source: "Passive HTTP header analysis",
        detectionMethod: "Header pattern check without additional requests",
        confidence: "low",
        technicalEvidence: { valuesIncluded: false, heuristicOnly: true }
      });
    }

    // posture red-team checks end
    return findings;
  }
};
