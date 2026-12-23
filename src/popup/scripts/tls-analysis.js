globalThis.CapybaraTls = (() => {
  const STATES = new Set(["secure", "weak", "insecure", "broken"]);

  function text(value, limit = 512) {
    return typeof value === "string" && value.trim()
      ? value.trim().slice(0, limit)
      : null;
  }

  function timestamp(value) {
    return Number.isFinite(value) && value >= 0 && value <= 8.64e15
      ? new Date(value).toISOString()
      : null;
  }

  function sanitizeSecurityInfo(info) {
    if (!info || typeof info !== "object" || Array.isArray(info)) return null;
    const certificate = Array.isArray(info.certificates)
      ? info.certificates[0]
      : null;
    const validity = certificate?.validity &&
      Number.isFinite(certificate.validity.start) &&
      Number.isFinite(certificate.validity.end)
      ? {
        start: timestamp(certificate.validity.start),
        end: timestamp(certificate.validity.end)
      }
      : null;
    const fingerprint = text(certificate?.fingerprint?.sha256, 256);
    return {
      state: STATES.has(info.state) ? info.state : "unknown",
      protocolVersion: text(info.protocolVersion, 32),
      cipherSuite: text(info.cipherSuite, 160),
      keaGroupName: text(info.keaGroupName, 80),
      signatureSchemeName: text(info.signatureSchemeName, 100),
      weaknessReasons: text(info.weaknessReasons, 256),
      certificateTransparencyStatus: text(info.certificateTransparencyStatus, 64),
      hsts: typeof info.hsts === "boolean" ? info.hsts : null,
      isDomainMismatch: typeof info.isDomainMismatch === "boolean"
        ? info.isDomainMismatch
        : null,
      isNotValidAtThisTime: typeof info.isNotValidAtThisTime === "boolean"
        ? info.isNotValidAtThisTime
        : null,
      isUntrusted: typeof info.isUntrusted === "boolean" ? info.isUntrusted : null,
      usedEch: typeof info.usedEch === "boolean" ? info.usedEch : null,
      certificate: certificate && typeof certificate === "object"
        ? {
          subject: text(certificate.subject),
          issuer: text(certificate.issuer),
          serialNumber: text(certificate.serialNumber, 256),
          fingerprintSha256: fingerprint,
          isBuiltInRoot: typeof certificate.isBuiltInRoot === "boolean"
            ? certificate.isBuiltInRoot
            : null,
          validity
        }
        : null
    };
  }

  function assess(info, error = null, now = Date.now()) {
    if (error) {
      return {
        available: false,
        label: "TLS data unavailable",
        reason: String(error),
        issues: [],
        metadata: null
      };
    }
    if (!info || typeof info !== "object" || Array.isArray(info)) {
      return {
        available: false,
        label: "TLS check not performed",
        reason: "TLS permission was not granted or the page does not use HTTPS.",
        issues: [],
        metadata: null
      };
    }

    const metadata = sanitizeSecurityInfo(info);
    const issues = [];
    if (metadata.state === "insecure") {
      issues.push({
        level: "warning",
        title: "Connection is not encrypted",
        detail: "The main page request was sent without TLS.",
        evidence: { state: metadata.state }
      });
    } else if (metadata.state === "weak") {
      issues.push({
        level: "warning",
        title: "Firefox considers the TLS connection weak",
        detail: metadata.weaknessReasons
          ? `Firefox reports: ${metadata.weaknessReasons}.`
          : "Firefox reports that the negotiated TLS connection is weak.",
        evidence: {
          state: metadata.state,
          weaknessReasons: metadata.weaknessReasons,
          cipherSuite: metadata.cipherSuite
        }
      });
    }
    if (["TLSv1", "TLSv1.1"].includes(metadata.protocolVersion)) {
      issues.push({
        level: "warning",
        title: "Outdated TLS protocol version",
        detail: `${metadata.protocolVersion} is outdated; TLS 1.2 or newer should be supported.`,
        evidence: { protocolVersion: metadata.protocolVersion }
      });
    }
    if (metadata.isDomainMismatch === true) {
      issues.push({
        level: "warning",
        title: "Certificate does not match the hostname",
        detail: "Firefox reported a mismatch between the certificate name and the requested host.",
        evidence: { isDomainMismatch: true }
      });
    }
    if (metadata.isNotValidAtThisTime === true) {
      issues.push({
        level: "warning",
        title: "Certificate is currently invalid",
        detail: "Firefox reported that the certificate is outside its validity period.",
        evidence: { isNotValidAtThisTime: true, validity: metadata.certificate?.validity ?? null }
      });
    }
    if (metadata.isUntrusted === true) {
      issues.push({
        level: "warning",
        title: "Certificate chain is not trusted",
        detail: "Firefox could not verify a trusted certificate chain.",
        evidence: { isUntrusted: true }
      });
    }
    const currentTime = Number.isFinite(now) ? now : Date.now();
    const validityStart = Date.parse(metadata.certificate?.validity?.start ?? "");
    const validityEnd = Date.parse(metadata.certificate?.validity?.end ?? "");
    if (metadata.isNotValidAtThisTime !== true) {
      if (Number.isFinite(validityStart) && validityStart > currentTime) {
        issues.push({
          level: "warning",
          title: "Certificate is not yet valid",
          detail: `The certificate validity period starts on ${new Date(validityStart).toISOString().slice(0, 10)}.`,
          evidence: { validFrom: metadata.certificate.validity.start }
        });
      } else if (Number.isFinite(validityEnd) && validityEnd <= currentTime) {
        issues.push({
          level: "warning",
          title: "Certificate has expired",
          detail: `The certificate validity period ended on ${new Date(validityEnd).toISOString().slice(0, 10)}.`,
          evidence: { validUntil: metadata.certificate.validity.end }
        });
      } else if (
        Number.isFinite(validityEnd) &&
        validityEnd - currentTime <= 30 * 24 * 60 * 60 * 1000
      ) {
        const daysRemaining = Math.ceil((validityEnd - currentTime) / (24 * 60 * 60 * 1000));
        issues.push({
          level: "warning",
          title: "Certificate expires soon",
          detail: `The certificate expires in ${daysRemaining} day(s) (${new Date(validityEnd).toISOString().slice(0, 10)}).`,
          evidence: {
            validUntil: metadata.certificate.validity.end,
            daysRemaining
          }
        });
      }
    }
    return {
      available: true,
      label: metadata.state === "secure"
        ? "Firefox considers the TLS connection secure"
        : metadata.state === "weak"
          ? "Firefox considers the TLS connection weak"
          : metadata.state === "insecure"
            ? "No TLS encryption"
            : "TLS status unknown",
      reason: null,
      issues,
      metadata
    };
  }

  return { sanitizeSecurityInfo, assess };
})();
