// Deterministic EU CRA Article 14 / Annex VII gap scorer.
// Browser-safe (zero Node.js imports).

export const RETENTION_YEARS_ARTICLE_13_13 = 10;

const WEIGHTS = {
  topLevelSbom: 10,
  purlCoverage: 20,
  versionPinning: 10,
  supplierCoverage: 10,
  hashCoverage: 15,
  licenseCoverage: 10,
  signature: 15,
  vexAnalysis: 5,
  retention10yr: 5,
};

function hasValidHash(comp) {
  return Array.isArray(comp.hashes) && comp.hashes.some((h) => {
    const alg = String(h?.alg || "").toUpperCase();
    const content = String(h?.content || "");
    return (alg === "SHA-256" || alg === "SHA-512" || alg === "SHA-384") && content.length >= 32;
  });
}

function hasValidLicense(comp) {
  if (!Array.isArray(comp.licenses) || comp.licenses.length === 0) return false;
  return comp.licenses.some((l) => {
    if (!l || typeof l !== "object") return false;
    if (typeof l.expression === "string" && l.expression.trim()) return true;
    if (l.license && (l.license.id || l.license.name)) return true;
    return false;
  });
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 78) return "B";
  if (score >= 64) return "C";
  if (score >= 50) return "D";
  return "F";
}

function pct(count, total) {
  if (total === 0) return 0;
  return Math.round((count / total) * 1000) / 10;
}

export function scoreCraReadiness(sbom, { signatureStatus = null, retentionDeclaredYears = null } = {}) {
  const isCycloneDx = sbom && typeof sbom === "object" && sbom.bomFormat === "CycloneDX";
  const specVersion = isCycloneDx ? String(sbom.specVersion || "") : "";
  const components = isCycloneDx && Array.isArray(sbom.components) ? sbom.components : [];
  const total = components.length;

  let withPurl = 0;
  let withVersion = 0;
  let withSupplier = 0;
  let withHash = 0;
  let withLicense = 0;
  const missingPackages = [];

  for (const c of components) {
    const okPurl = typeof c.purl === "string" && c.purl.startsWith("pkg:");
    const okVersion = typeof c.version === "string" && c.version.trim().length > 0;
    const okSupplier = Boolean(c.supplier && typeof c.supplier.name === "string" && c.supplier.name.trim());
    const okHash = hasValidHash(c);
    const okLicense = hasValidLicense(c);

    if (okPurl) withPurl += 1;
    if (okVersion) withVersion += 1;
    if (okSupplier) withSupplier += 1;
    if (okHash) withHash += 1;
    if (okLicense) withLicense += 1;

    const gaps = [];
    if (!okPurl) gaps.push("purl");
    if (!okVersion) gaps.push("version");
    if (!okSupplier) gaps.push("supplier");
    if (!okHash) gaps.push("sha256_or_sha512_hash");
    if (!okLicense) gaps.push("license");

    if (gaps.length > 0) {
      missingPackages.push({
        name: c.name || "(unnamed)",
        version: c.version || "unpinned",
        purl: c.purl || null,
        gaps,
      });
    }
  }

  // Top-level SBOM score
  let topLevelPts = 0;
  if (isCycloneDx) {
    if (specVersion === "1.6") topLevelPts = WEIGHTS.topLevelSbom;
    else if (specVersion === "1.5" || specVersion === "1.4") topLevelPts = Math.round(WEIGHTS.topLevelSbom * 0.7);
    else topLevelPts = Math.round(WEIGHTS.topLevelSbom * 0.4);
  }

  const ratio = (n) => (total > 0 ? n / total : 0);
  const purlPts = Math.round(WEIGHTS.purlCoverage * ratio(withPurl));
  const versionPts = Math.round(WEIGHTS.versionPinning * ratio(withVersion));
  const supplierPts = Math.round(WEIGHTS.supplierCoverage * ratio(withSupplier));
  const hashPts = Math.round(WEIGHTS.hashCoverage * ratio(withHash));
  const licensePts = Math.round(WEIGHTS.licenseCoverage * ratio(withLicense));

  // Signature check: full 15/15 only when verified against a pinned trusted public key
  const hasSigField = Boolean(isCycloneDx && sbom.signature && sbom.signature.algorithm && sbom.signature.value);
  let sigPts = 0;
  let sigState = "missing";
  if (signatureStatus && typeof signatureStatus.valid === "boolean") {
    if (signatureStatus.valid) {
      if (signatureStatus.selfAssertedKey) {
        sigPts = Math.round(WEIGHTS.signature * (2 / 3)); // 10/15
        sigState = "valid_embedded_key";
      } else {
        sigPts = WEIGHTS.signature; // 15/15
        sigState = "valid_trusted_key";
      }
    } else {
      sigPts = 0;
      sigState = "invalid";
    }
  } else if (hasSigField) {
    sigPts = Math.round(WEIGHTS.signature * 0.5);
    sigState = "present_unverified";
  }

  // VEX vulnerability analysis presence
  const vulns = isCycloneDx && Array.isArray(sbom.vulnerabilities) ? sbom.vulnerabilities : [];
  const hasVex = vulns.some((v) => v && v.analysis && typeof v.analysis.state === "string" && v.analysis.state.trim());
  const vexPts = hasVex ? WEIGHTS.vexAnalysis : 0;

  // 10-year retention requirement (Article 13(13), not 5 years)
  const props = isCycloneDx && Array.isArray(sbom.metadata?.properties) ? sbom.metadata.properties : [];
  const propRetention = props.find((p) => p?.name === "cra:retention_requirement_years");
  const declaredYears = retentionDeclaredYears !== null
    ? Number(retentionDeclaredYears)
    : propRetention
      ? Number(propRetention.value)
      : 0;
  const retentionOk = declaredYears >= RETENTION_YEARS_ARTICLE_13_13;
  const retentionPts = retentionOk ? WEIGHTS.retention10yr : 0;

  const score =
    topLevelPts +
    purlPts +
    versionPts +
    supplierPts +
    hashPts +
    licensePts +
    sigPts +
    vexPts +
    retentionPts;

  const checks = [
    {
      id: "top_level_sbom",
      label: "Top-level CycloneDX 1.6 SBOM",
      reference: "Annex I Part II / Annex VII",
      points: topLevelPts,
      maxPoints: WEIGHTS.topLevelSbom,
      status: topLevelPts === WEIGHTS.topLevelSbom ? "pass" : topLevelPts > 0 ? "warn" : "fail",
      detail: isCycloneDx ? `CycloneDX ${specVersion || "unknown"} (${total} components)` : "Missing CycloneDX root object",
    },
    {
      id: "purl_coverage",
      label: "Package URL (purl) coverage",
      reference: "Machine-readable dependency identification",
      points: purlPts,
      maxPoints: WEIGHTS.purlCoverage,
      status: total > 0 && withPurl === total ? "pass" : withPurl > 0 ? "warn" : "fail",
      detail: `${withPurl}/${total} (${pct(withPurl, total)}%)`,
    },
    {
      id: "version_pinning",
      label: "Exact version pinning",
      reference: "Reproducible release inventory",
      points: versionPts,
      maxPoints: WEIGHTS.versionPinning,
      status: total > 0 && withVersion === total ? "pass" : withVersion > 0 ? "warn" : "fail",
      detail: `${withVersion}/${total} (${pct(withVersion, total)}%)`,
    },
    {
      id: "supplier_coverage",
      label: "Supplier / registry attribution",
      reference: "CRA supply-chain traceability",
      points: supplierPts,
      maxPoints: WEIGHTS.supplierCoverage,
      status: total > 0 && withSupplier === total ? "pass" : withSupplier > 0 ? "warn" : "fail",
      detail: `${withSupplier}/${total} (${pct(withSupplier, total)}%)`,
    },
    {
      id: "hash_coverage",
      label: "SHA-256 / SHA-384 / SHA-512 integrity hashes",
      reference: "Tamper-evident artifact binding",
      points: hashPts,
      maxPoints: WEIGHTS.hashCoverage,
      status: total > 0 && withHash === total ? "pass" : withHash > 0 ? "warn" : "fail",
      detail: `${withHash}/${total} (${pct(withHash, total)}%)`,
    },
    {
      id: "license_coverage",
      label: "SPDX license metadata",
      reference: "Component transparency",
      points: licensePts,
      maxPoints: WEIGHTS.licenseCoverage,
      status: total > 0 && withLicense === total ? "pass" : withLicense > 0 ? "warn" : "fail",
      detail: `${withLicense}/${total} (${pct(withLicense, total)}%)`,
    },
    {
      id: "dsse_signature",
      label: "Client-side DSSEv1 PAE Ed25519 signature",
      reference: "Zero-custody CI provenance",
      points: sigPts,
      maxPoints: WEIGHTS.signature,
      status: sigState === "valid_trusted_key"
        ? "pass"
        : sigState === "valid_embedded_key" || sigState === "present_unverified"
          ? "warn"
          : "fail",
      detail: sigState === "missing"
        ? "Unsigned: sign locally in CI with your own Ed25519 key"
        : sigState === "invalid"
          ? "Signature invalid or tampered"
          : sigState === "present_unverified"
            ? "Signature present (verify against pinned public JWK)"
            : sigState === "valid_embedded_key"
              ? "Valid Ed25519 signature (embedded key; pin trusted key in CI)"
              : "Valid Ed25519 signature verified against pinned public key",
    },
    {
      id: "vex_analysis",
      label: "VEX / vulnerability analysis statements",
      reference: "Article 14 triage readiness",
      points: vexPts,
      maxPoints: WEIGHTS.vexAnalysis,
      status: hasVex ? "pass" : "warn",
      detail: hasVex ? `${vulns.length} vulnerability record(s) with VEX state` : "No VEX analysis records attached yet",
    },
    {
      id: "retention_10y",
      label: "10-year technical documentation retention",
      reference: "Article 13(13) (10 years, not 5 years)",
      points: retentionPts,
      maxPoints: WEIGHTS.retention10yr,
      status: retentionOk ? "pass" : "fail",
      detail: retentionOk
        ? `Retention metadata set to ${declaredYears} years (meets 10-year minimum)`
        : `Declared retention ${declaredYears || 0} years (< 10-year Article 13(13) requirement)`,
    },
  ];

  const annexViiChecklist = [
    { item: "General product description, intended purpose, and software versions", status: "manual_required" },
    { item: "Cybersecurity risk assessment and Annex I essential requirements mapping", status: "manual_required" },
    { item: "Machine-readable CycloneDX 1.6 SBOM (top-level dependencies)", status: isCycloneDx && total > 0 ? "evidenced" : "gap" },
    { item: "Vulnerability handling & Article 14 24h/72h/14d escalation runbook", status: "manual_required" },
    { item: "Support period declaration (minimum 5 years unless shorter product life)", status: "manual_required" },
    { item: "EU Declaration of Conformity (Annex V) signed by manufacturer", status: "manual_required" },
    { item: "10-year immutable archive & offline export capability (Article 13(13))", status: retentionOk ? "metadata_ready" : "gap" },
  ];

  return {
    schema: "cra-attest/gap-report/v1",
    regulation: "Regulation (EU) 2024/2847 (EU Cyber Resilience Act)",
    score,
    grade: gradeFromScore(score),
    retentionYearsRequired: RETENTION_YEARS_ARTICLE_13_13,
    summary: {
      componentCount: total,
      purlCoveragePct: pct(withPurl, total),
      versionCoveragePct: pct(withVersion, total),
      supplierCoveragePct: pct(withSupplier, total),
      hashCoveragePct: pct(withHash, total),
      licenseCoveragePct: pct(withLicense, total),
      signatureState: sigState,
      vexRecordCount: vulns.length,
      missingPackageCount: missingPackages.length,
    },
    checks,
    missingPackages,
    annexViiChecklist,
    disclaimer: "Deterministic technical readiness indicator only. Not legal advice, a conformity assessment, or a Notified Body opinion.",
  };
}
