// Read-only CISA KEV & OSV.dev 24h diff triage and ENISA early-warning draft generator.
// Browser-safe (accepts injectable fetchImpl).

import { sanitizePurl } from "./pii.mjs";

export const CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
export const ENISA_NOTICE = "Secondary best-effort feed diff alert - verify and file manually via ENISA SRP (EU Login)";

export const FEED_ATTRIBUTIONS = {
  cisaKev: "CISA Known Exploited Vulnerabilities (KEV) Catalog (U.S. Public Domain)",
  osv: "OSV.dev Vulnerability Database (https://api.osv.dev/v1/querybatch) - CC-BY 4.0",
  enisaEuvd: "ENISA European Union Vulnerability Database (EUVD)",
};

const KEV_STOPWORDS = new Set([
  "server",
  "client",
  "agent",
  "engine",
  "service",
  "router",
  "gateway",
  "portal",
  "system",
  "manager",
  "viewer",
  "reader",
  "driver",
  "module",
  "library",
  "framework",
  "platform",
  "console",
  "controller",
  "windows",
  "linux",
  "kernel",
  "browser",
  "mobile",
  "device",
  "bridge",
  "helper",
  "common",
  "worker",
  "runtime",
  "network",
  "security",
]);

function normToken(value) {
  return String(value || "")
    .toLowerCase()
    .replace(/^@[^/]+\//, "")
    .replace(/[^a-z0-9]+/g, "");
}

function nowOrIso(explicitIso) {
  return typeof explicitIso === "string" && explicitIso.trim()
    ? explicitIso.trim()
    : new Date().toISOString();
}

export function diffCisaKev(sbom, kevCatalog, { windowHours = 24, nowIso = "" } = {}) {
  const effectiveNow = nowOrIso(nowIso);
  const kevVulns = Array.isArray(kevCatalog?.vulnerabilities) ? kevCatalog.vulnerabilities : [];
  const components = Array.isArray(sbom?.components) ? sbom.components : [];
  const declaredCves = new Set(
    (Array.isArray(sbom?.vulnerabilities) ? sbom.vulnerabilities : [])
      .map((v) => String(v?.id || "").toUpperCase())
      .filter((id) => id.startsWith("CVE-"))
  );

  const nowMs = Date.parse(effectiveNow);
  const cutoffMs = Number.isFinite(nowMs) ? nowMs - windowHours * 3600 * 1000 : NaN;

  const compTokens = components.map((c) => ({
    name: c.name || "",
    version: c.version || "",
    purl: sanitizePurl(c.purl) || "",
    token: normToken(c.name),
  }));

  const matches = [];
  for (const kev of kevVulns) {
    if (!kev || typeof kev !== "object" || !kev.cveID) continue;
    const cveId = String(kev.cveID).toUpperCase();
    const productTok = normToken(kev.product);
    const vendorTok = normToken(kev.vendorProject);
    const addedMs = Date.parse(`${kev.dateAdded || ""}T00:00:00Z`);
    const isRecent = Number.isFinite(cutoffMs) && Number.isFinite(addedMs) ? addedMs >= cutoffMs : false;

    const matchedByCve = declaredCves.has(cveId);
    const matchedComponents = [];
    const productIsSpecific = productTok.length >= 4 && !KEV_STOPWORDS.has(productTok);
    if (productIsSpecific) {
      for (const ct of compTokens) {
        if (!ct.token || ct.token.length < 4 || KEV_STOPWORDS.has(ct.token)) continue;
        if (ct.token === productTok) {
          matchedComponents.push({ name: ct.name, version: ct.version, purl: ct.purl });
        } else if (vendorTok && vendorTok.length >= 5 && ct.token === `${vendorTok}${productTok}`) {
          matchedComponents.push({ name: ct.name, version: ct.version, purl: ct.purl });
        }
      }
    }

    if (matchedByCve || matchedComponents.length > 0) {
      matches.push({
        cveID: cveId,
        vendorProject: kev.vendorProject || "",
        product: kev.product || "",
        vulnerabilityName: kev.vulnerabilityName || "",
        dateAdded: kev.dateAdded || "",
        dueDate: kev.dueDate || "",
        knownRansomwareCampaignUse: kev.knownRansomwareCampaignUse || "Unknown",
        requiredAction: kev.requiredAction || "",
        within24hWindow: isRecent,
        matchBasis: matchedByCve ? "declared_sbom_cve" : "component_name_exact",
        matchedComponents,
      });
    }
  }

  return {
    source: FEED_ATTRIBUTIONS.cisaKev,
    catalogVersion: kevCatalog?.catalogVersion || null,
    dateReleased: kevCatalog?.dateReleased || null,
    windowHours,
    totalKevChecked: kevVulns.length,
    matchCount: matches.length,
    recent24hCount: matches.filter((m) => m.within24hWindow).length,
    matches,
  };
}

export function buildOsvBatchPayload(sbom) {
  const components = Array.isArray(sbom?.components) ? sbom.components : [];
  const queries = [];
  const indexMap = [];
  for (const c of components) {
    // Strip ?qualifiers and #subpath and exclude any purl containing PII/local paths
    const cleanPurl = sanitizePurl(c?.purl);
    if (cleanPurl) {
      queries.push({ package: { purl: cleanPurl } });
      indexMap.push({ name: c.name || "", version: c.version || "", purl: cleanPurl });
    }
  }
  return { queries, indexMap };
}

export function parseOsvBatchResponse(indexMap, responseJson) {
  const results = Array.isArray(responseJson?.results) ? responseJson.results : [];
  const hits = [];
  for (let i = 0; i < indexMap.length; i += 1) {
    const res = results[i];
    const vulns = Array.isArray(res?.vulns) ? res.vulns : [];
    if (vulns.length > 0) {
      hits.push({
        ...indexMap[i],
        vulns: vulns.map((v) => ({ id: v.id || "", modified: v.modified || "" })),
      });
    }
  }
  return {
    source: FEED_ATTRIBUTIONS.osv,
    queriedPurls: indexMap.length,
    affectedPackageCount: hits.length,
    hits,
  };
}

export async function fetchCisaKev({ fetchImpl = globalThis.fetch } = {}) {
  const resp = await fetchImpl(CISA_KEV_URL, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  if (!resp.ok) {
    throw new Error(`CISA KEV fetch failed: HTTP ${resp.status}`);
  }
  return resp.json();
}

export async function queryOsvBatch(sbom, { fetchImpl = globalThis.fetch, chunkSize = 1000 } = {}) {
  const { queries, indexMap } = buildOsvBatchPayload(sbom);
  if (queries.length === 0) {
    return {
      source: FEED_ATTRIBUTIONS.osv,
      queriedPurls: 0,
      affectedPackageCount: 0,
      hits: [],
    };
  }
  const mergedResults = [];
  for (let start = 0; start < queries.length; start += chunkSize) {
    const batch = queries.slice(start, start + chunkSize);
    const resp = await fetchImpl(OSV_BATCH_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries: batch }),
    });
    if (!resp.ok) {
      throw new Error(`OSV.dev querybatch failed: HTTP ${resp.status}`);
    }
    const body = await resp.json();
    const resList = Array.isArray(body?.results) ? body.results : [];
    mergedResults.push(...resList);
  }
  return parseOsvBatchResponse(indexMap, { results: mergedResults });
}

export function generateEnisaEarlyWarningDraft({
  sbom,
  kevDiff = null,
  osvResult = null,
  nowIso = "",
} = {}) {
  const effectiveNow = nowOrIso(nowIso);
  const appName = sbom?.metadata?.component?.name || "application";
  const appVersion = sbom?.metadata?.component?.version || "unspecified";
  const kevMatches = Array.isArray(kevDiff?.matches) ? kevDiff.matches : [];
  const osvHits = Array.isArray(osvResult?.hits) ? osvResult.hits : [];

  const identifiers = [];
  for (const m of kevMatches) {
    identifiers.push({
      id: m.cveID,
      feed: "CISA_KEV",
      matchBasis: m.matchBasis,
      within24hWindow: Boolean(m.within24hWindow),
      affectedComponents: m.matchedComponents,
      action: m.requiredAction || "Verify exploitability and patch status.",
    });
  }
  for (const h of osvHits) {
    for (const v of h.vulns) {
      identifiers.push({
        id: v.id,
        feed: "OSV_DEV_CC_BY_4_0",
        matchBasis: "exact_purl_query",
        within24hWindow: null,
        affectedComponents: [{ name: h.name, version: h.version, purl: h.purl }],
        action: `Review full advisory at https://osv.dev/vulnerability/${v.id}`,
      });
    }
  }

  const json = {
    schema: "cra-attest/enisa-early-warning-draft/v1",
    generated_at_utc: effectiveNow,
    human_review_required: true,
    auto_filed: false,
    notice: ENISA_NOTICE,
    legal_timeline: {
      regulation: "Regulation (EU) 2024/2847 Article 14",
      early_warning_hours: 24,
      vulnerability_notification_hours: 72,
      final_report_days: 14,
      filing_portal: "ENISA Single Reporting Platform (SRP) via EU Login",
    },
    product: {
      name: appName,
      version: appVersion,
      sbom_serial_number: sbom?.serialNumber || null,
      retention_requirement_years: 10,
    },
    human_fields_required: {
      manufacturer_legal_name: "[HUMAN INPUT REQUIRED]",
      designated_csirt_coordinator: "[HUMAN INPUT REQUIRED]",
      affected_eu_member_states: "[HUMAN INPUT REQUIRED]",
      is_actively_exploited_confirmed: "[HUMAN INPUT REQUIRED: true/false]",
      suspected_malicious_or_unlawful_act: "[HUMAN INPUT REQUIRED: true/false]",
      cross_border_impact_assessment: "[HUMAN INPUT REQUIRED]",
    },
    feed_attributions: FEED_ATTRIBUTIONS,
    candidate_findings: identifiers,
  };

  const lines = [
    `# ENISA 24-Hour Early Warning Draft (EU CRA Article 14)`,
    ``,
    `> **IMPORTANT:** ${ENISA_NOTICE}`,
    `> - \`human_review_required\`: \`true\``,
    `> - \`auto_filed\`: \`false\``,
    `> - Generated: ${effectiveNow}`,
    ``,
    `## 1. Product Identification`,
    `- **Product**: ${appName} (${appVersion})`,
    `- **SBOM Serial**: ${sbom?.serialNumber || "unspecified"}`,
    `- **Retention Minimum**: 10 years (Article 13(13))`,
    ``,
    `## 2. Statutory Timeline (Regulation (EU) 2024/2847 Art. 14)`,
    `- **Early Warning**: within **24 hours** of awareness via ENISA SRP (EU Login)`,
    `- **Vulnerability Notification**: within **72 hours**`,
    `- **Final Report**: within **14 days** after corrective/mitigating measure availability`,
    ``,
    `## 3. Candidate Feed Diff Findings (${identifiers.length})`,
  ];

  if (identifiers.length === 0) {
    lines.push(`- No matching CISA KEV or OSV.dev hits detected in this run.`);
  } else {
    for (const item of identifiers) {
      const comps = item.affectedComponents.map((c) => c.purl || `${c.name}@${c.version || "?"}`).join(", ");
      lines.push(`- **${item.id}** [${item.feed}] | ${item.matchBasis} | Affected: ${comps || "review product mapping"} | Next step: ${item.action}`);
    }
  }

  lines.push(
    ``,
    `## 4. Required Manual Confirmations (Before SRP Filing)`,
    `- Manufacturer legal name: [HUMAN INPUT REQUIRED]`,
    `- Designated coordinator CSIRT: [HUMAN INPUT REQUIRED]`,
    `- Affected EU Member States: [HUMAN INPUT REQUIRED]`,
    `- Actively exploited confirmed by engineering: [HUMAN INPUT REQUIRED: yes/no]`,
    `- Suspected unlawful/malicious act: [HUMAN INPUT REQUIRED: yes/no]`,
    `- Cross-border impact summary: [HUMAN INPUT REQUIRED]`,
    ``,
    `## 5. Feed Attribution`,
    `- ${FEED_ATTRIBUTIONS.cisaKev}`,
    `- ${FEED_ATTRIBUTIONS.osv}`,
    `- ${FEED_ATTRIBUTIONS.enisaEuvd}`,
    ``
  );

  return { json, markdown: lines.join("\n") };
}
