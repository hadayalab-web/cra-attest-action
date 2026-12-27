// Zero-guess deterministic parsers for npm, PyPI, Go, Rust, and CycloneDX 1.6 JSON.
// Browser-safe (zero Node.js imports).

import {
  containsPiiOrLocalPath,
  extractSafeSupplierFromUrl,
  sanitizeAppName,
  sanitizePurl,
  scrubExternalReferences,
  scrubProperties,
  scrubSupplier,
  scrubText,
} from "./pii.mjs";

export const MAX_INPUT_BYTES = 5 * 1024 * 1024;
const MAX_NPM_V1_DEPTH = 64;
const CARGO_ALLOWED_KEYS = new Set(["name", "version", "source", "checksum"]);

const SUPPORTED_FORMATS = new Set([
  "auto",
  "package-lock",
  "requirements",
  "go-mod",
  "cargo-lock",
  "cyclonedx",
]);

function resolveTimestamp(explicitTs = "") {
  if (typeof explicitTs === "string" && explicitTs.trim()) return explicitTs.trim();
  if (typeof process !== "undefined" && process.env && process.env.SOURCE_DATE_EPOCH) {
    const secs = Number(process.env.SOURCE_DATE_EPOCH);
    if (Number.isFinite(secs) && secs >= 0) {
      return new Date(secs * 1000).toISOString();
    }
  }
  return new Date().toISOString();
}

function assertInputSize(text, maxBytes = MAX_INPUT_BYTES) {
  if (typeof text !== "string") {
    throw new Error("Input payload must be text.");
  }
  if (text.length > maxBytes) {
    throw new Error(`Input exceeds maximum allowed size (${Math.round(maxBytes / (1024 * 1024))} MB).`);
  }
  // Check UTF-8 byte length cheaply when TextEncoder is available and text nears limit
  if (text.length > maxBytes / 3 && typeof TextEncoder !== "undefined") {
    const bytes = new TextEncoder().encode(text).length;
    if (bytes > maxBytes) {
      throw new Error(`Input exceeds maximum allowed size (${Math.round(maxBytes / (1024 * 1024))} MB).`);
    }
  }
}

function stripInlineCommentLinear(line) {
  const hashIdx = line.indexOf("#");
  if (hashIdx === -1) return line.trim();
  let cut = hashIdx;
  if (cut === 0) return "";
  // Only strip trailing '#' when preceded by whitespace (keeps URL fragments safe)
  let searchFrom = 0;
  while (searchFrom < line.length) {
    const pos = line.indexOf("#", searchFrom);
    if (pos === -1) break;
    if (pos === 0 || line.charCodeAt(pos - 1) <= 32) {
      cut = pos;
      while (cut > 0 && line.charCodeAt(cut - 1) <= 32) cut -= 1;
      return line.slice(0, cut).trim();
    }
    searchFrom = pos + 1;
  }
  return line.trim();
}

function base64ToHex(b64) {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const clean = b64.replace(/=+$/, "").replace(/\s+/g, "");
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i += 1) {
    const idx = chars.indexOf(clean[i]);
    if (idx === -1) return null;
    buffer = (buffer << 6) | idx;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return bytes.map((b) => b.toString(16).padStart(2, "0")).join("");
}

function parseSriIntegrity(integrity) {
  if (typeof integrity !== "string") return [];
  const hashes = [];
  for (const token of integrity.trim().split(/\s+/)) {
    const m = token.match(/^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)$/);
    if (!m) continue;
    const algMap = {
      sha512: "SHA-512",
      sha384: "SHA-384",
      sha256: "SHA-256",
      sha1: "SHA-1",
    };
    const hex = base64ToHex(m[2]);
    if (hex) {
      hashes.push({ alg: algMap[m[1]], content: hex });
    }
  }
  return hashes;
}

function buildNpmPurl(name, version) {
  if (!name || !version) return null;
  if (name.startsWith("@") && name.includes("/")) {
    const [scope, pkg] = name.split("/", 2);
    return sanitizePurl(`pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}@${encodeURIComponent(version)}`);
  }
  return sanitizePurl(`pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`);
}

function buildPypiPurl(name, version) {
  const norm = name.toLowerCase().replace(/[-_.]+/g, "-");
  return version ? sanitizePurl(`pkg:pypi/${encodeURIComponent(norm)}@${encodeURIComponent(version)}`) : null;
}

function buildGolangPurl(modulePath, version) {
  const clean = modulePath.trim();
  const idx = clean.lastIndexOf("/");
  if (idx === -1) {
    return sanitizePurl(`pkg:golang/${encodeURIComponent(clean)}@${encodeURIComponent(version)}`);
  }
  const ns = clean.slice(0, idx);
  const name = clean.slice(idx + 1);
  return sanitizePurl(`pkg:golang/${ns}/${encodeURIComponent(name)}@${encodeURIComponent(version)}`);
}

function buildCargoPurl(name, version) {
  return sanitizePurl(`pkg:cargo/${encodeURIComponent(name)}@${encodeURIComponent(version)}`);
}

function makeDeterministicUuid(seed) {
  const s = String(seed);
  const words = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a];
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    const lane = i & 3;
    words[lane] = Math.imul(words[lane] ^ c, 0x01000193) >>> 0;
    words[(lane + 1) & 3] = ((words[(lane + 1) & 3] << 5) | (words[(lane + 1) & 3] >>> 27)) ^ words[lane];
    words[(lane + 1) & 3] >>>= 0;
  }
  const hex = words.map((w) => w.toString(16).padStart(8, "0")).join("");
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function normalizeLicenseField(raw) {
  if (!raw) return [];
  if (typeof raw === "string" && raw.trim() && !containsPiiOrLocalPath(raw)) {
    return [{ expression: raw.trim() }];
  }
  if (Array.isArray(raw)) {
    const out = [];
    for (const item of raw) {
      if (item && typeof item === "object") {
        if (item.license && typeof item.license === "object") {
          const id = typeof item.license.id === "string" ? item.license.id.trim() : "";
          const name = typeof item.license.name === "string" ? item.license.name.trim() : "";
          if (id) out.push({ license: { id } });
          else if (name && !containsPiiOrLocalPath(name)) out.push({ license: { name } });
        } else if (typeof item.expression === "string" && item.expression.trim()) {
          out.push({ expression: item.expression.trim() });
        }
      }
    }
    return out;
  }
  return [];
}

function sortAndDedupeComponents(components) {
  const seen = new Map();
  for (const c of components) {
    const key = c.purl || `${c.name}@${c.version || ""}`;
    if (!seen.has(key)) {
      seen.set(key, c);
    } else {
      const existing = seen.get(key);
      if ((!existing.hashes || existing.hashes.length === 0) && c.hashes?.length) {
        existing.hashes = c.hashes;
      }
      if ((!existing.licenses || existing.licenses.length === 0) && c.licenses?.length) {
        existing.licenses = c.licenses;
      }
      if (!existing.supplier && c.supplier) {
        existing.supplier = c.supplier;
      }
    }
  }
  return [...seen.values()].sort((a, b) => {
    const ka = a.purl || a.name;
    const kb = b.purl || b.name;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
}

function extractNpmNameFromPath(pkgPath) {
  const idx = pkgPath.lastIndexOf("node_modules/");
  if (idx === -1) return null;
  return pkgPath.slice(idx + "node_modules/".length).trim();
}

export function detectFormat(filename = "", text = "") {
  assertInputSize(text);
  const lower = String(filename).toLowerCase();
  const trimmed = String(text).trim();

  // Check CycloneDX extension and JSON payload BEFORE substring lockfile heuristics
  if (lower.endsWith(".cdx.json") || lower.endsWith("cyclonedx.json")) return "cyclonedx";
  if (trimmed.startsWith("{")) {
    let parsed = null;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      // fall through
    }
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      if (parsed.bomFormat === "CycloneDX") return "cyclonedx";
      if (parsed.spdxVersion) {
        throw new Error("Unsupported SPDX JSON format. Supported: package-lock.json, requirements.txt, go.mod, Cargo.lock, CycloneDX JSON.");
      }
      const hasNpmPackages = parsed.packages && typeof parsed.packages === "object" && !Array.isArray(parsed.packages);
      const hasNpmDeps = parsed.dependencies && typeof parsed.dependencies === "object" && !Array.isArray(parsed.dependencies);
      if (parsed.lockfileVersion || hasNpmPackages || hasNpmDeps) return "package-lock";
    }
  }

  if (lower.endsWith("package-lock.json") || lower.endsWith("npm-shrinkwrap.json")) return "package-lock";
  if (lower.endsWith("requirements.txt") || (lower.includes("requirements") && !lower.endsWith(".json") && !trimmed.startsWith("{"))) {
    return "requirements";
  }
  if (lower.endsWith("go.mod")) return "go-mod";
  if (lower.endsWith("cargo.lock")) return "cargo-lock";
  if (/^\s*module\s+\S+/m.test(trimmed) && /\bgo\s+\d+\.\d+/m.test(trimmed)) return "go-mod";
  if (/\[\[package\]\]/.test(trimmed) && /^\s*name\s*=\s*"/m.test(trimmed)) return "cargo-lock";
  if (/^\s*[A-Za-z0-9_.-]+(\[[^\]]+\])?\s*(==|===|>=|<=|~=|!=|>|<)/m.test(trimmed) || /^\s*--hash=/m.test(trimmed)) {
    return "requirements";
  }
  throw new Error("Unable to detect input format. Supported: package-lock.json, requirements.txt, go.mod, Cargo.lock, CycloneDX JSON.");
}

export function parsePackageLock(text, appName = "application", { timestamp = "" } = {}) {
  assertInputSize(text);
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (err) {
    throw new Error(`Invalid package-lock.json: ${err.message}`);
  }
  if (!doc || typeof doc !== "object") throw new Error("Invalid package-lock.json root object.");

  const safeRootName = sanitizeAppName(doc.name || doc.packages?.[""]?.name || appName);
  const rootVersion = typeof (doc.version || doc.packages?.[""]?.version) === "string"
    ? (doc.version || doc.packages?.[""]?.version).trim()
    : "";

  const components = [];
  if (doc.packages && typeof doc.packages === "object" && !Array.isArray(doc.packages) && !doc.spdxVersion) {
    for (const [pkgPath, entry] of Object.entries(doc.packages)) {
      if (pkgPath === "" || !entry || typeof entry !== "object") continue;
      if (entry.link === true) continue;
      const name = typeof entry.name === "string" && entry.name.trim()
        ? entry.name.trim()
        : extractNpmNameFromPath(pkgPath);
      if (!name || containsPiiOrLocalPath(name)) continue;
      const version = typeof entry.version === "string" ? entry.version.trim() : "";
      const purl = buildNpmPurl(name, version);
      const hashes = parseSriIntegrity(entry.integrity);
      const licenses = normalizeLicenseField(entry.license);
      const supplier = extractSafeSupplierFromUrl(entry.resolved);
      components.push({
        type: "library",
        "bom-ref": purl || `npm:${name}@${version || "unknown"}`,
        name,
        ...(version ? { version } : {}),
        ...(purl ? { purl } : {}),
        scope: entry.dev === true ? "optional" : "required",
        ...(hashes.length ? { hashes } : {}),
        ...(licenses.length ? { licenses } : {}),
        ...(supplier ? { supplier } : {}),
      });
    }
  } else if (doc.dependencies && typeof doc.dependencies === "object") {
    const walk = (deps, depth) => {
      if (depth > MAX_NPM_V1_DEPTH) {
        throw new Error(`package-lock.json v1 dependency tree exceeds maximum depth (${MAX_NPM_V1_DEPTH}).`);
      }
      for (const [name, entry] of Object.entries(deps)) {
        if (!entry || typeof entry !== "object") continue;
        if (!containsPiiOrLocalPath(name)) {
          const version = typeof entry.version === "string" ? entry.version.trim() : "";
          const purl = buildNpmPurl(name, version);
          const hashes = parseSriIntegrity(entry.integrity);
          const supplier = extractSafeSupplierFromUrl(entry.resolved);
          components.push({
            type: "library",
            "bom-ref": purl || `npm:${name}@${version || "unknown"}`,
            name,
            ...(version ? { version } : {}),
            ...(purl ? { purl } : {}),
            scope: entry.dev === true ? "optional" : "required",
            ...(hashes.length ? { hashes } : {}),
            ...(supplier ? { supplier } : {}),
          });
        }
        if (entry.dependencies && typeof entry.dependencies === "object") {
          walk(entry.dependencies, depth + 1);
        }
      }
    };
    walk(doc.dependencies, 0);
  } else {
    throw new Error("package-lock.json must contain a 'packages' (v2/v3) or 'dependencies' (v1) map.");
  }

  return buildCycloneDxDocument({
    sourceFormat: "package-lock",
    appName: safeRootName,
    appVersion: rootVersion,
    components: sortAndDedupeComponents(components),
    timestamp,
  });
}

export function parseRequirementsTxt(text, appName = "application", { timestamp = "" } = {}) {
  assertInputSize(text);
  const safeName = sanitizeAppName(appName);
  const lines = String(text).replace(/\r\n/g, "\n").split("\n");
  const logical = [];
  let buf = "";
  for (const raw of lines) {
    const noComment = stripInlineCommentLinear(raw);
    if (!noComment) {
      if (buf) {
        logical.push(buf.trim());
        buf = "";
      }
      continue;
    }
    if (noComment.endsWith("\\")) {
      buf += `${noComment.slice(0, -1)} `;
    } else {
      buf += noComment;
      logical.push(buf.trim());
      buf = "";
    }
  }
  if (buf.trim()) logical.push(buf.trim());

  const components = [];
  for (const line of logical) {
    if (/^(?:-r|--requirement|-c|--constraint|-e|--editable|-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host|--no-binary|--only-binary)/i.test(line)) {
      continue;
    }
    // Extract --hash tokens BEFORE splitting environment markers so trailing hashes after ';' are retained
    const hashes = [];
    const hashRegex = /--hash=(sha256|sha384|sha512):([0-9a-fA-F]+)/g;
    let hm;
    while ((hm = hashRegex.exec(line)) !== null) {
      hashes.push({ alg: hm[1].toUpperCase().replace("SHA", "SHA-"), content: hm[2].toLowerCase() });
    }
    const markerFree = line.replace(/--hash=\S+/g, "").split(";")[0].trim();
    if (!markerFree || /@/.test(markerFree) || containsPiiOrLocalPath(markerFree)) continue;

    // Exact pin (excluding wildcards like 1.2.* and compound specs containing commas)
    const pinnedMatch = !markerFree.includes(",") && !markerFree.includes("*")
      ? markerFree.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*===?\s*([A-Za-z0-9._+-]+)$/)
      : null;
    const unpinnedMatch = markerFree.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?(?:\s*(?:===?|>=|<=|~=|!=|>|<).*)?$/);

    if (pinnedMatch) {
      const name = pinnedMatch[1];
      const version = pinnedMatch[2];
      const purl = buildPypiPurl(name, version);
      components.push({
        type: "library",
        "bom-ref": purl,
        name,
        version,
        purl,
        scope: "required",
        ...(hashes.length ? { hashes } : {}),
        supplier: { name: "PyPI (pypi.org)", url: ["https://pypi.org"] },
      });
    } else if (unpinnedMatch) {
      const name = unpinnedMatch[1];
      components.push({
        type: "library",
        "bom-ref": `pypi:${name.toLowerCase()}@unpinned`,
        name,
        scope: "required",
        ...(hashes.length ? { hashes } : {}),
        properties: [{ name: "cra:version_pin_status", value: "UNPINNED" }],
      });
    }
  }

  return buildCycloneDxDocument({
    sourceFormat: "requirements",
    appName: safeName,
    appVersion: "",
    components: sortAndDedupeComponents(components),
    timestamp,
  });
}

function goModuleAppLabel(modName, fallback) {
  if (!modName) return sanitizeAppName(fallback);
  const parts = modName.split("/").filter(Boolean);
  if (parts.length >= 2 && /^v\d+$/.test(parts[parts.length - 1])) {
    return sanitizeAppName(parts[parts.length - 2], fallback);
  }
  return sanitizeAppName(parts[parts.length - 1], fallback);
}

export function parseGoMod(text, appName = "application", { timestamp = "" } = {}) {
  assertInputSize(text);
  const lines = String(text).replace(/\r\n/g, "\n").split("\n");
  let modName = "";
  let inRequireBlock = false;
  let inReplaceBlock = false;
  const components = [];

  for (const raw of lines) {
    const isIndirect = /\/\/\s*indirect\b/i.test(raw);
    const code = raw.replace(/\/\/.*$/, "").trim();
    if (!code) continue;

    if (code.startsWith("module ")) {
      const candidate = code.slice("module ".length).trim().replace(/^"|"$/g, "");
      if (candidate && !containsPiiOrLocalPath(candidate)) {
        modName = candidate;
      }
      continue;
    }
    if (code === "replace (" || /^replace\s*\($/.test(code)) {
      inReplaceBlock = true;
      continue;
    }
    if (inReplaceBlock) {
      if (code === ")") inReplaceBlock = false;
      continue;
    }
    if (code === "require (" || /^require\s*\($/.test(code)) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && code === ")") {
      inRequireBlock = false;
      continue;
    }
    if (code.startsWith("replace ")) continue;

    const reqLine = inRequireBlock ? code : code.startsWith("require ") ? code.slice("require ".length).trim() : null;
    if (!reqLine) continue;

    const parts = reqLine.split(/\s+/);
    if (parts.length < 2) continue;
    const modPath = parts[0].replace(/^"|"$/g, "");
    const version = parts[1];
    if (!modPath || !version || containsPiiOrLocalPath(modPath)) continue;

    const purl = buildGolangPurl(modPath, version);
    components.push({
      type: "library",
      "bom-ref": purl,
      name: modPath,
      version,
      purl,
      scope: isIndirect ? "optional" : "required",
      supplier: { name: "Go Module Proxy (proxy.golang.org)", url: ["https://proxy.golang.org"] },
    });
  }

  return buildCycloneDxDocument({
    sourceFormat: "go-mod",
    appName: goModuleAppLabel(modName, appName),
    appVersion: "",
    components: sortAndDedupeComponents(components),
    timestamp,
  });
}

export function parseCargoLock(text, appName = "application", { timestamp = "" } = {}) {
  assertInputSize(text);
  const lines = String(text).replace(/\r\n/g, "\n").split("\n");
  const packages = [];
  let current = null;

  for (const raw of lines) {
    const line = raw.trim();
    if (line === "[[package]]") {
      if (current) packages.push(current);
      current = Object.create(null);
      continue;
    }
    if (!current || !line || line.startsWith("#")) continue;
    if (line.startsWith("[")) {
      packages.push(current);
      current = null;
      continue;
    }
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"/);
    if (kv && CARGO_ALLOWED_KEYS.has(kv[1])) {
      current[kv[1]] = kv[2];
    }
  }
  if (current) packages.push(current);

  const components = [];
  for (const pkg of packages) {
    if (!pkg.name || containsPiiOrLocalPath(pkg.name)) continue;
    const rawSource = pkg.source || "";
    const isLocalPath = /^path\+/i.test(rawSource) || containsPiiOrLocalPath(rawSource);
    const version = pkg.version || "";
    const purl = version ? buildCargoPurl(pkg.name, version) : null;
    const hashes = pkg.checksum && /^[0-9a-fA-F]{64}$/.test(pkg.checksum)
      ? [{ alg: "SHA-256", content: pkg.checksum.toLowerCase() }]
      : [];
    const supplier = !isLocalPath && rawSource.includes("crates.io")
      ? { name: "crates.io", url: ["https://crates.io"] }
      : null;

    components.push({
      type: "library",
      "bom-ref": purl || `cargo:${pkg.name}@${version || "unknown"}`,
      name: pkg.name,
      ...(version ? { version } : {}),
      ...(purl ? { purl } : {}),
      scope: "required",
      ...(hashes.length ? { hashes } : {}),
      ...(supplier ? { supplier } : {}),
    });
  }

  return buildCycloneDxDocument({
    sourceFormat: "cargo-lock",
    appName: sanitizeAppName(appName),
    appVersion: "",
    components: sortAndDedupeComponents(components),
    timestamp,
  });
}

export function scrubCycloneDxDocument(doc, appNameFallback = "application", { timestamp = "" } = {}) {
  if (!doc || typeof doc !== "object" || doc.bomFormat !== "CycloneDX") {
    throw new Error("Input JSON is not a valid CycloneDX document (missing bomFormat: 'CycloneDX').");
  }

  // Never allow private key fields to survive inside an SBOM artifact
  const preserveSig = doc.signature && typeof doc.signature === "object"
    ? {
        algorithm: doc.signature.algorithm,
        keyId: typeof doc.signature.keyId === "string" ? scrubText(doc.signature.keyId) : undefined,
        ...(typeof doc.signature.envelope === "string" ? { envelope: doc.signature.envelope } : {}),
        publicKey: doc.signature.publicKey && typeof doc.signature.publicKey === "object"
          ? {
              kty: doc.signature.publicKey.kty,
              crv: doc.signature.publicKey.crv,
              x: doc.signature.publicKey.x,
            }
          : undefined,
        value: doc.signature.value,
      }
    : null;

  const metaIn = doc.metadata && typeof doc.metadata === "object" ? doc.metadata : {};
  const metaCompIn = metaIn.component && typeof metaIn.component === "object" ? metaIn.component : {};
  const safeMetaName = sanitizeAppName(metaCompIn.name || appNameFallback);
  const safeMetaPurl = sanitizePurl(metaCompIn.purl);
  const safeMetaComp = {
    type: metaCompIn.type || "application",
    "bom-ref": typeof metaCompIn["bom-ref"] === "string" && !containsPiiOrLocalPath(metaCompIn["bom-ref"])
      ? metaCompIn["bom-ref"]
      : `app-${safeMetaName}`,
    name: safeMetaName,
    ...(typeof metaCompIn.version === "string" && metaCompIn.version.trim()
      ? { version: metaCompIn.version.trim() }
      : {}),
    ...(safeMetaPurl ? { purl: safeMetaPurl } : {}),
    ...(typeof metaCompIn.description === "string"
      ? { description: scrubText(metaCompIn.description) }
      : {}),
  };

  // Preserve exact key order matching buildCycloneDxDocument: timestamp, tools, component, properties
  const cleanMeta = {
    timestamp: typeof metaIn.timestamp === "string" ? metaIn.timestamp : resolveTimestamp(timestamp),
  };
  if (metaIn.tools) {
    cleanMeta.tools = {
      components: [
        {
          type: "application",
          name: "cra-attest-action",
          version: "0.1.0",
        },
      ],
    };
  }
  cleanMeta.component = safeMetaComp;
  const cleanProps = scrubProperties(metaIn.properties);
  if (!cleanProps.some((p) => p.name === "cra:pii_scrubbed")) {
    cleanProps.push({ name: "cra:pii_scrubbed", value: "true" });
  }
  if (!cleanProps.some((p) => p.name === "cra:retention_requirement_years")) {
    cleanProps.push({ name: "cra:retention_requirement_years", value: "10" });
  }
  cleanMeta.properties = cleanProps;

  const componentsIn = Array.isArray(doc.components) ? doc.components : [];
  const cleanComponents = componentsIn
    .filter((c) => c && typeof c === "object" && typeof c.name === "string" && !containsPiiOrLocalPath(c.name))
    .map((c) => {
      const safePurl = sanitizePurl(c.purl);
      const clean = {
        type: typeof c.type === "string" ? c.type : "library",
        "bom-ref": typeof c["bom-ref"] === "string" && !containsPiiOrLocalPath(c["bom-ref"])
          ? scrubText(c["bom-ref"])
          : (safePurl || `comp:${c.name}`),
        name: c.name.trim(),
      };
      if (typeof c.version === "string" && c.version.trim()) clean.version = c.version.trim();
      if (safePurl) clean.purl = safePurl;
      if (typeof c.scope === "string") clean.scope = c.scope;
      if (Array.isArray(c.hashes)) {
        const hs = c.hashes.filter((h) => h && typeof h.alg === "string" && typeof h.content === "string");
        if (hs.length) clean.hashes = hs.map((h) => ({ alg: h.alg, content: h.content }));
      }
      const lics = normalizeLicenseField(c.licenses || c.license);
      if (lics.length) clean.licenses = lics;
      const sup = scrubSupplier(c.supplier);
      if (sup) clean.supplier = sup;
      const ext = scrubExternalReferences(c.externalReferences);
      if (ext.length) clean.externalReferences = ext;
      const props = scrubProperties(c.properties);
      if (props.length) clean.properties = props;
      return clean;
    });

  const cleanDoc = {
    bomFormat: "CycloneDX",
    specVersion: typeof doc.specVersion === "string" ? doc.specVersion : "1.6",
    serialNumber: typeof doc.serialNumber === "string" ? doc.serialNumber : makeDeterministicUuid(safeMetaName),
    version: typeof doc.version === "number" ? doc.version : 1,
    metadata: cleanMeta,
    components: sortAndDedupeComponents(cleanComponents),
  };

  if (Array.isArray(doc.vulnerabilities)) {
    cleanDoc.vulnerabilities = doc.vulnerabilities
      .filter((v) => v && typeof v === "object" && typeof v.id === "string")
      .map((v) => {
        const entry = {
          id: scrubText(v.id),
          ...(typeof v["bom-ref"] === "string" && !containsPiiOrLocalPath(v["bom-ref"])
            ? { "bom-ref": scrubText(v["bom-ref"]) }
            : {}),
        };
        if (v.source && typeof v.source === "object") {
          const safeSrcUrl = v.source.url ? scrubExternalReferences([{ url: v.source.url }])[0]?.url : undefined;
          entry.source = {
            ...(typeof v.source.name === "string" ? { name: scrubText(v.source.name) } : {}),
            ...(safeSrcUrl ? { url: safeSrcUrl } : {}),
          };
        }
        if (Array.isArray(v.ratings)) entry.ratings = v.ratings;
        if (v.analysis && typeof v.analysis === "object") {
          entry.analysis = {
            ...(typeof v.analysis.state === "string" ? { state: v.analysis.state } : {}),
            ...(typeof v.analysis.justification === "string" ? { justification: v.analysis.justification } : {}),
            ...(Array.isArray(v.analysis.response) ? { response: v.analysis.response } : {}),
            ...(typeof v.analysis.detail === "string" ? { detail: scrubText(v.analysis.detail) } : {}),
          };
        }
        if (Array.isArray(v.affects)) {
          const cleanAffects = v.affects
            .filter((a) => a && typeof a === "object" && typeof a.ref === "string" && !containsPiiOrLocalPath(a.ref))
            .map((a) => ({ ref: scrubText(a.ref) }));
          if (cleanAffects.length) entry.affects = cleanAffects;
        }
        return entry;
      });
  }

  if (preserveSig && preserveSig.algorithm && preserveSig.value) {
    cleanDoc.signature = preserveSig;
  }

  return cleanDoc;
}

export function buildCycloneDxDocument({
  sourceFormat,
  appName = "application",
  appVersion = "",
  components = [],
  timestamp = "",
}) {
  const safeName = sanitizeAppName(appName);
  const seed = `${safeName}:${appVersion}:${sourceFormat}:${components.length}:${components.map((c) => c.purl || c.name).join(",")}`;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: makeDeterministicUuid(seed),
    version: 1,
    metadata: {
      timestamp: resolveTimestamp(timestamp),
      tools: {
        components: [
          {
            type: "application",
            name: "cra-attest-action",
            version: "0.1.0",
          },
        ],
      },
      component: {
        type: "application",
        "bom-ref": `app-${safeName}`,
        name: safeName,
        ...(appVersion ? { version: appVersion } : {}),
      },
      properties: [
        { name: "cra:source_format", value: sourceFormat },
        { name: "cra:pii_scrubbed", value: "true" },
        { name: "cra:retention_requirement_years", value: "10" },
        { name: "cra:regulation", value: "Regulation (EU) 2024/2847" },
      ],
    },
    components,
  };
}

export function parseInputToCycloneDx(
  text,
  { format = "auto", filename = "", appName = "application", maxBytes = MAX_INPUT_BYTES, timestamp = "" } = {}
) {
  assertInputSize(text, maxBytes);
  if (!SUPPORTED_FORMATS.has(format)) {
    throw new Error(`Unsupported format '${format}'.`);
  }
  const detected = format === "auto" ? detectFormat(filename, text) : format;
  let sbom;
  if (detected === "package-lock") sbom = parsePackageLock(text, appName, { timestamp });
  else if (detected === "requirements") sbom = parseRequirementsTxt(text, appName, { timestamp });
  else if (detected === "go-mod") sbom = parseGoMod(text, appName, { timestamp });
  else if (detected === "cargo-lock") sbom = parseCargoLock(text, appName, { timestamp });
  else if (detected === "cyclonedx") sbom = scrubCycloneDxDocument(JSON.parse(text), appName, { timestamp });
  else throw new Error(`Unsupported detected format '${detected}'.`);
  return { format: detected, sbom };
}
