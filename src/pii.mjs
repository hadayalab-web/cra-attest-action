// Deterministic PII scrubbing helpers (no external dependencies).

const EMAIL_RE = /[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}/g;
const WIN_PATH_RE = /\b[A-Za-z]:[\\/][^\s"'<>|]+/g;
const UNC_PATH_RE = /\\\\[A-Za-z0-9._-]+\\[^\s"'<>|]+/g;
const MNT_PATH_RE = /\/mnt\/[a-zA-Z]\/Users\/[^\s"'<>|]+/gi;
const UNIX_PATH_RE = /(?:file:\/\/)?\/(?:Users|home|root|var|tmp|opt|mnt|srv|private)\/[^\s"'<>|]+/gi;
const TILDE_PATH_RE = /~\/[^\s"'<>|]+/g;
const FILE_URI_RE = /file:\/\/[^\s"'<>|]+/gi;
const URL_CREDS_RE = /(https?:\/\/)[^/\s:@]+(?::[^/\s@]*)?@/gi;
const LOCAL_PATH_VALUE_RE = /(?:^\/(?:Users|home|root|var|tmp|opt|mnt|srv|private)\/|^[A-Za-z]:[\\/]|^\\\\[A-Za-z0-9._-]+\\|^~\/|^file:\/\/|^\.\.?\/)/i;
const SENSITIVE_KEY_RE = /(?:email|author|committer|username|home|hostname|cwd|local[_-]?path|secret|token|password|private[_-]?key)/i;

function trimHyphens(value) {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 45) start += 1;
  while (end > start && value.charCodeAt(end - 1) === 45) end -= 1;
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

export function containsPiiOrLocalPath(value) {
  if (typeof value !== "string" || !value) return false;
  if (value.includes("@")) {
    EMAIL_RE.lastIndex = 0;
    if (EMAIL_RE.test(value)) return true;
    URL_CREDS_RE.lastIndex = 0;
    if (URL_CREDS_RE.test(value)) return true;
  }
  if (value.includes(":") || value.includes("\\")) {
    WIN_PATH_RE.lastIndex = 0;
    if (WIN_PATH_RE.test(value)) return true;
    UNC_PATH_RE.lastIndex = 0;
    if (UNC_PATH_RE.test(value)) return true;
    FILE_URI_RE.lastIndex = 0;
    if (FILE_URI_RE.test(value)) return true;
  }
  if (value.includes("/")) {
    MNT_PATH_RE.lastIndex = 0;
    if (MNT_PATH_RE.test(value)) return true;
    UNIX_PATH_RE.lastIndex = 0;
    if (UNIX_PATH_RE.test(value)) return true;
    if (value.includes("~/")) {
      TILDE_PATH_RE.lastIndex = 0;
      if (TILDE_PATH_RE.test(value)) return true;
    }
  }
  return LOCAL_PATH_VALUE_RE.test(value.trim());
}

export function scrubText(value) {
  if (typeof value !== "string" || !value) return "";
  let out = value;
  if (out.includes("@")) {
    out = out.replace(URL_CREDS_RE, "$1");
  }
  if (out.includes("file://") || out.includes("FILE://")) {
    out = out.replace(FILE_URI_RE, "[scrubbed-local-uri]");
  }
  if (out.includes("\\")) {
    out = out.replace(UNC_PATH_RE, "[scrubbed-local-path]");
  }
  if (out.includes(":") || out.includes("\\")) {
    out = out.replace(WIN_PATH_RE, "[scrubbed-local-path]");
  }
  if (out.includes("/")) {
    out = out.replace(MNT_PATH_RE, "[scrubbed-local-path]");
    out = out.replace(UNIX_PATH_RE, "[scrubbed-local-path]");
    if (out.includes("~/")) {
      out = out.replace(TILDE_PATH_RE, "[scrubbed-local-path]");
    }
  }
  if (out.includes("@")) {
    out = out.replace(EMAIL_RE, "[scrubbed-email]");
  }
  return out;
}

export function sanitizeAppName(rawName, fallback = "application") {
  if (typeof rawName !== "string" || !rawName.trim()) return fallback;
  let cleaned = rawName.trim();
  cleaned = cleaned.replace(/^file:\/\//i, "");
  const parts = cleaned.split(/[\\/]/).filter(Boolean);
  cleaned = parts.length > 0 ? parts[parts.length - 1] : cleaned;
  if (cleaned.includes("@")) {
    cleaned = cleaned.replace(EMAIL_RE, "").trim();
  }
  cleaned = cleaned.replace(/\.(?:json|txt|lock|mod|cdx)$/i, "");
  cleaned = trimHyphens(cleaned.replace(/[^a-zA-Z0-9._@-]+/g, "-"));
  if (!cleaned || /^[A-Za-z]:$/.test(cleaned)) return fallback;
  return cleaned.slice(0, 80);
}

export function sanitizePurl(rawPurl) {
  if (typeof rawPurl !== "string") return null;
  let cleaned = rawPurl.trim();
  if (!cleaned.startsWith("pkg:")) return null;
  const qIdx = cleaned.indexOf("?");
  if (qIdx !== -1) cleaned = cleaned.slice(0, qIdx);
  const hIdx = cleaned.indexOf("#");
  if (hIdx !== -1) cleaned = cleaned.slice(0, hIdx);
  if (!cleaned.startsWith("pkg:")) return null;

  // Split @version cleanly so prerelease/dev versions (e.g. @5.0.0-alpha.beta, @1.0.0.dev0) never trigger EMAIL_RE
  const lastAt = cleaned.lastIndexOf("@");
  const namePart = lastAt > 4 ? cleaned.slice(0, lastAt) : cleaned;
  const versionPart = lastAt > 4 ? cleaned.slice(lastAt + 1) : "";

  if (containsPiiOrLocalPath(namePart)) return null;
  // Reject raw colons inside pkg name/namespace (e.g. pkg:npm/user:pass@1.0.0)
  if (namePart.slice(4).includes(":")) return null;
  // Reject email-like bare pkg coordinates (incl. digit-leading domains like 163.com, 3m.com) while preserving semver/v-prefixed prereleases
  const looksLikeSemverOrVtag = /^v?\d+(?:\.\d+|-)/i.test(versionPart);
  const looksLikeEmailDomain = /^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,24}$/.test(versionPart);
  if (versionPart && !looksLikeSemverOrVtag && looksLikeEmailDomain) {
    return null;
  }
  if (versionPart && (versionPart.includes("/") || versionPart.includes("\\") || versionPart.includes(":"))) {
    return null;
  }
  return cleaned;
}

export function sanitizePublicUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return null;
  const trimmed = rawUrl.trim();
  if (/^file:/i.test(trimmed) || LOCAL_PATH_VALUE_RE.test(trimmed)) return null;
  const beforeSuffix = trimmed.split("?")[0].split("#")[0];
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    const host = parsed.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host.endsWith(".local")) return null;
    if (parsed.pathname === "/" && !beforeSuffix.endsWith("/")) {
      return parsed.origin;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function extractSafeSupplierFromUrl(rawUrl) {
  const safe = sanitizePublicUrl(rawUrl);
  if (!safe) return null;
  try {
    const host = new URL(safe).hostname.toLowerCase();
    const knownRegistries = {
      "registry.npmjs.org": "npm registry (registry.npmjs.org)",
      "pypi.org": "PyPI (pypi.org)",
      "files.pythonhosted.org": "PyPI (files.pythonhosted.org)",
      "registry.crates.io": "crates.io",
      "proxy.golang.org": "Go Module Proxy (proxy.golang.org)",
      "github.com": "github.com",
    };
    if (Object.prototype.hasOwnProperty.call(knownRegistries, host)) {
      return { name: knownRegistries[host], url: [`https://${host}`] };
    }
    return { name: host, url: [`https://${host}`] };
  } catch {
    return null;
  }
}

export function scrubProperties(properties) {
  if (!Array.isArray(properties)) return [];
  const out = [];
  for (const prop of properties) {
    if (!prop || typeof prop !== "object") continue;
    const name = typeof prop.name === "string" ? prop.name : "";
    const value = typeof prop.value === "string" ? prop.value : String(prop.value ?? "");
    if (!name) continue;
    // Unconditionally drop sensitive metadata keys regardless of value shape
    if (SENSITIVE_KEY_RE.test(name)) continue;
    if (containsPiiOrLocalPath(value)) continue;
    out.push({ name: scrubText(name), value: scrubText(value) });
  }
  return out;
}

export function scrubExternalReferences(refs) {
  if (!Array.isArray(refs)) return [];
  const out = [];
  for (const ref of refs) {
    if (!ref || typeof ref !== "object") continue;
    const safeUrl = sanitizePublicUrl(ref.url);
    if (!safeUrl) continue;
    const clean = { type: typeof ref.type === "string" ? ref.type : "other", url: safeUrl };
    if (typeof ref.comment === "string" && !containsPiiOrLocalPath(ref.comment)) {
      clean.comment = ref.comment;
    }
    out.push(clean);
  }
  return out;
}

export function scrubSupplier(supplier) {
  if (!supplier || typeof supplier !== "object") return null;
  const name = typeof supplier.name === "string" ? supplier.name.trim() : "";
  if (!name || containsPiiOrLocalPath(name)) return null;
  const cleaned = { name };
  if (Array.isArray(supplier.url)) {
    const urls = supplier.url.map((u) => sanitizePublicUrl(u)).filter(Boolean);
    if (urls.length > 0) cleaned.url = urls;
  }
  return cleaned;
}
