// URL match pattern parsing, validation, normalization, DNR regexFilter generation,
// and precedence-aware URL matching.
//
// Supported syntax: http(s)://<host>[:<port>][<path>]
// - <host> is an exact hostname (IDNs normalized to Punycode), IPv4, canonicalized IPv6,
//   or "*.<domain.tld>" wildcard (bare "*", TLD wildcards, and "<all_urls>" are rejected).
// - <path> defaults to "/*" if omitted. Exact paths without "?" or trailing "*" also match
//   optional "?query" strings so query parameters cannot bypass an exact-path policy.

const MAX_PATTERN_LENGTH = 512;
const MAX_PATH_WILDCARDS = 8;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function parseHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  return u.protocol === "http:" || u.protocol === "https:" ? u : null;
}

function canonicalizeHost(scheme, rawHost) {
  // Delegate hostname validation, RFC 5952 IPv6 canonicalization, and IDN Punycode
  // conversion to the standard URL parser so behavior matches Chrome's GURL.
  let u;
  try {
    u = new URL(`${scheme}://${rawHost}/`);
  } catch {
    return null;
  }
  if (
    !u.hostname ||
    u.username ||
    u.password ||
    u.port ||
    u.pathname !== "/" ||
    u.search ||
    u.hash
  ) {
    return null;
  }
  const host = u.hostname.toLowerCase();
  if (!IPV4_RE.test(host) && !host.startsWith("[")) {
    if (!host.split(".").every((label) => DNS_LABEL_RE.test(label))) {
      return null;
    }
  }
  return host;
}

export function normalizeUrlForMatching(rawUrl) {
  const u = parseHttpUrl(rawUrl);
  if (!u) return null;
  const scheme = u.protocol.slice(0, -1);
  const host = u.hostname.toLowerCase();
  const hostPort = u.port ? `${host}:${u.port}` : host;
  return `${scheme}://${hostPort}${u.pathname}${u.search}`;
}

export function extractExactOrigin(rawUrl) {
  return parseHttpUrl(rawUrl)?.origin ?? null;
}

export function parseUrlPattern(rawInput) {
  if (typeof rawInput !== "string") {
    return { ok: false, error: "URL pattern must be a string." };
  }
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { ok: false, error: "URL pattern cannot be empty." };
  }
  if (trimmed.length > MAX_PATTERN_LENGTH) {
    return {
      ok: false,
      error: `URL pattern is too long (maximum ${MAX_PATTERN_LENGTH} characters).`,
    };
  }
  if (trimmed === "<all_urls>") {
    return {
      ok: false,
      error: "<all_urls> is not allowed. Specify a specific host or subdomain pattern.",
    };
  }
  if (/\s/.test(trimmed)) {
    return { ok: false, error: "URL pattern cannot contain whitespace." };
  }
  if (trimmed.includes("#")) {
    return { ok: false, error: "URL pattern cannot include a #fragment." };
  }
  if (trimmed.includes("\\")) {
    return { ok: false, error: 'URL pattern cannot contain backslashes ("\\").' };
  }

  const schemeMatch = /^([a-zA-Z*][a-zA-Z0-9+.-]*):\/\/(.*)$/.exec(trimmed);
  if (!schemeMatch) {
    return { ok: false, error: 'URL pattern must start with "https://" or "http://".' };
  }

  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return { ok: false, error: 'Only "https://" and "http://" schemes are supported.' };
  }

  const remainder = schemeMatch[2];
  if (!remainder) {
    return { ok: false, error: "URL pattern must include a hostname." };
  }

  const splitIdx = remainder.search(/[/?]/);
  const rawAuthority = splitIdx === -1 ? remainder : remainder.slice(0, splitIdx);
  const rawPath =
    splitIdx === -1
      ? "/*"
      : remainder[splitIdx] === "?"
        ? `/${remainder.slice(splitIdx)}`
        : remainder.slice(splitIdx);

  if (!rawAuthority) {
    return { ok: false, error: "URL pattern must include a hostname." };
  }
  if (rawAuthority.includes("@")) {
    return { ok: false, error: "URL pattern cannot include userinfo (@)." };
  }

  let rawHost;
  let port = null;
  if (rawAuthority.startsWith("[")) {
    const closeBracket = rawAuthority.indexOf("]");
    if (closeBracket === -1) {
      return { ok: false, error: "Invalid IPv6 address in URL pattern." };
    }
    rawHost = rawAuthority.slice(0, closeBracket + 1);
    const afterBracket = rawAuthority.slice(closeBracket + 1);
    if (afterBracket) {
      if (!afterBracket.startsWith(":")) {
        return { ok: false, error: "Invalid characters after IPv6 address." };
      }
      port = afterBracket.slice(1);
    }
  } else {
    const colonIdx = rawAuthority.lastIndexOf(":");
    if (colonIdx !== -1) {
      rawHost = rawAuthority.slice(0, colonIdx);
      port = rawAuthority.slice(colonIdx + 1);
    } else {
      rawHost = rawAuthority;
    }
  }

  if (port !== null) {
    if (!/^\d{1,5}$/.test(port)) {
      return { ok: false, error: "Port must be a number between 1 and 65535." };
    }
    const portNum = Number(port);
    if (portNum < 1 || portNum > 65535) {
      return { ok: false, error: "Port must be between 1 and 65535." };
    }
    // Normalize away default ports so matching aligns with browser URL normalization
    port =
      (scheme === "http" && portNum === 80) || (scheme === "https" && portNum === 443)
        ? null
        : String(portNum);
  }

  const lowerHost = rawHost.toLowerCase();
  if (lowerHost === "*" || lowerHost === "*.") {
    return {
      ok: false,
      error:
        "Bare wildcard host (*) is not allowed. Specify a domain like https://*.example.com/*.",
    };
  }

  let isWildcardHost = false;
  let hostBase;
  let host;

  if (lowerHost.startsWith("*.")) {
    isWildcardHost = true;
    const rawBase = rawHost.slice(2);
    if (!rawBase || rawBase.includes("*")) {
      return {
        ok: false,
        error: 'Wildcard "*" is only allowed as a single leading subdomain label (*.example.com).',
      };
    }
    const canonicalBase = canonicalizeHost(scheme, rawBase);
    if (!canonicalBase) {
      return { ok: false, error: `Invalid hostname "${rawBase}".` };
    }
    if (IPV4_RE.test(canonicalBase) || canonicalBase.startsWith("[")) {
      return { ok: false, error: "Wildcard subdomains cannot be used with IP addresses." };
    }
    if (!canonicalBase.includes(".")) {
      return {
        ok: false,
        error: `Wildcard domain "*.${canonicalBase}" is too broad. Specify at least a domain and TLD (e.g. *.example.com).`,
      };
    }
    hostBase = canonicalBase;
    host = `*.${canonicalBase}`;
  } else {
    if (lowerHost.includes("*")) {
      return {
        ok: false,
        error: 'Wildcard "*" is only allowed as a single leading subdomain label (*.example.com).',
      };
    }
    const canonical = canonicalizeHost(scheme, rawHost);
    if (!canonical) {
      return { ok: false, error: `Invalid hostname "${rawHost}".` };
    }
    hostBase = canonical;
    host = canonical;
  }

  // Collapse repeated wildcards (e.g. "/**" -> "/*") and cap wildcard count for RE2/RegExp safety
  const path = (rawPath.startsWith("/") ? rawPath : `/${rawPath}`).replace(/\*+/g, "*");
  if ((path.match(/\*/g) || []).length > MAX_PATH_WILDCARDS) {
    return {
      ok: false,
      error: `URL pattern path contains too many "*" wildcards (maximum ${MAX_PATH_WILDCARDS}).`,
    };
  }

  const hostPort = port ? `${host}:${port}` : host;
  const normalizedPattern = `${scheme}://${hostPort}${path}`;

  // Chrome host permissions (chrome.permissions.request) do not allow ports and are host-wide.
  const permissionOrigin = `${scheme}://${host}/*`;
  const exactOrigin = isWildcardHost ? null : `${scheme}://${hostPort}`;

  // Build RE2-compatible regexFilter; exact paths without "?" or trailing "*" match optional "?query".
  const hostRegex = isWildcardHost
    ? `(?:[^/:?#@]+\\.)?${escapeRegex(hostBase)}`
    : escapeRegex(host);
  const portRegex = port ? `:${escapeRegex(port)}` : "";
  const pathRegex = path.split("*").map(escapeRegex).join(".*");
  const querySuffix = !path.endsWith("*") && !path.includes("?") ? "(?:\\?.*)?" : "";
  const regexFilter = `^${scheme}://${hostRegex}${portRegex}${pathRegex}${querySuffix}$`;

  // Host specificity strictly dominates path specificity (fits well inside 32-bit signed int).
  const hostScore = isWildcardHost
    ? Math.min(9000, hostBase.split(".").length * 100 + Math.min(99, hostBase.length))
    : 10000;
  const hasWildcardPath = path.includes("*");
  const pathScore =
    (port ? 500 : 0) + (hasWildcardPath ? 0 : 450) + Math.min(400, path.replace(/\*/g, "").length);
  const specificity = hostScore * 2000 + pathScore + 1;

  return {
    ok: true,
    pattern: normalizedPattern,
    scheme,
    host,
    hostBase,
    port,
    path,
    isWildcardHost,
    hasWildcardPath,
    permissionOrigin,
    exactOrigin,
    regexFilter,
    specificity,
  };
}

export function computePolicyPriority(parsedPattern, index = 0) {
  return parsedPattern.specificity * 100 + Math.max(1, 100 - Math.min(index, 99));
}

const regexCache = new Map();

function getCompiledRegex(regexFilter) {
  let re = regexCache.get(regexFilter);
  if (!re) {
    re = new RegExp(regexFilter);
    if (regexCache.size > 256) regexCache.clear();
    regexCache.set(regexFilter, re);
  }
  return re;
}

export function matchesUrlPattern(patternOrParsed, rawUrl) {
  const parsed =
    typeof patternOrParsed === "string" ? parseUrlPattern(patternOrParsed) : patternOrParsed;
  if (!parsed?.ok) return false;
  const normalized = normalizeUrlForMatching(rawUrl);
  return normalized ? getCompiledRegex(parsed.regexFilter).test(normalized) : false;
}

export function findMatchingPolicy(policies, rawUrl) {
  if (!Array.isArray(policies) || !rawUrl) return null;
  let best = null;
  for (let i = 0; i < policies.length; i++) {
    const policy = policies[i];
    if (!policy?.enabled) continue;
    const parsed = parseUrlPattern(policy.url_pattern);
    if (!parsed.ok || !matchesUrlPattern(parsed, rawUrl)) continue;
    const priority = computePolicyPriority(parsed, i);
    if (!best || priority > best.priority) {
      best = { policy, parsed, priority, index: i };
    }
  }
  return best;
}

export function originPermissionCovers(grantedOrigins, requiredPermissionOrigin) {
  if (!Array.isArray(grantedOrigins) || !requiredPermissionOrigin) return false;
  const req = parseUrlPattern(requiredPermissionOrigin);
  if (!req.ok) return false;

  for (const granted of grantedOrigins) {
    if (granted === requiredPermissionOrigin) return true;
    const g = parseUrlPattern(granted);
    if (!g.ok || g.scheme !== req.scheme) continue;
    if (
      g.isWildcardHost &&
      (req.hostBase === g.hostBase || req.hostBase.endsWith(`.${g.hostBase}`))
    ) {
      return true;
    }
  }
  return false;
}
