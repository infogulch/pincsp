// Content-Security-Policy validation, canonical parsing, semantic comparison,
// worker-src detection, and allowed-hash extraction.

const HASH_TOKEN_RE = /^'(sha256|sha384|sha512)-([A-Za-z0-9+/=_-]+)'$/i;
const NONCE_TOKEN_RE = /^'nonce-([^']+)'$/i;
const QUOTED_KEYWORD_RE = /^'[a-z-]+'$/i;
const SCHEME_SOURCE_RE = /^[a-z][a-z0-9+.-]*:$/i;
const DIRECTIVE_NAME_RE = /^[a-z0-9-]+$/i;

// Directives whose unquoted tokens are host/URL sources (scheme + host case-insensitive)
const SOURCE_LIST_DIRECTIVES = new Set([
  "default-src",
  "script-src",
  "script-src-elem",
  "script-src-attr",
  "style-src",
  "style-src-elem",
  "style-src-attr",
  "img-src",
  "connect-src",
  "font-src",
  "object-src",
  "media-src",
  "frame-src",
  "child-src",
  "worker-src",
  "manifest-src",
  "prefetch-src",
  "fenced-frame-src",
  "base-uri",
  "form-action",
  "frame-ancestors",
  "navigate-to",
]);

/**
 * Normalize base64url (- and _, optional stripped "=" padding) digests to standard
 * padded base64 (+ and /) for comparison. CSP3 §2.2 permits both encodings.
 */
export function normalizeBase64Digest(digest) {
  let normalized = String(digest || "")
    .replace(/-/g, "+")
    .replace(/_/g, "/");
  if (!normalized.includes("=")) {
    const rem = normalized.length % 4;
    if (rem === 2) normalized += "==";
    else if (rem === 3) normalized += "=";
  }
  return normalized;
}

function hasControlChars(str) {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if ((code < 0x20 && code !== 0x09) || code === 0x7f) return true;
  }
  return false;
}

export function validateCsp(rawPolicy) {
  if (typeof rawPolicy !== "string") {
    return { ok: false, error: "Policy must be a string." };
  }
  const trimmed = rawPolicy.trim();
  if (!trimmed) {
    return { ok: false, error: "Policy cannot be empty." };
  }
  if (hasControlChars(trimmed)) {
    return { ok: false, error: "Policy cannot contain newlines or control characters." };
  }
  if (/[^\x20-\x7e\t]/.test(trimmed)) {
    return { ok: false, error: "Policy must contain only printable ASCII characters." };
  }
  if (trimmed.includes(",")) {
    return {
      ok: false,
      error: 'Policy cannot contain "," (write a single consolidated CSP policy separated by ";").',
    };
  }
  const parsed = parseCspPolicy(trimmed);
  if (parsed.directives.size === 0) {
    return { ok: false, error: "Policy must contain at least one valid CSP directive." };
  }
  if (parsed.duplicateDirectives.length > 0) {
    const dup = parsed.duplicateDirectives[0];
    return {
      ok: false,
      error: `Duplicate directive "${dup}" (browsers ignore subsequent duplicates). Combine or remove the duplicate.`,
    };
  }
  for (const name of parsed.directives.keys()) {
    if (!DIRECTIVE_NAME_RE.test(name)) {
      return { ok: false, error: `Invalid CSP directive name "${name}".` };
    }
  }
  return { ok: true, value: trimmed };
}

function normalizeCspToken(token, directiveName = "") {
  const hashMatch = HASH_TOKEN_RE.exec(token);
  if (hashMatch) {
    return `'${hashMatch[1].toLowerCase()}-${normalizeBase64Digest(hashMatch[2])}'`;
  }
  const nonceMatch = NONCE_TOKEN_RE.exec(token);
  if (nonceMatch) {
    return `'nonce-${nonceMatch[1]}'`;
  }
  if (QUOTED_KEYWORD_RE.test(token) || SCHEME_SOURCE_RE.test(token)) {
    return token.toLowerCase();
  }
  // Only lowercase scheme + host on source-list directives; preserve case on trusted-types, report-to, etc.
  if (SOURCE_LIST_DIRECTIVES.has(directiveName)) {
    const urlLike = /^([a-z][a-z0-9+.-]*:\/\/)?([^/]+)(\/.*)?$/i.exec(token);
    if (urlLike) {
      return `${urlLike[1] ? urlLike[1].toLowerCase() : ""}${urlLike[2].toLowerCase()}${urlLike[3] || ""}`;
    }
  }
  return token;
}

function splitHeaderPolicies(headerValue) {
  if (typeof headerValue !== "string") return [];
  return headerValue
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
}

// Per CSP3 §2.2.1, duplicate directive names after the first occurrence are ignored by browsers.
function parseCspPolicy(policyStr) {
  const directives = new Map();
  const duplicateDirectives = [];

  if (typeof policyStr !== "string") {
    return { directives, duplicateDirectives };
  }

  for (const rawPart of policyStr.split(";")) {
    const part = rawPart.trim();
    if (!part) continue;
    const tokens = part.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1).map((t) => normalizeCspToken(t, name));

    if (directives.has(name)) {
      duplicateDirectives.push(name);
      continue;
    }
    directives.set(name, new Set(values));
  }

  return { directives, duplicateDirectives };
}

function setsEqual(a, b) {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

export function compareServerCsp(serverHeaderValues, extensionPolicy) {
  const serverPolicies = (Array.isArray(serverHeaderValues) ? serverHeaderValues : []).flatMap(
    splitHeaderPolicies,
  );
  const extPolicies = splitHeaderPolicies(extensionPolicy);

  if (serverPolicies.length === 0) {
    return {
      status: "missing",
      exact: false,
      reason: "Server sent no Content-Security-Policy header.",
      diff: null,
    };
  }

  if (serverPolicies.length !== extPolicies.length) {
    return {
      status: "mismatch",
      exact: false,
      reason:
        serverPolicies.length > 1
          ? `Server sent ${serverPolicies.length} Content-Security-Policy headers; extension replaced them.`
          : "Server CSP policy count differs from extension policy.",
      diff: null,
    };
  }

  if (serverPolicies.every((sp, i) => sp === extPolicies[i])) {
    return {
      status: "match",
      exact: true,
      reason: "Server CSP matches extension policy exactly.",
      diff: null,
    };
  }

  const missingDirectives = [];
  const extraDirectives = [];
  const changedDirectives = [];
  let hasServerDuplicates = false;

  for (let i = 0; i < extPolicies.length; i++) {
    const extParsed = parseCspPolicy(extPolicies[i]);
    const srvParsed = parseCspPolicy(serverPolicies[i]);
    if (srvParsed.duplicateDirectives.length > 0) hasServerDuplicates = true;

    for (const [dir, extSet] of extParsed.directives.entries()) {
      if (!srvParsed.directives.has(dir)) {
        missingDirectives.push(dir);
      } else if (!setsEqual(extSet, srvParsed.directives.get(dir))) {
        changedDirectives.push(dir);
      }
    }
    for (const dir of srvParsed.directives.keys()) {
      if (!extParsed.directives.has(dir)) extraDirectives.push(dir);
    }
  }

  if (
    !hasServerDuplicates &&
    !missingDirectives.length &&
    !extraDirectives.length &&
    !changedDirectives.length
  ) {
    return {
      status: "match",
      exact: false,
      reason: "Server CSP is semantically equivalent to extension policy.",
      diff: null,
    };
  }

  const parts = [];
  if (hasServerDuplicates) parts.push("server sent duplicate directives");
  if (missingDirectives.length) parts.push(`missing: ${missingDirectives.join(", ")}`);
  if (extraDirectives.length) parts.push(`extra: ${extraDirectives.join(", ")}`);
  if (changedDirectives.length) parts.push(`changed: ${changedDirectives.join(", ")}`);

  return {
    status: "mismatch",
    exact: false,
    reason: `Server CSP differs (${parts.join("; ")}).`,
    diff: { missingDirectives, extraDirectives, changedDirectives },
  };
}

// Per CSP3 fallback chain: worker-src -> child-src -> script-src -> default-src.
export function checkWorkerRestriction(policyStr) {
  const { directives } = parseCspPolicy(policyStr);
  for (const dir of ["worker-src", "child-src", "script-src", "default-src"]) {
    if (directives.has(dir)) {
      const tokens = directives.get(dir);
      return { restricted: tokens.size === 1 && tokens.has("'none'") };
    }
  }
  return { restricted: false };
}

export function extractAllowedHashes(policyStr) {
  const { directives } = parseCspPolicy(policyStr);

  function resolve(chain) {
    for (const dir of chain) {
      if (!directives.has(dir)) continue;
      const tokens = [...directives.get(dir)];
      const hashes = [];
      let hasNonce = false;
      for (const tok of tokens) {
        const hm = HASH_TOKEN_RE.exec(tok);
        if (hm) {
          const algo = hm[1].toLowerCase();
          hashes.push({ algorithm: algo, token: `'${algo}-${normalizeBase64Digest(hm[2])}'` });
        } else if (NONCE_TOKEN_RE.test(tok)) {
          hasNonce = true;
        }
      }
      // Per CSP3, 'unsafe-inline' is ignored when any hash, nonce, or 'strict-dynamic' is present
      const bypass = hashes.length > 0 || hasNonce || tokens.includes("'strict-dynamic'");
      return {
        directive: dir,
        hashes,
        allowsUnsafeInline: tokens.includes("'unsafe-inline'") && !bypass,
      };
    }
    return { directive: null, hashes: [], allowsUnsafeInline: true };
  }

  return {
    script: resolve(["script-src-elem", "script-src", "default-src"]),
    style: resolve(["style-src-elem", "style-src", "default-src"]),
  };
}
