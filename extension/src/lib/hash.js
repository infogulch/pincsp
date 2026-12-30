// CSP hash calculation (SHA-256 / SHA-384 / SHA-512) and resource-vs-policy matching.

import { extractAllowedHashes, normalizeBase64Digest } from "./csp.js";

const WEBCRYPTO_ALGO = {
  sha256: "SHA-256",
  sha384: "SHA-384",
  sha512: "SHA-512",
};

const BARE_HASH_RE = /^(sha256|sha384|sha512)-([A-Za-z0-9+/=_-]+)$/i;

function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < arr.length; i += 0x8000) {
    binary += String.fromCharCode(...arr.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export async function computeHash(input, algorithm = "sha256") {
  const algoKey = String(algorithm || "sha256").toLowerCase();
  const subtleName = WEBCRYPTO_ALGO[algoKey];
  if (!subtleName) throw new Error(`Unsupported hash algorithm: ${algorithm}`);
  const data =
    typeof input === "string"
      ? new TextEncoder().encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);
  const digest = await crypto.subtle.digest(subtleName, data);
  return `${algoKey}-${bytesToBase64(digest)}`;
}

export function toCspHashToken(hash) {
  if (!hash) return "";
  const trimmed = hash.startsWith("'") && hash.endsWith("'") ? hash.slice(1, -1) : hash;
  const m = BARE_HASH_RE.exec(trimmed);
  if (!m) return hash.startsWith("'") ? hash : `'${hash}'`;
  return `'${m[1].toLowerCase()}-${normalizeBase64Digest(m[2])}'`;
}

export function parseIntegrityAttribute(integrity) {
  if (typeof integrity !== "string" || !integrity.trim()) return [];
  return integrity
    .trim()
    .split(/\s+/)
    .map((tok) => {
      const m = BARE_HASH_RE.exec(tok);
      return m ? `${m[1].toLowerCase()}-${normalizeBase64Digest(m[2])}` : null;
    })
    .filter(Boolean);
}

export function algorithmsForPolicy(policyStr) {
  const allowed = extractAllowedHashes(policyStr);
  const algos = new Set(["sha256"]);
  for (const h of [...allowed.script.hashes, ...allowed.style.hashes]) {
    if (WEBCRYPTO_ALGO[h.algorithm]) algos.add(h.algorithm);
  }
  return [...algos];
}

function collectResourceTokens(res) {
  return [...new Set([res.sha256, ...(res.hashes || [])].filter(Boolean).map(toCspHashToken))];
}

function matchInlineResource(
  res,
  computedTokens,
  allowedSet,
  matchedSet,
  allowsUnsafeInline,
  kindLabel,
) {
  const matchedToken = computedTokens.find((t) => allowedSet.has(t)) || null;
  if (matchedToken) matchedSet.add(matchedToken);
  return {
    ...res,
    cspToken: matchedToken || computedTokens[0] || null,
    status: matchedToken ? "match" : allowsUnsafeInline ? "allowed-unpinned" : "mismatch",
    note: matchedToken
      ? `Matches allowed ${kindLabel} hash`
      : allowsUnsafeInline
        ? "Allowed via 'unsafe-inline' (not hash-pinned)"
        : "Hash not in policy",
  };
}

export function matchResourcesAgainstPolicy(resources, policyStr) {
  const allowed = extractAllowedHashes(policyStr);
  const allowedScriptTokens = new Set(allowed.script.hashes.map((h) => h.token));
  const allowedStyleTokens = new Set(allowed.style.hashes.map((h) => h.token));
  const matchedScriptTokens = new Set();
  const matchedStyleTokens = new Set();

  const scripts = [];
  const styles = [];

  for (const res of resources || []) {
    const computedTokens = collectResourceTokens(res);

    if (res.kind === "inline-script") {
      scripts.push(
        matchInlineResource(
          res,
          computedTokens,
          allowedScriptTokens,
          matchedScriptTokens,
          allowed.script.allowsUnsafeInline,
          "script",
        ),
      );
    } else if (res.kind === "external-script") {
      const integrityTokens = parseIntegrityAttribute(res.integrity).map(toCspHashToken);
      const matchedComputedToken = computedTokens.find((t) => allowedScriptTokens.has(t)) || null;
      const matchingSriAndContent = integrityTokens.find(
        (t) => computedTokens.includes(t) && allowedScriptTokens.has(t),
      );
      const sriMatchesContent = integrityTokens.some((t) => computedTokens.includes(t));
      const sriInPolicy = integrityTokens.find((t) => allowedScriptTokens.has(t)) || null;

      if (matchedComputedToken) matchedScriptTokens.add(matchedComputedToken);
      for (const t of integrityTokens) {
        if (allowedScriptTokens.has(t)) matchedScriptTokens.add(t);
      }

      let status;
      let note;
      if (res.fetchError && computedTokens.length === 0) {
        status = sriInPolicy ? "sri-only" : "unknown";
        note = sriInPolicy
          ? `Could not fetch script bytes (${res.fetchError}), but integrity attribute matches policy`
          : `Could not fetch script bytes (${res.fetchError})`;
      } else if (matchingSriAndContent) {
        status = "match";
        note = "Script hash and SRI integrity attribute match policy";
      } else if (matchedComputedToken && !res.integrity) {
        status = "missing-sri";
        note =
          'Hash is in policy, but <script> is missing an SRI integrity="..." attribute (required by Chrome for external script hash pinning)';
      } else if (matchedComputedToken && !sriMatchesContent) {
        status = "sri-mismatch";
        note =
          "Script hash is in policy, but the <script> integrity attribute does not match the fetched bytes";
      } else if (matchedComputedToken && sriMatchesContent && !sriInPolicy) {
        status = "sri-mismatch";
        note =
          "Fetched bytes match a policy hash, but the <script> integrity attribute uses a different algorithm not listed in the policy";
      } else {
        status = "mismatch";
        note = res.integrity
          ? "Script hash not in policy"
          : "Script hash not in policy (and missing SRI integrity attribute)";
      }

      scripts.push({
        ...res,
        cspToken: matchingSriAndContent || matchedComputedToken || computedTokens[0] || null,
        status,
        note,
      });
    } else if (res.kind === "inline-style") {
      styles.push(
        matchInlineResource(
          res,
          computedTokens,
          allowedStyleTokens,
          matchedStyleTokens,
          allowed.style.allowsUnsafeInline,
          "style",
        ),
      );
    }
  }

  return {
    allowed,
    scripts,
    styles,
    unusedScriptHashes: [...allowedScriptTokens].filter((t) => !matchedScriptTokens.has(t)),
    unusedStyleHashes: [...allowedStyleTokens].filter((t) => !matchedStyleTokens.has(t)),
  };
}
