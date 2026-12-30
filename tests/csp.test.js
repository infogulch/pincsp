import assert from "node:assert/strict";
import test from "node:test";

import {
  checkWorkerRestriction,
  compareServerCsp,
  extractAllowedHashes,
  validateCsp,
} from "../extension/src/lib/csp.js";

test("validateCsp accepts valid policies and rejects header injection, commas, and duplicate directives", () => {
  const ok = validateCsp("default-src 'none'; script-src 'sha256-AbCdEf1234='; worker-src 'none'");
  assert.equal(ok.ok, true);

  assert.equal(validateCsp("").ok, false);
  assert.equal(validateCsp("   ").ok, false);
  assert.equal(validateCsp("default-src 'none'\r\nX-Injected: 1").ok, false);
  assert.equal(validateCsp("default-src 'none'\nscript-src *").ok, false);
  assert.equal(validateCsp("default-src 'none'\0").ok, false);
  assert.equal(validateCsp("default-src 'none'; bad_directive 'self'").ok, false);
  assert.equal(validateCsp(";;;").ok, false);
  // Reject comma-separated multi-policy values
  assert.equal(validateCsp("default-src 'none', script-src *").ok, false);
  // Reject duplicate directive names (which browsers silently ignore after the first)
  assert.equal(validateCsp("default-src 'none'; worker-src 'self'; worker-src 'none'").ok, false);
});

test("compareServerCsp handles exact, equivalent, base64url, case-sensitive tokens, missing, and multi-header cases", () => {
  const ext =
    "default-src 'none'; script-src 'sha256-Ab+Cd/EfGhIjKlMnOpQrStUvWxYz0123456789+/AbC='; worker-src 'none'";

  // Exact match
  const exact = compareServerCsp([ext], ext);
  assert.equal(exact.status, "match");
  assert.equal(exact.exact, true);

  // Semantically equivalent (directive order, spacing, directive/keyword casing, unpadded 43-char base64url digest)
  const equiv = compareServerCsp(
    [
      "Worker-Src 'NONE';  script-src 'SHA256-Ab-Cd_EfGhIjKlMnOpQrStUvWxYz0123456789-_AbC' ; default-src 'none';",
    ],
    ext,
  );
  assert.equal(equiv.status, "match");
  assert.equal(equiv.exact, false);

  // Case difference in base64 hash digest MUST be a mismatch
  const wrongHashCase = compareServerCsp(
    [
      "default-src 'none'; script-src 'sha256-ab+cd/efGhIjKlMnOpQrStUvWxYz0123456789+/AbC='; worker-src 'none'",
    ],
    ext,
  );
  assert.equal(wrongHashCase.status, "mismatch");
  assert.deepEqual(wrongHashCase.diff.changedDirectives, ["script-src"]);

  // Case sensitivity preserved for non-source directives like trusted-types and report-to
  const ttCaseDiff = compareServerCsp(
    ["default-src 'none'; trusted-types mypolicy"],
    "default-src 'none'; trusted-types MyPolicy",
  );
  assert.equal(ttCaseDiff.status, "mismatch");
  assert.deepEqual(ttCaseDiff.diff.changedDirectives, ["trusted-types"]);

  // Missing header
  const missing = compareServerCsp([], ext);
  assert.equal(missing.status, "missing");

  // Extra looser CSP header from server
  const multi = compareServerCsp([ext, "default-src *"], ext);
  assert.equal(multi.status, "mismatch");

  // Comma-separated second policy in single header
  const commaMulti = compareServerCsp([`${ext}, default-src *`], ext);
  assert.equal(commaMulti.status, "mismatch");

  // Missing directive on server
  const diffDir = compareServerCsp(
    ["default-src 'none'; script-src 'sha256-Ab+Cd/EfGhIjKlMnOpQrStUvWxYz0123456789+/AbC='"],
    ext,
  );
  assert.equal(diffDir.status, "mismatch");
  assert.deepEqual(diffDir.diff.missingDirectives, ["worker-src"]);
});

test("checkWorkerRestriction follows CSP3 fallback chain", () => {
  assert.equal(checkWorkerRestriction("default-src 'self'; worker-src 'none'").restricted, true);
  assert.equal(
    checkWorkerRestriction("default-src 'none'; script-src 'sha256-abc='").restricted,
    false,
  );
  assert.equal(checkWorkerRestriction("default-src 'none'").restricted, true);
  assert.equal(checkWorkerRestriction("default-src 'self'; child-src 'none'").restricted, true);
  assert.equal(checkWorkerRestriction("script-src 'self'").restricted, false);
});

test("extractAllowedHashes resolves fallback chains and disables unsafe-inline with nonces or strict-dynamic", () => {
  const res = extractAllowedHashes(
    "default-src 'none'; script-src 'sha256-AAA=' 'sha384-BBB='; style-src 'sha256-CCC='",
  );
  assert.equal(res.script.directive, "script-src");
  assert.deepEqual(
    res.script.hashes.map((h) => h.token),
    ["'sha256-AAA='", "'sha384-BBB='"],
  );
  assert.equal(res.style.directive, "style-src");
  assert.deepEqual(
    res.style.hashes.map((h) => h.token),
    ["'sha256-CCC='"],
  );

  // script-src-elem overrides script-src when present
  const resElem = extractAllowedHashes(
    "default-src 'none'; script-src 'sha256-OLD='; script-src-elem 'sha256-ELEM='",
  );
  assert.equal(resElem.script.directive, "script-src-elem");
  assert.deepEqual(
    resElem.script.hashes.map((h) => h.token),
    ["'sha256-ELEM='"],
  );

  // 'unsafe-inline' is ignored when a nonce or 'strict-dynamic' is present
  assert.equal(
    extractAllowedHashes("script-src 'unsafe-inline' 'nonce-abc123'").script.allowsUnsafeInline,
    false,
  );
  assert.equal(
    extractAllowedHashes("script-src 'unsafe-inline' 'strict-dynamic'").script.allowsUnsafeInline,
    false,
  );
  assert.equal(extractAllowedHashes("script-src 'unsafe-inline'").script.allowsUnsafeInline, true);
});
