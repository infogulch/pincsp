import assert from "node:assert/strict";
import test from "node:test";

import {
  computePolicyPriority,
  extractExactOrigin,
  findMatchingPolicy,
  matchesUrlPattern,
  normalizeUrlForMatching,
  originPermissionCovers,
  parseUrlPattern,
} from "../extension/src/lib/patterns.js";

test("parseUrlPattern handles exact host, path, bare origin, and exact-path query strings", () => {
  const p1 = parseUrlPattern("https://approve.infogulch.net/*");
  assert.equal(p1.ok, true);
  assert.equal(p1.pattern, "https://approve.infogulch.net/*");
  assert.equal(p1.isWildcardHost, false);
  assert.equal(p1.permissionOrigin, "https://approve.infogulch.net/*");
  assert.equal(p1.exactOrigin, "https://approve.infogulch.net");

  // Bare origin without trailing slash normalizes to /*
  const p2 = parseUrlPattern("https://Approve.InfoGulch.NET");
  assert.equal(p2.ok, true);
  assert.equal(p2.pattern, "https://approve.infogulch.net/*");
  assert.equal(p2.exactOrigin, "https://approve.infogulch.net");

  // Explicit default port normalizes away
  const p3 = parseUrlPattern("https://example.com:443/app/*");
  assert.equal(p3.ok, true);
  assert.equal(p3.port, null);
  assert.equal(p3.pattern, "https://example.com/app/*");
  assert.equal(p3.exactOrigin, "https://example.com");

  // Exact path matches optional ?query so query params cannot bypass it
  const pExact = parseUrlPattern("https://example.com/approve");
  assert.equal(pExact.ok, true);
  assert.equal(matchesUrlPattern(pExact, "https://example.com/approve"), true);
  assert.equal(matchesUrlPattern(pExact, "https://example.com/approve?token=123"), true);
  assert.equal(matchesUrlPattern(pExact, "https://example.com/approve/extra"), false);
  assert.equal(matchesUrlPattern(pExact, "https://example.com/approve2"), false);

  // ?query without leading slash does NOT silently widen to /*
  const pQueryNoSlash = parseUrlPattern("https://example.com?foo=bar");
  assert.equal(pQueryNoSlash.ok, true);
  assert.equal(pQueryNoSlash.pattern, "https://example.com/?foo=bar");
  assert.equal(matchesUrlPattern(pQueryNoSlash, "https://example.com/?foo=bar"), true);
  assert.equal(matchesUrlPattern(pQueryNoSlash, "https://example.com/other"), false);
});

test("parseUrlPattern handles explicit ports, IPv4, canonicalized IPv6, and IDN Punycode", () => {
  const p = parseUrlPattern("http://localhost:8080/deploy/*");
  assert.equal(p.ok, true);
  assert.equal(p.port, "8080");
  assert.equal(p.permissionOrigin, "http://localhost/*"); // Chrome forbids ports in origins
  assert.equal(p.exactOrigin, "http://localhost:8080");

  assert.equal(matchesUrlPattern(p, "http://localhost:8080/deploy/index.html"), true);
  assert.equal(matchesUrlPattern(p, "http://localhost:9090/deploy/index.html"), false);
  assert.equal(matchesUrlPattern(p, "http://localhost/deploy/index.html"), false);

  const ipv4 = parseUrlPattern("http://127.0.0.1:3000/*");
  assert.equal(ipv4.ok, true);
  assert.equal(matchesUrlPattern(ipv4, "http://127.0.0.1:3000/test"), true);

  // Non-compressed IPv6 canonicalizes per RFC 5952 to match browser GURL normalization
  const ipv6 = parseUrlPattern("http://[2001:0db8:0:0:0:0:0:1]:8080/*");
  assert.equal(ipv6.ok, true);
  assert.equal(ipv6.host, "[2001:db8::1]");
  assert.equal(matchesUrlPattern(ipv6, "http://[2001:db8::1]:8080/hello"), true);
  assert.equal(matchesUrlPattern(ipv6, "http://[2001:0db8:0:0:0:0:0:1]:8080/hello"), true);
  assert.equal(matchesUrlPattern(ipv6, "http://[2001:db8::1]:9000/hello"), false);

  // IDN Unicode hostnames normalize to Punycode
  const idn = parseUrlPattern("https://münchen.de/*");
  assert.equal(idn.ok, true);
  assert.equal(idn.host, "xn--mnchen-3ya.de");
  assert.equal(matchesUrlPattern(idn, "https://münchen.de/app"), true);
});

test("parseUrlPattern handles wildcard subdomains securely and collapses repeated *", () => {
  const p = parseUrlPattern("https://*.example.com/app/**");
  assert.equal(p.ok, true);
  assert.equal(p.pattern, "https://*.example.com/app/*");
  assert.equal(p.isWildcardHost, true);
  assert.equal(p.permissionOrigin, "https://*.example.com/*");
  assert.equal(p.exactOrigin, null);

  assert.equal(matchesUrlPattern(p, "https://example.com/app/"), true);
  assert.equal(matchesUrlPattern(p, "https://sub.example.com/app/page?x=1#top"), true);
  assert.equal(matchesUrlPattern(p, "https://a.b.example.com/app/x"), true);

  // Must NOT match lookalike or wrong-scheme hosts
  assert.equal(matchesUrlPattern(p, "https://notexample.com/app/"), false);
  assert.equal(matchesUrlPattern(p, "https://example.com.evil.com/app/"), false);
  assert.equal(matchesUrlPattern(p, "https://evil.com/example.com/app/"), false);
  assert.equal(matchesUrlPattern(p, "http://sub.example.com/app/"), false);
  assert.equal(matchesUrlPattern(p, "https://sub.example.com/other/"), false);
});

test("parseUrlPattern rejects <all_urls>, bare wildcards, invalid IPv6, oversized/backtracking patterns", () => {
  const invalidPatterns = [
    "",
    "   ",
    "<all_urls>",
    "*://*/*",
    "https://*/*",
    "http://*/*",
    "https://*./*",
    "https://foo.*.example.com/*",
    "https://*.127.0.0.1/*",
    "https://*.com/*",
    "https://-bad.example.com/*",
    "https://example.com\\admin/*",
    "http://[:::]:8080/*",
    "file:///etc/passwd",
    "chrome://extensions/*",
    "javascript:alert(1)",
    "https://user:pass@example.com/*",
    "https://example.com/app#frag",
    "https://example.com:99999/*",
    "https://example.com:0/*",
    "https://example.com/ space",
    `https://example.com/${"a".repeat(520)}`,
    "https://example.com/*a*b*c*d*e*f*g*h*i*",
  ];
  for (const pat of invalidPatterns) {
    const res = parseUrlPattern(pat);
    assert.equal(res.ok, false, `Expected pattern to be rejected: ${JSON.stringify(pat)}`);
  }
});

test("findMatchingPolicy ranks exact host > deeper wildcard > broader wildcard > path specificity", () => {
  const policies = [
    {
      id: "wild-broad",
      url_pattern: "https://*.example.com/app/*",
      policy: "default-src 'none'",
      enabled: true,
    },
    {
      id: "wild-deep",
      url_pattern: "https://*.secure.example.com/*",
      policy: "default-src 'none'; worker-src 'none'",
      enabled: true,
    },
    {
      id: "disabled",
      url_pattern: "https://app.example.com/exact",
      policy: "default-src 'self'",
      enabled: false,
    },
    {
      id: "exact-host",
      url_pattern: "https://app.example.com/*",
      policy: "default-src 'self'",
      enabled: true,
    },
    {
      id: "exact-path",
      url_pattern: "https://app.example.com/admin/*",
      policy: "default-src 'none'; worker-src 'none'",
      enabled: true,
    },
  ];

  // Deeper wildcard (*.secure.example.com/*) MUST beat broader wildcard (*.example.com/app/*) even when listed second
  assert.equal(
    findMatchingPolicy(policies, "https://sub.secure.example.com/app/login")?.policy.id,
    "wild-deep",
  );
  assert.equal(
    findMatchingPolicy(policies, "https://other.example.com/app/foo")?.policy.id,
    "wild-broad",
  );
  assert.equal(
    findMatchingPolicy(policies, "https://app.example.com/foo")?.policy.id,
    "exact-host",
  );
  assert.equal(
    findMatchingPolicy(policies, "https://app.example.com/admin/panel")?.policy.id,
    "exact-path",
  );
  assert.equal(
    findMatchingPolicy(policies, "https://app.example.com/exact")?.policy.id,
    "exact-host",
  );
  assert.equal(findMatchingPolicy(policies, "https://unrelated.org/"), null);

  // Verify DNR priority ordering matches findMatchingPolicy and stays within 32-bit signed int
  const pBroad = parseUrlPattern(policies[0].url_pattern);
  const pDeep = parseUrlPattern(policies[1].url_pattern);
  const pHost = parseUrlPattern(policies[3].url_pattern);
  const pPath = parseUrlPattern(policies[4].url_pattern);
  assert.ok(computePolicyPriority(pPath, 4) > computePolicyPriority(pHost, 3));
  assert.ok(computePolicyPriority(pHost, 3) > computePolicyPriority(pDeep, 1));
  assert.ok(computePolicyPriority(pDeep, 1) > computePolicyPriority(pBroad, 0));
  assert.ok(computePolicyPriority(pPath, 4) < 2147483647);
});

test("originPermissionCovers accurately checks exact and wildcard grants", () => {
  assert.equal(
    originPermissionCovers(["https://approve.infogulch.net/*"], "https://approve.infogulch.net/*"),
    true,
  );
  assert.equal(
    originPermissionCovers(["https://*.example.com/*"], "https://sub.example.com/*"),
    true,
  );
  assert.equal(originPermissionCovers(["https://*.example.com/*"], "https://example.com/*"), true);
  assert.equal(
    originPermissionCovers(["https://*.example.com/*"], "http://sub.example.com/*"),
    false,
  );
  assert.equal(
    originPermissionCovers(["https://*.example.com/*"], "https://notexample.com/*"),
    false,
  );
});

test("normalizeUrlForMatching and extractExactOrigin", () => {
  assert.equal(
    normalizeUrlForMatching("HTTPS://Example.COM:443/Path?a=1#hash"),
    "https://example.com/Path?a=1",
  );
  assert.equal(extractExactOrigin("https://Example.COM:8443/foo"), "https://example.com:8443");
  assert.equal(extractExactOrigin("chrome://settings"), null);
});
