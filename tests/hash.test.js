import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import {
  algorithmsForPolicy,
  computeHash,
  matchResourcesAgainstPolicy,
} from "../extension/src/lib/hash.js";

test("computeHash matches Node crypto SHA-256 and SHA-384 base64 digests", async () => {
  const sample = "console.log('approve');\n";
  const expected256 = `sha256-${createHash("sha256").update(sample, "utf8").digest("base64")}`;
  const expected384 = `sha384-${createHash("sha384").update(sample, "utf8").digest("base64")}`;
  assert.equal(await computeHash(sample), expected256);
  assert.equal(await computeHash(sample, "sha384"), expected384);

  const bytes = new Uint8Array([0, 1, 2, 255, 128]);
  const expectedBytes = `sha256-${createHash("sha256").update(bytes).digest("base64")}`;
  assert.equal(await computeHash(bytes), expectedBytes);
});

test("matchResourcesAgainstPolicy handles sha256, sha384, base64url, missing SRI, and unused hashes", async () => {
  const goodScriptHash = await computeHash("initApp();");
  const changedScriptHash = await computeHash("evilApp();");
  const extScriptHash = await computeHash("export const v = 1;");
  const extScriptSha384 = await computeHash("export const v384 = 2;", "sha384");
  const extScriptSha256 = await computeHash("export const v384 = 2;");
  const goodStyleHash = await computeHash("body { color: #111; }");
  const stalePolicyHash = "sha256-StaleHashThatNoLongerMatchesAnything123456=";

  const policySha384Base64Url = extScriptSha384.replace(/\+/g, "-").replace(/\//g, "_");
  const policyGoodScriptUnpadded = goodScriptHash
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

  const policy = [
    "default-src 'none'",
    `script-src '${policyGoodScriptUnpadded}' '${extScriptHash}' '${policySha384Base64Url}' '${stalePolicyHash}'`,
    `style-src '${goodStyleHash}'`,
    "worker-src 'none'",
  ].join("; ");

  assert.deepEqual(algorithmsForPolicy(policy).sort(), ["sha256", "sha384"]);

  const analysis = matchResourcesAgainstPolicy(
    [
      { kind: "inline-script", label: "Inline #1", hashes: [goodScriptHash] },
      { kind: "inline-script", label: "Inline #2", hashes: [changedScriptHash] },
      {
        kind: "external-script",
        label: "https://example.com/app.js",
        hashes: [extScriptHash],
        integrity: extScriptHash,
      },
      {
        kind: "external-script",
        label: "https://example.com/app384.js",
        hashes: [extScriptSha256, extScriptSha384],
        integrity: extScriptSha384,
      },
      {
        kind: "external-script",
        label: "https://example.com/no-sri.js",
        hashes: [extScriptHash],
        integrity: null,
      },
      {
        kind: "external-script",
        label: "https://example.com/bad-sri.js",
        hashes: [extScriptHash],
        integrity: "sha256-WrongIntegrity=",
      },
      { kind: "inline-style", label: "Inline <style> #1", hashes: [goodStyleHash] },
    ],
    policy,
  );

  assert.equal(analysis.scripts[0].status, "match");
  assert.equal(analysis.scripts[1].status, "mismatch");
  assert.equal(analysis.scripts[2].status, "match");
  assert.equal(analysis.scripts[3].status, "match");
  assert.equal(analysis.scripts[4].status, "missing-sri");
  assert.equal(analysis.scripts[5].status, "sri-mismatch");
  assert.equal(analysis.styles[0].status, "match");
  assert.deepEqual(analysis.unusedScriptHashes, [`'${stalePolicyHash}'`]);
  assert.deepEqual(analysis.unusedStyleHashes, []);
});
