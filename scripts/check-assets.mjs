#!/usr/bin/env node
// Validates deterministic icon bytes, Chrome Web Store image dimensions, store asset freshness,
// manifest invariants, and forbidden patterns inside extension/src/.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const EXT_DIR = join(ROOT, "extension");

export const STORE_HASH_FILE = join(ROOT, "store", ".assets-hash");

const STORE_ASSET_INPUTS = [
  "extension/icons/icon128.png",
  "extension/src/lib/csp.js",
  "extension/src/lib/hash.js",
  "extension/src/lib/patterns.js",
  "extension/src/lib/status.js",
  "extension/src/options.css",
  "extension/src/options.html",
  "extension/src/options.js",
  "extension/src/popup.css",
  "extension/src/popup.html",
  "extension/src/popup.js",
  "scripts/capture-store-assets.mjs",
  "scripts/test-server.mjs",
];

export function computeStoreInputsHash() {
  const h = createHash("sha256");
  for (const rel of STORE_ASSET_INPUTS) {
    h.update(`${rel}\0`);
    h.update(readFileSync(join(ROOT, rel)));
    h.update("\0");
  }
  return h.digest("hex");
}

const PNG_SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

function readPngDimensions(relPath) {
  const full = join(ROOT, relPath);
  assert.ok(existsSync(full), `Missing PNG asset: ${relPath}`);
  const buf = readFileSync(full);
  assert.ok(
    buf.length >= 24 && buf.subarray(0, 8).equals(PNG_SIG),
    `Invalid PNG signature: ${relPath}`,
  );
  assert.equal(buf.subarray(12, 16).toString("ascii"), "IHDR", `Missing IHDR chunk: ${relPath}`);
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
    colorType: buf[25],
  };
}

function walkJsHtml(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walkJsHtml(full));
    else if (entry.endsWith(".js") || entry.endsWith(".html")) out.push(full);
  }
  return out;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // 1. Verify icons match generator output byte-for-byte
  execFileSync(process.execPath, [join(__dirname, "generate-icons.mjs"), "--check"], {
    stdio: "inherit",
  });

  // 2. Verify exact PNG dimensions required by manifest.json & Chrome Web Store
  const expectedPngs = [
    ["extension/icons/icon16.png", 16, 16],
    ["extension/icons/icon32.png", 32, 32],
    ["extension/icons/icon48.png", 48, 48],
    ["extension/icons/icon128.png", 128, 128],
    ["store/promo-440x280.png", 440, 280],
    ["store/screenshot-options.png", 1280, 800],
    ["store/screenshot-popup.png", 1280, 800],
  ];

  for (const [relPath, w, h] of expectedPngs) {
    const dim = readPngDimensions(relPath);
    assert.equal(dim.width, w, `${relPath}: expected width ${w}, got ${dim.width}`);
    assert.equal(dim.height, h, `${relPath}: expected height ${h}, got ${dim.height}`);
  }

  // 3. Verify store screenshots/promo tile are up to date with UI/script inputs
  assert.ok(
    existsSync(STORE_HASH_FILE),
    "Missing store/.assets-hash. Run `npm run store-assets` to generate store assets.",
  );
  const recordedHash = readFileSync(STORE_HASH_FILE, "utf8").trim();
  const currentHash = computeStoreInputsHash();
  assert.equal(
    recordedHash,
    currentHash,
    "Store assets are out of date with UI/script inputs. Run `npm run store-assets` to regenerate them.",
  );

  // 4. Verify Chrome Web Store manifest invariants
  const manifest = JSON.parse(readFileSync(join(EXT_DIR, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3, "manifest_version must be 3");
  assert.ok(
    typeof manifest.description === "string" &&
      manifest.description.length > 0 &&
      manifest.description.length <= 132,
    `manifest.description must be 1..132 chars (got ${manifest.description?.length})`,
  );

  const forbiddenPerms = ["<all_urls>", "tabs", "webNavigation", "declarativeNetRequest"];
  for (const perm of manifest.permissions || []) {
    assert.ok(!forbiddenPerms.includes(perm), `Forbidden manifest permission: ${perm}`);
  }
  assert.equal(
    manifest.host_permissions,
    undefined,
    "host_permissions must not be statically declared",
  );

  // 5. Verify extension/src/ contains no storage.sync, innerHTML, or inline <script>
  for (const file of walkJsHtml(join(EXT_DIR, "src"))) {
    const text = readFileSync(file, "utf8");
    const rel = file.slice(ROOT.length + 1);
    if (file.endsWith(".js")) {
      const codeOnly = text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
      assert.ok(!/\bstorage\.sync\b/.test(codeOnly), `Forbidden storage.sync reference in ${rel}`);
      assert.ok(!/\binnerHTML\b/.test(codeOnly), `Forbidden innerHTML sink in ${rel}`);
    }
    if (file.endsWith(".html")) {
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(text), `Forbidden inline <script> in ${rel}`);
    }
  }

  console.log("All icons, store assets, manifest invariants, and source guards passed.");
}
