#!/usr/bin/env node
// Generates Chrome Web Store visual assets in store/:
//   - store/promo-440x280.png       (440x280 small promo tile)
//   - store/screenshot-options.png  (1280x800 Options page screenshot)
//   - store/screenshot-popup.png    (1280x800 Popup status + Hash Helper showcase)
//
// Run with: npm run store-assets

import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

import { computeStoreInputsHash, STORE_HASH_FILE } from "./check-assets.mjs";
import { createTestServer, PINNED_CSP } from "./test-server.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const EXTENSION_DIR = join(ROOT, "extension");
const STORE_DIR = join(ROOT, "store");

mkdirSync(STORE_DIR, { recursive: true });

async function launchWithExtension(userDataDir) {
  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1280, height: 800 },
    deviceScaleFactor: 1,
    env: { ...process.env, XDG_CONFIG_HOME: userDataDir, XDG_CACHE_HOME: userDataDir },
    args: [`--disable-extensions-except=${EXTENSION_DIR}`, `--load-extension=${EXTENSION_DIR}`],
  });
  let [sw] = context.serviceWorkers();
  if (!sw) sw = await context.waitForEvent("serviceworker", { timeout: 15_000 });
  const extensionId = new URL(sw.url()).host;
  return { context, sw, extensionId };
}

function grantOptionalOrigins(userDataDir, extensionId, origins) {
  const prefsPath = join(userDataDir, "Default", "Preferences");
  const prefs = JSON.parse(readFileSync(prefsPath, "utf8"));
  const ext = prefs.extensions.settings[extensionId];
  for (const key of ["active_permissions", "granted_permissions"]) {
    ext[key] ||= {};
    ext[key].explicit_host = [...new Set([...(ext[key].explicit_host || []), ...origins])];
  }
  writeFileSync(prefsPath, JSON.stringify(prefs));
}

async function generatePromoTile(page) {
  const iconB64 = readFileSync(join(EXTENSION_DIR, "icons", "icon128.png")).toString("base64");
  await page.setViewportSize({ width: 440, height: 280 });
  await page.setContent(`<!doctype html>
<html>
<head>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 440px; height: 280px; overflow: hidden;
    background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 60%, #1d4ed8 100%);
    color: #f8fafc;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    display: flex; flex-direction: column; justify-content: center; padding: 28px 30px;
  }
  .top { display: flex; align-items: center; gap: 16px; margin-bottom: 16px; }
  .top img { width: 68px; height: 68px; filter: drop-shadow(0 4px 10px rgba(0,0,0,0.35)); }
  h1 { font-size: 34px; font-weight: 800; letter-spacing: -0.02em; line-height: 1.05; }
  .tag { font-size: 13px; color: #bfdbfe; margin-top: 4px; font-weight: 500; }
  p { font-size: 14.5px; line-height: 1.45; color: #e2e8f0; margin-bottom: 18px; }
  .pills { display: flex; gap: 8px; }
  .pill {
    font-size: 11px; font-weight: 700; padding: 4px 9px; border-radius: 999px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .ok { background: #15803d; color: #fff; }
  .set { background: #2563eb; color: #fff; border: 1px solid #93c5fd; }
  .diff { background: #d97706; color: #fff; }
  .warn { background: #dc2626; color: #fff; }
</style>
</head>
<body>
  <div class="top">
    <img src="data:image/png;base64,${iconB64}" alt="">
    <div>
      <h1>PinCSP</h1>
      <div class="tag">Per-Site CSP Pinning</div>
    </div>
  </div>
  <p>Enforce user-chosen Content-Security-Policy headers, pin script hashes, and verify live enforcement per tab.</p>
  <div class="pills">
    <span class="pill ok">OK</span>
    <span class="pill set">SET</span>
    <span class="pill diff">DIFF</span>
    <span class="pill warn">!</span>
  </div>
</body>
</html>`);
  await page.screenshot({ path: join(STORE_DIR, "promo-440x280.png") });
}

const server = createTestServer();
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;
const userDataDir = mkdtempSync(join(tmpdir(), "pincsp-store-"));

let context;
try {
  const first = await launchWithExtension(userDataDir);
  const { extensionId } = first;
  await first.context.close();

  grantOptionalOrigins(userDataDir, extensionId, [
    "http://127.0.0.1/*",
    "https://admin.example.com/*",
    "https://*.internal.example/*",
  ]);

  const launched = await launchWithExtension(userDataDir);
  context = launched.context;
  const { sw } = launched;

  // Seed representative policies for the Options page screenshot
  await sw.evaluate(
    async ({ sampleUrl, sampleCsp }) => {
      await chrome.storage.local.set({
        policies: [
          {
            id: "demo-1",
            url_pattern: "https://admin.example.com/*",
            policy:
              "default-src 'none'; script-src 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='; style-src 'sha256-9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0='; worker-src 'none'",
            enabled: true,
          },
          {
            id: "demo-2",
            url_pattern: "https://*.internal.example/*",
            policy: "default-src 'self'; object-src 'none'; base-uri 'none'; worker-src 'none'",
            enabled: true,
          },
          {
            id: "demo-3",
            url_pattern: `${sampleUrl}/*`,
            policy: sampleCsp,
            enabled: true,
          },
        ],
      });
    },
    { sampleUrl: baseUrl, sampleCsp: PINNED_CSP },
  );

  // Sync DNR rules
  const optionsPage = await context.newPage();
  await optionsPage.setViewportSize({ width: 1280, height: 800 });
  await optionsPage.goto(`chrome-extension://${extensionId}/src/options.html`, {
    waitUntil: "load",
  });
  await optionsPage.evaluate(() => chrome.runtime.sendMessage({ type: "POLICIES_UPDATED" }));
  await optionsPage.reload({ waitUntil: "load" });
  await optionsPage.waitForSelector(".policy-item");
  await optionsPage.screenshot({ path: join(STORE_DIR, "screenshot-options.png") });

  // Load /changed-script so Hash Helper shows Match + Mismatch + Unused hashes cleanly
  const targetPage = await context.newPage();
  await targetPage.goto(`${baseUrl}/changed-script`, { waitUntil: "load" });
  await targetPage.waitForTimeout(300);
  const targetTabId = await sw.evaluate(async (url) => {
    const tabs = await chrome.tabs.query({});
    return tabs.find((t) => t.url === url)?.id ?? null;
  }, `${baseUrl}/changed-script`);

  // Render popup.html framed nicely in a 1280x800 showcase canvas (by pointing popup's tabs.query to targetTabId)
  const popupPage = await context.newPage();
  await popupPage.setViewportSize({ width: 440, height: 600 });
  await popupPage.addInitScript(
    ({ tid, turl }) => {
      chrome.tabs.query = async () => [{ id: tid, url: turl }];
    },
    { tid: targetTabId, turl: `${baseUrl}/changed-script` },
  );
  await popupPage.goto(`chrome-extension://${extensionId}/src/popup.html`, { waitUntil: "load" });
  await popupPage.waitForSelector("#hashHelperDetails[open] .resource-item");
  await popupPage.addStyleTag({
    content: "html, body { overflow: visible; } .popup { max-height: none; overflow-y: visible; }",
  });
  await popupPage.waitForTimeout(200);
  const popupShot = (await popupPage.screenshot({ fullPage: true })).toString("base64");

  const showcasePage = await context.newPage();
  await showcasePage.setViewportSize({ width: 1280, height: 800 });
  await showcasePage.setContent(`<!doctype html>
<html>
<head>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    width: 1280px; height: 800px;
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 55%, #1e3a8a 100%);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    display: flex; align-items: center; justify-content: center; gap: 64px; padding: 48px 64px;
    color: #f8fafc;
  }
  .copy { max-width: 480px; }
  .copy h1 { font-size: 42px; font-weight: 800; margin-bottom: 14px; letter-spacing: -0.02em; }
  .copy p { font-size: 18px; line-height: 1.55; color: #cbd5e1; margin-bottom: 24px; }
  .copy ul { list-style: none; display: flex; flex-direction: column; gap: 12px; font-size: 16px; color: #e2e8f0; }
  .copy li::before { content: "✓ "; color: #4ade80; font-weight: 700; }
  .frame {
    border-radius: 12px; overflow: hidden;
    box-shadow: 0 24px 60px rgba(0,0,0,0.45);
    border: 1px solid rgba(255,255,255,0.14);
    background: #fff; max-height: 750px;
  }
  .frame img { display: block; width: 410px; height: auto; }
</style>
</head>
<body>
  <div class="copy">
    <h1>Verify CSP &amp; Hashes at a Glance</h1>
    <p>PinCSP shows live network enforcement status and compares loaded scripts and inline styles against your pinned CSP hashes.</p>
    <ul>
      <li>Per-tab OK / SET / DIFF / ! enforcement badge</li>
      <li>Side-by-side policy &amp; server header diff</li>
      <li>SHA-256 / 384 / 512 Hash Helper &amp; SRI checks</li>
      <li>One-click Service Worker clearing &amp; reload</li>
    </ul>
  </div>
  <div class="frame"><img src="data:image/png;base64,${popupShot}" alt=""></div>
</body>
</html>`);
  await showcasePage.screenshot({ path: join(STORE_DIR, "screenshot-popup.png") });

  await generatePromoTile(showcasePage);
  writeFileSync(STORE_HASH_FILE, `${computeStoreInputsHash()}\n`);
  console.log("Generated store assets and updated store/.assets-hash");
} finally {
  await context?.close().catch(() => {});
  server.close();
  rmSync(userDataDir, { recursive: true, force: true });
}
