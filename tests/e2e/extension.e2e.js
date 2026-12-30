import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";

import { createTestServer, PINNED_CSP } from "../../scripts/test-server.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const EXTENSION_DIR = join(__dirname, "..", "..", "extension");

async function launchWithExtension(userDataDir) {
  const context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: true,
    ignoreDefaultArgs: ["--hide-scrollbars"],
    env: { ...process.env, XDG_CONFIG_HOME: userDataDir, XDG_CACHE_HOME: userDataDir },
    args: [`--disable-extensions-except=${EXTENSION_DIR}`, `--load-extension=${EXTENSION_DIR}`],
  });

  let [sw] = context.serviceWorkers();
  if (!sw) sw = await context.waitForEvent("serviceworker", { timeout: 15_000 });
  const extensionId = new URL(sw.url()).host;
  return { context, sw, extensionId };
}

// Grant optional host permission at runtime via chrome://extensions without restarting the SW,
// matching the real user flow of installing fresh (0 host perms) and granting access in Options.
async function grantOptionalOriginAtRuntime(context, extensionId, originPattern) {
  const extPage = await context.newPage();
  try {
    await extPage.goto(`chrome://extensions/?id=${extensionId}`, { waitUntil: "load" });
    await extPage.evaluate(
      ({ id, pattern }) =>
        new Promise((resolve, reject) => {
          chrome.developerPrivate.addHostPermission(id, pattern, () => {
            if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
            else resolve();
          });
        }),
      { id: extensionId, pattern: originPattern },
    );
  } finally {
    await extPage.close();
  }
}

async function getBadgeForUrl(sw, url) {
  return sw.evaluate(async (targetUrl) => {
    const tabs = await chrome.tabs.query({});
    const tab = tabs.find((t) => t.url === targetUrl);
    if (!tab || typeof tab.id !== "number") return null;
    const text = await chrome.action.getBadgeText({ tabId: tab.id });
    const title = await chrome.action.getTitle({ tabId: tab.id });
    return { tabId: tab.id, text, title };
  }, url);
}

async function waitForBadge(sw, url, expectedText, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    last = await getBadgeForUrl(sw, url);
    if (last?.text === expectedText) return last;
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(
    last?.text,
    expectedText,
    `Timed out waiting for badge "${expectedText}" on ${url} (got ${JSON.stringify(last)})`,
  );
  return last;
}

test("PinCSP live Chromium E2E: enforcement, badges, Hash Helper, HTTP cache, and Service Worker clearing", async () => {
  const server = createTestServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const userDataDir = mkdtempSync(join(tmpdir(), "pincsp-e2e-"));

  let context;
  try {
    // 1. Launch fresh with 0 host permissions, then grant http://127.0.0.1/* at runtime (no SW restart)
    const launched = await launchWithExtension(userDataDir);
    context = launched.context;
    const { sw, extensionId } = launched;
    await grantOptionalOriginAtRuntime(context, extensionId, "http://127.0.0.1/*");

    // 2. Configure policy via the real Options UI (already-open page is reloaded after save)
    const page = await context.newPage();
    await page.goto(`${baseUrl}/match`, { waitUntil: "load" });

    const optionsPage = await context.newPage();
    await optionsPage.goto(`chrome-extension://${extensionId}/src/options.html`);
    await optionsPage.fill("#urlPattern", `${baseUrl}/*`);
    await optionsPage.fill("#policyText", PINNED_CSP);
    await optionsPage.click("#saveBtn");
    await optionsPage.waitForSelector("#formSuccess:not(.hidden)");
    assert.match(await optionsPage.textContent("#policyList"), /Access granted/);
    // Pre-existing tab must be marked ! until reloaded
    await waitForBadge(sw, `${baseUrl}/match`, "!");

    // 3. Reload /match immediately (same SW, no restart) -> green OK, both pinned scripts run, Hash Helper collapsed
    await page.bringToFront();
    await page.reload({ waitUntil: "load" });
    assert.equal(await page.textContent("#inline-status"), "Inline script EXECUTED");
    assert.equal(await page.textContent("#ext-status"), "External script EXECUTED");
    const matchBadge = await waitForBadge(sw, `${baseUrl}/match`, "OK");

    const matchPopup = await context.newPage();
    await matchPopup.setViewportSize({ width: 440, height: 600 });
    await matchPopup.addInitScript(
      ({ tid, turl }) => {
        chrome.tabs.query = async () => [{ id: tid, url: turl }];
      },
      { tid: matchBadge.tabId, turl: `${baseUrl}/match` },
    );
    await matchPopup.goto(`chrome-extension://${extensionId}/src/popup.html`, {
      waitUntil: "load",
    });
    await matchPopup.waitForSelector(".resource-item", { state: "attached" });
    assert.equal(await matchPopup.getAttribute("#hashHelperDetails", "open"), null);
    const measurePopup = () =>
      matchPopup.evaluate(() => {
        const html = document.documentElement;
        const card = document.querySelector(".status-card").getBoundingClientRect();
        return {
          htmlClientW: html.clientWidth,
          htmlScrollW: html.scrollWidth,
          htmlH: html.getBoundingClientRect().height,
          cardW: card.width,
          cardRight: card.right,
        };
      });
    const before = await measurePopup();
    await matchPopup.click("section details summary");
    await matchPopup.click("#hashHelperDetails summary");
    const after = await measurePopup();
    assert.equal(before.htmlClientW, 440);
    assert.equal(before.htmlScrollW, 440);
    assert.equal(after.htmlClientW, 440);
    assert.equal(after.htmlScrollW, 440);
    assert.ok(after.htmlH <= 560, `Expected popup height <= 560px, got ${after.htmlH}`);
    assert.equal(after.cardW, before.cardW);
    assert.equal(after.cardRight, before.cardRight);
    assert.ok(after.cardRight < 440);
    await matchPopup.close();

    // 5. /no-csp — server sends no CSP -> DNR injects it, scripts run, blue SET
    await page.goto(`${baseUrl}/no-csp`, { waitUntil: "load" });
    assert.equal(await page.textContent("#inline-status"), "Inline script EXECUTED");
    assert.equal(await page.textContent("#ext-status"), "External script EXECUTED");
    await waitForBadge(sw, `${baseUrl}/no-csp`, "SET");

    // 6. /mismatch — server sends extra looser CSP header -> DNR replaces it, amber DIFF
    await page.goto(`${baseUrl}/mismatch`, { waitUntil: "load" });
    assert.equal(await page.textContent("#inline-status"), "Inline script EXECUTED");
    await waitForBadge(sw, `${baseUrl}/mismatch`, "DIFF");

    // 7. /changed-script — modified inline script is BLOCKED by Chrome; Hash Helper flags Mismatch + Unused
    await page.goto(`${baseUrl}/changed-script`, { waitUntil: "load" });
    assert.equal(await page.textContent("#inline-status"), "Inline script BLOCKED");
    assert.equal(await page.textContent("#ext-status"), "External script EXECUTED");
    await waitForBadge(sw, `${baseUrl}/changed-script`, "OK");

    // Verify stored session status + real Popup Hash Helper DOM on /changed-script
    await page.bringToFront();
    const { tabId: changedTabId, tabStatus } = await sw.evaluate(async (targetUrl) => {
      const tabs = await chrome.tabs.query({});
      const tab = tabs.find((t) => t.url === targetUrl);
      const data = await chrome.storage.session.get(`tabStatus:${tab.id}`);
      return { tabId: tab.id, tabStatus: data[`tabStatus:${tab.id}`] };
    }, `${baseUrl}/changed-script`);
    assert.equal(tabStatus.enforced, true);
    assert.equal(tabStatus.committed, true);
    assert.ok(tabStatus.docToken, "Expected isolated-world docToken to be stamped");

    const popupPage = await context.newPage();
    await popupPage.addInitScript(
      ({ tid, turl }) => {
        chrome.tabs.query = async () => [{ id: tid, url: turl }];
      },
      { tid: changedTabId, turl: `${baseUrl}/changed-script` },
    );
    await popupPage.goto(`chrome-extension://${extensionId}/src/popup.html`, { waitUntil: "load" });
    // Hash Helper auto-expands when a script/style hash mismatch is detected
    await popupPage.waitForSelector("#hashHelperDetails[open] .resource-item");
    const popupText = await popupPage.textContent("#content");
    assert.match(popupText, /CSP Enforcement Active/);
    assert.match(popupText, /Policy Comparison/);
    assert.match(popupText, /1 mismatch/i);
    assert.match(popupText, /Mismatch/);
    assert.match(popupText, /Match/);
    assert.match(popupText, /Unused/);
    await popupPage.close();

    // 8. /cached — first load is OK; second load from HTTP cache drops to Red !
    await page.goto(`${baseUrl}/cached`, { waitUntil: "load" });
    await waitForBadge(sw, `${baseUrl}/cached`, "OK");
    // Navigate away and back via link/goto so Chrome serves /cached from disk cache
    await page.goto(`${baseUrl}/match`, { waitUntil: "load" });
    await page.goto(`${baseUrl}/cached`, { waitUntil: "load" });
    await waitForBadge(sw, `${baseUrl}/cached`, "!");

    // 9. Hostile Service Worker clearing test:
    // Disable policy -> plant hostile SW -> verify SW forges /match -> re-enable policy -> SW cleared!
    await optionsPage.bringToFront();
    await optionsPage.uncheck('.policy-item input[type="checkbox"]');
    await optionsPage.waitForTimeout(300);

    await page.bringToFront();
    await page.goto(`${baseUrl}/sw-register`, { waitUntil: "load" });
    await page.waitForFunction(
      () => document.getElementById("sw-out")?.textContent?.includes("Hostile SW registered"),
      { timeout: 10_000 },
    );
    // Confirm the hostile SW now intercepts /match and serves the forged page
    await page.goto(`${baseUrl}/match`, { waitUntil: "load" });
    assert.match(await page.textContent("body"), /FORGED BY SERVICE WORKER/);

    // Re-enable policy on Options page -> clears Service Workers for http://127.0.0.1:<port>
    await optionsPage.bringToFront();
    await optionsPage.check('.policy-item input[type="checkbox"]');
    await optionsPage.waitForTimeout(400);

    // Reload /match -> forged SW is gone, real pinned page loads with green OK
    await page.bringToFront();
    await page.reload({ waitUntil: "load" });
    assert.doesNotMatch(await page.textContent("body"), /FORGED BY SERVICE WORKER/);
    assert.equal(await page.textContent("#inline-status"), "Inline script EXECUTED");
    await waitForBadge(sw, `${baseUrl}/match`, "OK");
  } finally {
    await context?.close().catch(() => {});
    server.close();
    rmSync(userDataDir, { recursive: true, force: true });
  }
});
