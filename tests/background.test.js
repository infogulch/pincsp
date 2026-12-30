import assert from "node:assert/strict";
import test from "node:test";

import { createController } from "../extension/src/background.js";
import { originPermissionCovers, parseUrlPattern } from "../extension/src/lib/patterns.js";
import { BADGE_COLORS } from "../extension/src/lib/status.js";

function createMemoryStorage() {
  const store = new Map();
  return {
    async get(keys) {
      if (typeof keys === "string") {
        return store.has(keys) ? { [keys]: structuredClone(store.get(keys)) } : {};
      }
      const out = {};
      for (const k of Array.isArray(keys) ? keys : Object.keys(keys || {})) {
        if (store.has(k)) out[k] = structuredClone(store.get(k));
      }
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) store.set(k, structuredClone(v));
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) store.delete(k);
    },
  };
}

function createMockChrome({ grantedOrigins = [], openTabs = [] } = {}) {
  const local = createMemoryStorage();
  const session = createMemoryStorage();
  const originsSet = new Set(grantedOrigins);
  let dynamicRules = [];
  let failNextRuleUpdate = false;
  const browsingDataRemovals = [];
  const reloads = [];
  const badges = new Map();
  const removedPermissions = [];
  const tabDocTokens = new Map();
  const makeEvent = () => {
    const listeners = new Set();
    let addCount = 0;
    let removeCount = 0;
    return {
      addListener(fn) {
        listeners.add(fn);
        addCount++;
      },
      removeListener(fn) {
        listeners.delete(fn);
        removeCount++;
      },
      emit(...args) {
        for (const fn of [...listeners]) fn(...args);
      },
      get stats() {
        return { size: listeners.size, addCount, removeCount };
      },
    };
  };

  function hasAccessForUrl(url) {
    const parsed = url ? parseUrlPattern(url) : null;
    return Boolean(parsed?.ok && originPermissionCovers([...originsSet], parsed.permissionOrigin));
  }

  return {
    runtime: {
      id: "test-ext-id",
      getURL: (p) => `chrome-extension://test-ext-id/${p}`,
      onInstalled: makeEvent(),
      onStartup: makeEvent(),
      onMessage: makeEvent(),
    },
    storage: {
      local,
      session,
      sync: {
        get() {
          throw new Error("storage.sync must NEVER be accessed!");
        },
        set() {
          throw new Error("storage.sync must NEVER be accessed!");
        },
      },
    },
    declarativeNetRequest: {
      async getDynamicRules() {
        return structuredClone(dynamicRules);
      },
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        if (failNextRuleUpdate) {
          failNextRuleUpdate = false;
          throw new Error("Regex memory limit exceeded");
        }
        const rm = new Set(removeRuleIds);
        dynamicRules = dynamicRules.filter((r) => !rm.has(r.id));
        dynamicRules.push(...structuredClone(addRules));
      },
    },
    browsingData: {
      async remove(options, dataToRemove) {
        browsingDataRemovals.push({ options, dataToRemove });
      },
    },
    permissions: {
      async getAll() {
        return { origins: [...originsSet], permissions: [] };
      },
      async contains({ origins = [] }) {
        return origins.every((o) => originPermissionCovers([...originsSet], o));
      },
      async remove({ origins = [] }) {
        for (const o of origins) originsSet.delete(o);
        removedPermissions.push(...origins);
        return true;
      },
      onAdded: makeEvent(),
      onRemoved: makeEvent(),
    },
    tabs: {
      async query() {
        // Mirror Chrome's privacy redaction: hide tab.url when host permission is missing
        return openTabs.map((t) => (hasAccessForUrl(t.url) ? structuredClone(t) : { id: t.id }));
      },
      async reload(tabId, opts) {
        reloads.push({ tabId, opts });
      },
      onUpdated: makeEvent(),
      onRemoved: makeEvent(),
    },
    action: {
      async setBadgeText({ tabId, text }) {
        badges.set(tabId, { ...(badges.get(tabId) || {}), text });
      },
      async setBadgeBackgroundColor({ tabId, color }) {
        badges.set(tabId, { ...(badges.get(tabId) || {}), color });
      },
      async setBadgeTextColor({ tabId, color }) {
        badges.set(tabId, { ...(badges.get(tabId) || {}), textColor: color });
      },
      async setTitle({ tabId, title }) {
        badges.set(tabId, { ...(badges.get(tabId) || {}), title });
      },
    },
    webRequest: {
      OnHeadersReceivedOptions: { EXTRA_HEADERS: "extraHeaders" },
      onBeforeRequest: makeEvent(),
      onHeadersReceived: makeEvent(),
      onResponseStarted: makeEvent(),
      onCompleted: makeEvent(),
      onErrorOccurred: makeEvent(),
    },
    scripting: {
      async executeScript({ target, args }) {
        if (Array.isArray(args) && args.length > 0) {
          tabDocTokens.set(target.tabId, args[0]);
          return [{ result: undefined }];
        }
        return [{ result: tabDocTokens.get(target.tabId) || null }];
      },
    },
    _state: {
      getDynamicRules: () => dynamicRules,
      setDynamicRules: (r) => {
        dynamicRules = r;
      },
      setFailNextRuleUpdate: (v) => {
        failNextRuleUpdate = v;
      },
      clearTabDocToken: (tabId) => {
        tabDocTokens.delete(tabId);
      },
      browsingDataRemovals,
      reloads,
      badges,
      originsSet,
      removedPermissions,
    },
  };
}

async function setupController({ policies = [], grantedOrigins = [], openTabs = [], sync = true }) {
  const chrome = createMockChrome({ grantedOrigins, openTabs });
  await chrome.storage.local.set({ policies });
  const ctrl = createController(chrome);
  if (sync) await ctrl.syncRules();
  return { chrome, ctrl };
}

async function simulateLoad(
  ctrl,
  {
    tabId,
    requestId,
    url,
    statusCode = 200,
    headers = [],
    responseStartedHeaders,
    complete = true,
  },
) {
  ctrl.handleBeforeRequest({ tabId, frameId: 0, type: "main_frame", requestId, url });
  ctrl.handleHeadersReceived({
    tabId,
    frameId: 0,
    type: "main_frame",
    requestId,
    url,
    statusCode,
    responseHeaders: headers,
  });
  await ctrl.handleResponseStarted({
    tabId,
    frameId: 0,
    type: "main_frame",
    requestId,
    url,
    statusCode,
    fromCache: false,
    ...(responseStartedHeaders !== undefined ? { responseHeaders: responseStartedHeaders } : {}),
  });
  if (complete) await ctrl.handleTabUpdated(tabId, { status: "complete" }, { id: tabId, url });
}

const TRUSTED_SENDER = {
  id: "test-ext-id",
  url: "chrome-extension://test-ext-id/src/options.html",
};
const POPUP_SENDER = { id: "test-ext-id", url: "chrome-extension://test-ext-id/src/popup.html" };

test("install and startup sync DNR rules, clear SWs for exact origins, and mark restored tabs", async () => {
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://approve.example.net/*", "https://*.wild.example/*"],
    openTabs: [{ id: 1, url: "https://approve.example.net/" }],
    sync: false,
    policies: [
      {
        id: "p1",
        url_pattern: "https://approve.example.net/*",
        policy: "default-src 'none'; script-src 'sha256-abc='; worker-src 'none'",
        enabled: true,
      },
      {
        id: "p2",
        url_pattern: "https://*.wild.example/*",
        policy: "default-src 'none'; worker-src 'none'",
        enabled: true,
      },
      {
        id: "p3",
        url_pattern: "https://disabled.example/*",
        policy: "default-src 'none'",
        enabled: false,
      },
    ],
  });

  await ctrl.handleInstalled();

  const rules = chrome._state.getDynamicRules();
  assert.equal(rules.length, 2);
  assert.equal(rules[0].action.type, "modifyHeaders");
  assert.deepEqual(rules[0].action.responseHeaders, [
    {
      header: "Content-Security-Policy",
      operation: "set",
      value: "default-src 'none'; script-src 'sha256-abc='; worker-src 'none'",
    },
  ]);
  assert.deepEqual(rules[0].condition.resourceTypes, ["main_frame", "sub_frame"]);

  assert.equal(chrome._state.browsingDataRemovals.length, 1);
  assert.deepEqual(chrome._state.browsingDataRemovals[0], {
    options: { origins: ["https://approve.example.net"] },
    dataToRemove: { serviceWorkers: true },
  });

  await ctrl.handleStartup();
  assert.equal(chrome._state.browsingDataRemovals.length, 2);
  assert.equal(chrome._state.badges.get(1).text, "!");
});

test("network fetch badges: OK, SET, DIFF, 302 redirect, and concurrent fast-load serialization", async () => {
  const policyStr = "default-src 'none'; script-src 'sha256-abc='; worker-src 'none'";
  const url = "https://approve.example.net/deploy";
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://approve.example.net/*"],
    policies: [
      { id: "p1", url_pattern: "https://approve.example.net/*", policy: policyStr, enabled: true },
    ],
  });

  // 1. Real network fetch firing responseStarted, completed, loading, and complete concurrently
  ctrl.handleBeforeRequest({ tabId: 1, frameId: 0, type: "main_frame", requestId: "r1", url });
  ctrl.handleHeadersReceived({
    tabId: 1,
    frameId: 0,
    type: "main_frame",
    requestId: "r1",
    url,
    statusCode: 200,
    responseHeaders: [{ name: "Content-Security-Policy", value: policyStr }],
  });
  await Promise.all([
    ctrl.handleResponseStarted({
      tabId: 1,
      frameId: 0,
      type: "main_frame",
      requestId: "r1",
      url,
      statusCode: 200,
      fromCache: false,
    }),
    ctrl.handleCompleted({
      tabId: 1,
      frameId: 0,
      type: "main_frame",
      requestId: "r1",
      url,
      statusCode: 200,
      fromCache: false,
    }),
    ctrl.handleTabUpdated(1, { status: "loading", url }, { id: 1, url }),
    ctrl.handleTabUpdated(1, { status: "complete" }, { id: 1, url }),
  ]);
  assert.equal(chrome._state.badges.get(1).text, "OK");
  assert.equal(chrome._state.badges.get(1).color, BADGE_COLORS.OK);

  // Pure #fragment navigation preserves OK badge
  await ctrl.handleTabUpdated(1, { url: `${url}#details` }, { id: 1, url: `${url}#details` });
  assert.equal(chrome._state.badges.get(1).text, "OK");

  // 2. No server CSP (onResponseStarted also sees pre-DNR []) + mid-navigation { url } while loading -> Blue SET
  await simulateLoad(ctrl, {
    tabId: 2,
    requestId: "r2",
    url,
    headers: [],
    responseStartedHeaders: [],
    complete: false,
  });
  await ctrl.handleTabUpdated(2, { url }, { id: 2, url, status: "loading" });
  await ctrl.handleTabUpdated(2, { status: "complete" }, { id: 2, url, status: "complete" });
  assert.equal(chrome._state.badges.get(2).text, "SET");
  assert.equal(chrome._state.badges.get(2).color, BADGE_COLORS.SET);

  // 3. Second looser server CSP header (onResponseStarted sees same pre-DNR headers) -> Amber DIFF
  const diffHeaders = [
    { name: "Content-Security-Policy", value: policyStr },
    { name: "Content-Security-Policy", value: "default-src *" },
  ];
  await simulateLoad(ctrl, {
    tabId: 3,
    requestId: "r3",
    url,
    headers: diffHeaders,
    responseStartedHeaders: diffHeaders,
  });
  assert.equal(chrome._state.badges.get(3).text, "DIFF");
  assert.equal(chrome._state.badges.get(3).color, BADGE_COLORS.DIFF);

  // 4. 302 redirect followed by 200 matching response -> Green OK
  ctrl.handleBeforeRequest({
    tabId: 4,
    frameId: 0,
    type: "main_frame",
    requestId: "r4",
    url: "https://approve.example.net/old",
  });
  ctrl.handleHeadersReceived({
    tabId: 4,
    frameId: 0,
    type: "main_frame",
    requestId: "r4",
    url: "https://approve.example.net/old",
    statusCode: 302,
    responseHeaders: [],
  });
  ctrl.handleHeadersReceived({
    tabId: 4,
    frameId: 0,
    type: "main_frame",
    requestId: "r4",
    url,
    statusCode: 200,
    responseHeaders: [{ name: "Content-Security-Policy", value: policyStr }],
  });
  await ctrl.handleResponseStarted({
    tabId: 4,
    frameId: 0,
    type: "main_frame",
    requestId: "r4",
    url,
    statusCode: 200,
    fromCache: false,
  });
  await ctrl.handleTabUpdated(4, { status: "complete" }, { id: 4, url });
  assert.equal(chrome._state.badges.get(4).text, "OK");
});

test("badge spoofing defenses: aborted navigation, 204, attachment download, 304, and missing/overridden DNR rule", async () => {
  const policyStr = "default-src 'none'; worker-src 'none'";
  const url = "https://approve.example.net/";
  const matchHeader = [{ name: "Content-Security-Policy", value: policyStr }];
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://approve.example.net/*"],
    policies: [
      { id: "p1", url_pattern: "https://approve.example.net/*", policy: policyStr, enabled: true },
    ],
  });

  // 1. Aborted navigation (window.stop after onResponseStarted) MUST NOT commit OK
  await simulateLoad(ctrl, {
    tabId: 50,
    requestId: "abort1",
    url,
    headers: matchHeader,
    complete: false,
  });
  await ctrl.handleErrorOccurred({
    tabId: 50,
    frameId: 0,
    type: "main_frame",
    requestId: "abort1",
    error: "net::ERR_ABORTED",
  });
  assert.equal(chrome._state.badges.get(50).text, "!");
  await ctrl.handleTabUpdated(50, { status: "complete" }, { id: 50, url });
  assert.equal(chrome._state.badges.get(50).text, "!");

  // 2. 204 No Content MUST NOT grant OK
  await simulateLoad(ctrl, {
    tabId: 51,
    requestId: "nocontent",
    url,
    statusCode: 204,
    headers: matchHeader,
  });
  assert.equal(chrome._state.badges.get(51).text, "!");

  // 3. Content-Disposition: attachment download MUST NOT grant OK
  await simulateLoad(ctrl, {
    tabId: 52,
    requestId: "dl1",
    url,
    headers: [
      ...matchHeader,
      { name: "Content-Disposition", value: 'attachment; filename="x.bin"' },
    ],
  });
  assert.equal(chrome._state.badges.get(52).text, "!");

  // 4. Another extension overrides post-DNR CSP header -> Red !
  await simulateLoad(ctrl, {
    tabId: 53,
    requestId: "ovr1",
    url,
    headers: [{ name: "Content-Security-Policy", value: "default-src 'self'" }],
    responseStartedHeaders: [{ name: "Content-Security-Policy", value: "default-src *" }],
  });
  assert.equal(chrome._state.badges.get(53).text, "!");

  // 5. 304 Not Modified (cached document body) -> fail-closed Red ! (not SET)
  await simulateLoad(ctrl, { tabId: 56, requestId: "r304", url, statusCode: 304, headers: [] });
  assert.equal(chrome._state.badges.get(56).text, "!");

  // 6. DNR rule missing from getDynamicRules() -> Red !
  chrome._state.setDynamicRules([]);
  await simulateLoad(ctrl, { tabId: 54, requestId: "nodnr", url, headers: matchHeader });
  assert.equal(chrome._state.badges.get(54).text, "!");
});

test("history.pushState across path policies drops to Red ! while same-policy SPA stays OK", async () => {
  const looseCsp = "default-src 'self'; worker-src 'none'";
  const strictCsp = "default-src 'none'; script-src 'sha256-abc='; worker-src 'none'";
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://app.example.com/*"],
    policies: [
      { id: "loose", url_pattern: "https://app.example.com/*", policy: looseCsp, enabled: true },
      {
        id: "strict",
        url_pattern: "https://app.example.com/admin/*",
        policy: strictCsp,
        enabled: true,
      },
    ],
  });

  await simulateLoad(ctrl, {
    tabId: 60,
    requestId: "r60",
    url: "https://app.example.com/home",
    headers: [{ name: "Content-Security-Policy", value: looseCsp }],
  });
  assert.equal(chrome._state.badges.get(60).text, "OK");

  // Same-policy SPA pushState (/home -> /about) preserves OK in badge and popup
  const aboutUrl = "https://app.example.com/about";
  await ctrl.handleTabUpdated(60, { url: aboutUrl }, { id: 60, url: aboutUrl });
  assert.equal(chrome._state.badges.get(60).text, "OK");
  const spaPopup = await ctrl.handleMessage(
    { type: "GET_TAB_STATUS", tabId: 60, tabUrl: aboutUrl },
    POPUP_SENDER,
  );
  assert.equal(spaPopup.status.enforced, true);

  // Cross-policy pushState (/about -> /admin/panel) drops immediately to Red !
  const adminUrl = "https://app.example.com/admin/panel";
  await ctrl.handleTabUpdated(60, { url: adminUrl }, { id: 60, url: adminUrl });
  assert.equal(chrome._state.badges.get(60).text, "!");
  assert.equal(chrome._state.badges.get(60).color, BADGE_COLORS.WARN);
});

test("isolated-world docToken preserves OK across iframe loads while dropping SW reload immediately to !", async () => {
  const policyStr = "default-src 'none'; worker-src 'none'";
  const url = "https://approve.example.net/";
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://approve.example.net/*"],
    policies: [
      { id: "p1", url_pattern: "https://approve.example.net/*", policy: policyStr, enabled: true },
    ],
  });

  await simulateLoad(ctrl, {
    tabId: 70,
    requestId: "r70",
    url,
    headers: [{ name: "Content-Security-Policy", value: policyStr }],
  });
  assert.equal(chrome._state.badges.get(70).text, "OK");

  // Child iframe navigates: top docToken intact -> OK stays!
  await ctrl.handleTabUpdated(70, { status: "loading" }, { id: 70, url });
  await ctrl.handleTabUpdated(70, { status: "complete" }, { id: 70, url });
  assert.equal(chrome._state.badges.get(70).text, "OK");

  // SW-intercepted top reload (even right after a sub_frame request) wipes docToken -> drops immediately to !
  ctrl.handleBeforeRequest({
    tabId: 70,
    frameId: 2,
    type: "sub_frame",
    requestId: "sub70",
    url: "https://approve.example.net/ping",
  });
  chrome._state.clearTabDocToken(70);
  await ctrl.handleTabUpdated(70, { status: "loading" }, { id: 70, url });
  assert.equal(chrome._state.badges.get(70).text, "!");
  await ctrl.handleTabUpdated(70, { status: "complete" }, { id: 70, url });
  assert.equal(chrome._state.badges.get(70).text, "!");
});

test("Service Worker interception, bfcache after SW restart, and HTTP cache hits produce Red ! badge", async () => {
  const policyStr = "default-src 'none'; worker-src 'none'";
  const url = "https://approve.example.net/";
  const matchHeader = [{ name: "Content-Security-Policy", value: policyStr }];
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://approve.example.net/*"],
    policies: [
      { id: "p1", url_pattern: "https://approve.example.net/*", policy: policyStr, enabled: true },
    ],
  });

  await simulateLoad(ctrl, { tabId: 10, requestId: "r10", url, headers: matchHeader });
  assert.equal(chrome._state.badges.get(10).text, "OK");

  // SW reload (top document replaced -> docToken gone, NO webRequest) -> Red !
  chrome._state.clearTabDocToken(10);
  await ctrl.handleTabUpdated(10, { status: "loading" }, { id: 10, url });
  assert.equal(chrome._state.badges.get(10).text, "!");
  await ctrl.handleTabUpdated(10, { status: "complete" }, { id: 10, url });
  assert.equal(chrome._state.badges.get(10).text, "!");

  // HTTP cache hit (fromCache: true) -> Red !
  ctrl.handleBeforeRequest({ tabId: 11, frameId: 0, type: "main_frame", requestId: "r11", url });
  await ctrl.handleCompleted({
    tabId: 11,
    frameId: 0,
    type: "main_frame",
    requestId: "r11",
    url,
    statusCode: 200,
    fromCache: true,
  });
  await ctrl.handleTabUpdated(11, { status: "complete" }, { id: 11, url });
  assert.equal(chrome._state.badges.get(11).text, "!");

  // Simulated MV3 SW restart followed by bfcache restore -> Red !
  const ctrlAfterRestart = createController(chrome);
  await simulateLoad(ctrl, { tabId: 12, requestId: "r12", url, headers: matchHeader });
  assert.equal(chrome._state.badges.get(12).text, "OK");
  chrome._state.clearTabDocToken(12);
  await ctrlAfterRestart.handleTabUpdated(12, { status: "complete" }, { id: 12, url });
  assert.equal(chrome._state.badges.get(12).text, "!");
});

test("wildcard pattern deduplicates concurrent SW clears across tabs without reload loops", async () => {
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://*.example.com/*"],
    sync: false,
    policies: [
      {
        id: "w1",
        url_pattern: "https://*.example.com/*",
        policy: "default-src 'none'; worker-src 'none'",
        enabled: true,
      },
    ],
  });
  const subUrl = "https://sub.example.com/page";

  await Promise.all([
    ctrl.handleTabUpdated(20, { status: "loading", url: subUrl }, { id: 20, url: subUrl }),
    ctrl.handleTabUpdated(21, { status: "loading", url: subUrl }, { id: 21, url: subUrl }),
  ]);
  assert.equal(chrome._state.browsingDataRemovals.length, 1);
  assert.deepEqual(chrome._state.browsingDataRemovals[0].options, {
    origins: ["https://sub.example.com"],
  });
  assert.equal(chrome._state.reloads.length, 2);

  await ctrl.handleTabUpdated(20, { status: "loading", url: subUrl }, { id: 20, url: subUrl });
  assert.equal(chrome._state.browsingDataRemovals.length, 1);
  assert.equal(chrome._state.reloads.length, 2);
});

test("security: untrusted senders rejected, CLEAR_SW_FOR_ORIGIN allowlisted, DNR failure surfaced, and pruning respects coverage", async () => {
  const { chrome, ctrl } = await setupController({
    grantedOrigins: ["https://*.keep.example/*", "https://removed.example/*"],
    openTabs: [{ id: 30, url: "https://sub.keep.example/page" }],
    sync: false,
    policies: [
      {
        id: "k1",
        url_pattern: "https://sub.keep.example/*",
        policy: "default-src 'none'",
        enabled: true,
      },
    ],
  });

  // Web page sender MUST be rejected
  assert.equal(
    (
      await ctrl.handleMessage(
        { type: "POLICIES_UPDATED" },
        { id: "test-ext-id", url: "https://evil.example/attack.html" },
      )
    ).ok,
    false,
  );

  // CLEAR_SW_FOR_ORIGIN allowlists only configured exact origins
  assert.equal(
    (
      await ctrl.handleMessage(
        { type: "CLEAR_SW_FOR_ORIGIN", origin: "https://unrelated.example" },
        TRUSTED_SENDER,
      )
    ).ok,
    false,
  );
  assert.equal(
    (
      await ctrl.handleMessage(
        { type: "CLEAR_SW_FOR_ORIGIN", origin: "https://sub.keep.example" },
        TRUSTED_SENDER,
      )
    ).ok,
    true,
  );

  // POLICIES_UPDATED prunes removed.example/* while keeping wildcard *.keep.example/* that covers sub.keep.example/*
  assert.equal(
    (await ctrl.handleMessage({ type: "POLICIES_UPDATED", prunePermissions: true }, TRUSTED_SENDER))
      .ok,
    true,
  );
  assert.deepEqual(chrome._state.removedPermissions, ["https://removed.example/*"]);
  assert.equal(chrome._state.badges.get(30).text, "!");

  // DNR update failure propagates
  chrome._state.setFailNextRuleUpdate(true);
  await assert.rejects(
    () => ctrl.handleMessage({ type: "POLICIES_UPDATED" }, TRUSTED_SENDER),
    /Regex memory limit/,
  );

  // Revoking permission -> popup reports hasPermission: false and Red !
  chrome._state.originsSet.delete("https://*.keep.example/*");
  const popupResp = await ctrl.handleMessage(
    { type: "GET_TAB_STATUS", tabId: 30, tabUrl: "https://sub.keep.example/page" },
    POPUP_SENDER,
  );
  assert.equal(popupResp.ok, true);
  assert.equal(popupResp.matched, true);
  assert.equal(popupResp.status.hasPermission, false);
  assert.equal(popupResp.badge.text, "!");
});

test("runtime permission grant and policy updates rebind webRequest listeners", async () => {
  const { chrome, ctrl } = await setupController({ sync: false });
  ctrl.registerListeners();

  const wrEvents = [
    chrome.webRequest.onBeforeRequest,
    chrome.webRequest.onHeadersReceived,
    chrome.webRequest.onResponseStarted,
    chrome.webRequest.onCompleted,
    chrome.webRequest.onErrorOccurred,
  ];
  for (const ev of wrEvents) {
    assert.deepEqual(ev.stats, { size: 1, addCount: 1, removeCount: 0 });
  }

  chrome.permissions.onAdded.emit({ origins: ["https://example.com/*"] });
  await new Promise((r) => setTimeout(r, 0));
  for (const ev of wrEvents) {
    assert.deepEqual(ev.stats, { size: 1, addCount: 2, removeCount: 1 });
  }

  await ctrl.handleMessage({ type: "POLICIES_UPDATED", originsToClear: [] }, TRUSTED_SENDER);
  for (const ev of wrEvents) {
    assert.deepEqual(ev.stats, { size: 1, addCount: 3, removeCount: 2 });
  }
});
