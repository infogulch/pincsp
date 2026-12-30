// PinCSP — Manifest V3 Background Service Worker
//
// 1. Keep declarativeNetRequest dynamic rules synced with chrome.storage.local policies.
// 2. Clear Service Workers on install, startup, policy updates, and wildcard first navigation.
// 3. Verify live main_frame network fetches, active DNR rules, and top-document identity.
// 4. Maintain tamper-proof per-tab badges and respond only to trusted extension pages.

import { checkWorkerRestriction, compareServerCsp } from "./lib/csp.js";
import {
  extractExactOrigin,
  findMatchingPolicy,
  normalizeUrlForMatching,
  originPermissionCovers,
  parseUrlPattern,
} from "./lib/patterns.js";
import { buildDnrRules } from "./lib/rules.js";
import { computeBadge } from "./lib/status.js";
import {
  addClearedWildcardOrigin,
  getClearedWildcardOrigins,
  getPolicies,
  getTabStatus,
  removeTabStatus,
  resetClearedWildcardOrigins,
  setTabStatus,
} from "./lib/storage.js";

function extractCspHeaders(responseHeaders) {
  return (responseHeaders || [])
    .filter(
      (h) => h && typeof h.name === "string" && h.name.toLowerCase() === "content-security-policy",
    )
    .map((h) => (typeof h.value === "string" ? h.value : ""))
    .filter(Boolean);
}

function isAttachmentDownload(responseHeaders) {
  return (responseHeaders || []).some(
    (h) =>
      h &&
      typeof h.name === "string" &&
      h.name.toLowerCase() === "content-disposition" &&
      typeof h.value === "string" &&
      /^\s*attachment\b/i.test(h.value),
  );
}

function isMainFrame(details) {
  return Boolean(
    details && details.tabId >= 0 && details.frameId === 0 && details.type === "main_frame",
  );
}

function missingPermReason(match) {
  return `Site access permission missing for ${match.parsed.permissionOrigin}.`;
}

function makeTabStatus(match, url, overrides = {}) {
  return {
    matched: true,
    policyId: match.policy.id,
    urlPattern: match.policy.url_pattern,
    extensionPolicy: match.policy.policy,
    url,
    hasPermission: true,
    enforced: false,
    reason: "",
    unverifiedKind: null,
    serverCspStatus: null,
    serverCspReason: null,
    serverCspHeaders: [],
    fromCache: false,
    requestId: null,
    committed: false,
    docToken: null,
    ...overrides,
  };
}

export function createController(chromeApi) {
  const storageLocal = chromeApi.storage.local;
  const storageSession = chromeApi.storage.session;

  const inFlightRequests = new Map(); // requestId -> RequestRecord
  const erroredRequests = new Set(); // recently aborted/failed main_frame requestIds
  const latestRequestByTab = new Map(); // tabId -> requestId
  const consumedRequestByTab = new Map(); // tabId -> requestId bound to a completed load
  const inFlightWildcardClears = new Map(); // origin -> Promise<void>
  const tabQueues = new Map(); // tabId -> Promise (per-tab serialization)
  let syncQueue = Promise.resolve();
  let rebindWebRequestListeners = () => {};

  function enqueueSync(fn) {
    const next = syncQueue.then(fn, fn);
    syncQueue = next.catch(() => {});
    return next;
  }

  function enqueueTab(tabId, fn) {
    const prev = tabQueues.get(tabId) || Promise.resolve();
    const next = prev.then(fn, fn);
    const tail = next.catch(() => {});
    tabQueues.set(tabId, tail);
    tail.finally(() => {
      if (tabQueues.get(tabId) === tail) tabQueues.delete(tabId);
    });
    return next;
  }

  function trackErroredRequest(requestId) {
    erroredRequests.add(requestId);
    if (erroredRequests.size > 200) {
      erroredRequests.delete(erroredRequests.values().next().value);
    }
  }

  function getOrCreateRequest(details) {
    let req = inFlightRequests.get(details.requestId);
    if (!req) {
      req = {
        tabId: details.tabId,
        requestId: details.requestId,
        url: details.url,
        serverCspHeaders: [],
        postDnrCspHeaders: null,
        headersReceived: false,
        responseStarted: false,
        ignoredNonCommit: false,
        fromCache: false,
        statusCode: null,
      };
      inFlightRequests.set(details.requestId, req);
    }
    return req;
  }

  // Stamp an unforgeable token into the top document's extension isolated world;
  // also clear it on bfcache restore (pageshow with event.persisted === true).
  async function stampTopDocumentToken(tabId) {
    if (typeof chromeApi.scripting?.executeScript !== "function") return null;
    const token = crypto.randomUUID();
    try {
      await chromeApi.scripting.executeScript({
        target: { tabId, frameIds: [0] },
        func: (t) => {
          /** @type {any} */ (window).__pincspDocToken = t;
          window.addEventListener("pageshow", (e) => {
            if (e.persisted) delete (/** @type {any} */ (window).__pincspDocToken);
          });
        },
        args: [token],
      });
      return token;
    } catch {
      return null;
    }
  }

  async function isSameVerifiedTopDocument(tabId, expectedToken) {
    if (!expectedToken || typeof chromeApi.scripting?.executeScript !== "function") return false;
    try {
      const results = await chromeApi.scripting.executeScript({
        target: { tabId, frameIds: [0] },
        func: () => /** @type {any} */ (window).__pincspDocToken || null,
      });
      return results?.[0]?.result === expectedToken;
    } catch {
      return false;
    }
  }

  async function applyBadge(tabId, status) {
    const badge = computeBadge(status);
    try {
      await chromeApi.action.setBadgeText({ tabId, text: badge.text });
      if (badge.color) {
        await chromeApi.action.setBadgeBackgroundColor({ tabId, color: badge.color });
        if (typeof chromeApi.action.setBadgeTextColor === "function") {
          await chromeApi.action.setBadgeTextColor({ tabId, color: "#ffffff" });
        }
      }
      await chromeApi.action.setTitle({ tabId, title: badge.title });
    } catch {
      // Tab may have closed between event and badge update; ignore.
    }
  }

  async function commitTabStatus(tabId, status) {
    await setTabStatus(tabId, status, storageSession);
    await applyBadge(tabId, status);
    return status;
  }

  async function clearTabState(tabId) {
    await removeTabStatus(tabId, storageSession);
    await applyBadge(tabId, null);
  }

  async function clearTabStateIfPresent(tabId) {
    if (await getTabStatus(tabId, storageSession)) {
      await clearTabState(tabId);
    }
  }

  async function getGrantedOrigins() {
    try {
      const perms = await chromeApi.permissions.getAll();
      return Array.isArray(perms?.origins) ? perms.origins : [];
    } catch {
      return [];
    }
  }

  async function hasOriginPermission(permissionOrigin) {
    try {
      if (await chromeApi.permissions.contains({ origins: [permissionOrigin] })) return true;
    } catch {
      // Fall back to getAll check below
    }
    return originPermissionCovers(await getGrantedOrigins(), permissionOrigin);
  }

  async function isDnrRuleActiveForMatch(match) {
    try {
      const rules = await chromeApi.declarativeNetRequest.getDynamicRules();
      return rules.some(
        (r) =>
          r?.action?.type === "modifyHeaders" &&
          r?.condition?.regexFilter === match.parsed.regexFilter &&
          Array.isArray(r.action.responseHeaders) &&
          r.action.responseHeaders.some(
            (h) =>
              h.header.toLowerCase() === "content-security-policy" &&
              h.operation === "set" &&
              h.value === match.policy.policy,
          ),
      );
    } catch {
      return false;
    }
  }

  function syncRules() {
    return enqueueSync(async () => {
      const policies = await getPolicies(storageLocal);
      const existing = await chromeApi.declarativeNetRequest.getDynamicRules();
      const addRules = buildDnrRules(policies);
      await chromeApi.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: existing.map((r) => r.id),
        addRules,
      });
      return { removed: existing.length, added: addRules.length };
    });
  }

  async function clearServiceWorkersForOrigins(origins) {
    const unique = [...new Set((origins || []).filter(Boolean))];
    if (unique.length === 0) return false;
    await chromeApi.browsingData.remove({ origins: unique }, { serviceWorkers: true });
    return true;
  }

  function collectExactOrigins(policies) {
    const origins = [];
    for (const p of policies) {
      if (!p?.enabled) continue;
      const parsed = parseUrlPattern(p.url_pattern);
      if (parsed.ok && parsed.exactOrigin) origins.push(parsed.exactOrigin);
    }
    return [...new Set(origins)];
  }

  async function clearAllConfiguredServiceWorkers() {
    const policies = await getPolicies(storageLocal);
    await clearServiceWorkersForOrigins(collectExactOrigins(policies));
    await resetClearedWildcardOrigins(storageSession);
  }

  // Deduplicate concurrent wildcard SW clears via a shared promise so every concurrent
  // tab on the same origin awaits completion cleanly and reloads once.
  async function ensureWildcardOriginCleared(origin) {
    if (!origin) return false;

    const existingPromise = inFlightWildcardClears.get(origin);
    if (existingPromise) {
      await existingPromise;
      return true;
    }

    if ((await getClearedWildcardOrigins(storageSession)).has(origin)) {
      return false;
    }

    // Re-check after await to prevent concurrent-tab TOCTOU races
    const racedPromise = inFlightWildcardClears.get(origin);
    if (racedPromise) {
      await racedPromise;
      return true;
    }

    const clearPromise = (async () => {
      await clearServiceWorkersForOrigins([origin]);
      await addClearedWildcardOrigin(origin, storageSession);
    })();
    inFlightWildcardClears.set(origin, clearPromise);

    try {
      await clearPromise;
    } finally {
      inFlightWildcardClears.delete(origin);
    }
    return true;
  }

  async function pruneUnusedPermissions() {
    const policies = await getPolicies(storageLocal);
    const needed = [];
    for (const p of policies) {
      const parsed = parseUrlPattern(p.url_pattern);
      if (parsed.ok) needed.push(parsed.permissionOrigin);
    }
    const granted = await getGrantedOrigins();
    const unused = granted.filter(
      (origin) => !needed.some((req) => origin === req || originPermissionCovers([origin], req)),
    );
    if (unused.length > 0) {
      try {
        await chromeApi.permissions.remove({ origins: unused });
      } catch {
        // Ignore if browser declines removing a specific origin pattern.
      }
    }
  }

  async function refreshOpenTabsAfterPolicyChange() {
    const policies = await getPolicies(storageLocal);
    let tabs = [];
    try {
      tabs = await chromeApi.tabs.query({});
    } catch {
      return;
    }

    for (const tab of tabs) {
      if (typeof tab.id !== "number") continue;
      await enqueueTab(tab.id, async () => {
        const match = tab.url ? findMatchingPolicy(policies, tab.url) : null;
        if (!match) {
          await clearTabStateIfPresent(tab.id);
          return;
        }

        const hasPerm = await hasOriginPermission(match.parsed.permissionOrigin);
        const existing = await getTabStatus(tab.id, storageSession);
        if (
          hasPerm &&
          existing?.enforced &&
          existing.policyId === match.policy.id &&
          existing.extensionPolicy === match.policy.policy &&
          normalizeUrlForMatching(existing.url) === normalizeUrlForMatching(tab.url)
        ) {
          await applyBadge(tab.id, existing);
          return;
        }

        await commitTabStatus(
          tab.id,
          makeTabStatus(match, tab.url, {
            hasPermission: hasPerm,
            reason: hasPerm
              ? "Policy was added or changed after this tab loaded. Reload to enforce."
              : missingPermReason(match),
            unverifiedKind: hasPerm ? "preexisting_tab" : "no_permission",
          }),
        );
      });
    }
  }

  // Must be called inside enqueueTab(req.tabId, ...).
  async function evaluateNetworkRequest(req) {
    if (!req || req.tabId < 0 || req.ignoredNonCommit || erroredRequests.has(req.requestId)) return;

    const match = findMatchingPolicy(await getPolicies(storageLocal), req.url);
    if (!match) return;

    if (!(await hasOriginPermission(match.parsed.permissionOrigin))) {
      await commitTabStatus(
        req.tabId,
        makeTabStatus(match, req.url, {
          hasPermission: false,
          reason: missingPermReason(match),
          unverifiedKind: "no_permission",
          fromCache: req.fromCache,
          requestId: req.requestId,
        }),
      );
      return;
    }

    if (!(await isDnrRuleActiveForMatch(match))) {
      await commitTabStatus(
        req.tabId,
        makeTabStatus(match, req.url, {
          reason:
            "DeclarativeNetRequest rule is not active for this policy. Re-save the policy on the Options page.",
          unverifiedKind: "dnr_not_active",
          serverCspHeaders: req.serverCspHeaders,
          fromCache: Boolean(req.fromCache),
          requestId: req.requestId,
        }),
      );
      return;
    }

    if (req.fromCache || !req.headersReceived || req.statusCode === 304) {
      const is304 = req.statusCode === 304;
      await commitTabStatus(
        req.tabId,
        makeTabStatus(match, req.url, {
          reason: is304
            ? "Loaded via 304 Not Modified (cached document body); reload bypassing cache to verify live network enforcement."
            : req.fromCache
              ? "Loaded from browser HTTP cache instead of a live network fetch. Reload bypassing cache to verify."
              : "No HTTP response headers received from the network for this load.",
          unverifiedKind: "http_cache",
          serverCspHeaders: req.serverCspHeaders,
          fromCache: Boolean(req.fromCache || is304),
          requestId: req.requestId,
        }),
      );
      return;
    }

    // Chrome hides DNR modifyHeaders edits from webRequest observers (Chromium issue 41489604),
    // so onResponseStarted often reports the same pre-DNR headers as onHeadersReceived. Only flag
    // an override when onResponseStarted exposes modified headers that differ from serverCspHeaders
    // AND still do not match our policy.
    if (Array.isArray(req.postDnrCspHeaders)) {
      const sameAsServer =
        req.postDnrCspHeaders.length === req.serverCspHeaders.length &&
        req.postDnrCspHeaders.every((v, i) => v === req.serverCspHeaders[i]);
      if (
        !sameAsServer &&
        compareServerCsp(req.postDnrCspHeaders, match.policy.policy).status !== "match"
      ) {
        await commitTabStatus(
          req.tabId,
          makeTabStatus(match, req.url, {
            reason:
              "Response CSP header after declarativeNetRequest does not match your policy (another extension may have overridden or removed it).",
            unverifiedKind: "dnr_overridden",
            serverCspHeaders: req.serverCspHeaders,
            requestId: req.requestId,
          }),
        );
        return;
      }
    }

    // Re-check errored set after awaits in case navigation was aborted mid-evaluation
    if (erroredRequests.has(req.requestId)) return;

    const cmp = compareServerCsp(req.serverCspHeaders, match.policy.policy);
    const workerNote = checkWorkerRestriction(match.policy.policy).restricted
      ? ""
      : " (Policy does not set worker-src 'none'.)";

    await commitTabStatus(
      req.tabId,
      makeTabStatus(match, req.url, {
        enforced: true,
        reason: `Main-frame HTML fetched live from the network with DNR rule active.${workerNote}`,
        serverCspStatus: cmp.status,
        serverCspReason: cmp.reason,
        serverCspHeaders: req.serverCspHeaders,
        requestId: req.requestId,
      }),
    );
  }

  // --- Event Handlers ---

  async function initLifecycle() {
    await syncRules();
    await clearAllConfiguredServiceWorkers();
    await refreshOpenTabsAfterPolicyChange();
  }

  function handleBeforeRequest(details) {
    if (details.tabId < 0) return;

    if (details.type === "sub_frame") {
      // Proactively clear Service Workers for wildcard-matched sub_frame origins
      getPolicies(storageLocal)
        .then((policies) => {
          const match = findMatchingPolicy(policies, details.url);
          if (match?.parsed.isWildcardHost) {
            const origin = extractExactOrigin(details.url);
            if (origin) return ensureWildcardOriginCleared(origin);
          }
          return undefined;
        })
        .catch(() => {});
      return;
    }

    if (!isMainFrame(details)) return;
    inFlightRequests.delete(details.requestId);
    getOrCreateRequest(details);
    latestRequestByTab.set(details.tabId, details.requestId);
  }

  function handleHeadersReceived(details) {
    if (!isMainFrame(details)) return;
    // Ignore 3xx redirects (except 304 Not Modified); the final document response follows.
    if (details.statusCode >= 300 && details.statusCode < 400 && details.statusCode !== 304) return;

    const req = getOrCreateRequest(details);
    // 204/205 and attachment downloads never commit a new document
    if (
      details.statusCode === 204 ||
      details.statusCode === 205 ||
      isAttachmentDownload(details.responseHeaders)
    ) {
      req.ignoredNonCommit = true;
      if (latestRequestByTab.get(details.tabId) === details.requestId) {
        latestRequestByTab.delete(details.tabId);
      }
      return;
    }

    req.url = details.url;
    req.statusCode = details.statusCode;
    req.serverCspHeaders = extractCspHeaders(details.responseHeaders);
    req.headersReceived = true;
    req.ignoredNonCommit = false;
    latestRequestByTab.set(details.tabId, details.requestId);
  }

  function handleResponseStarted(details) {
    if (!isMainFrame(details)) return Promise.resolve();
    const req = getOrCreateRequest(details);
    if (req.ignoredNonCommit || erroredRequests.has(details.requestId)) return Promise.resolve();

    req.url = details.url;
    req.statusCode = details.statusCode;
    req.fromCache = Boolean(details.fromCache);
    req.responseStarted = true;
    if (Array.isArray(details.responseHeaders)) {
      req.postDnrCspHeaders = extractCspHeaders(details.responseHeaders);
    }
    latestRequestByTab.set(details.tabId, details.requestId);
    return enqueueTab(details.tabId, () => evaluateNetworkRequest(req));
  }

  function handleCompleted(details) {
    if (!isMainFrame(details)) return Promise.resolve();
    const req = getOrCreateRequest(details);
    inFlightRequests.delete(details.requestId);
    if (req.ignoredNonCommit || erroredRequests.has(details.requestId)) return Promise.resolve();

    req.url = details.url;
    req.statusCode = details.statusCode;
    req.fromCache = Boolean(details.fromCache);
    return !req.responseStarted || req.fromCache
      ? enqueueTab(details.tabId, () => evaluateNetworkRequest(req))
      : Promise.resolve();
  }

  function handleErrorOccurred(details) {
    if (details?.requestId) inFlightRequests.delete(details.requestId);
    if (!isMainFrame(details)) return Promise.resolve();

    trackErroredRequest(details.requestId);
    if (latestRequestByTab.get(details.tabId) === details.requestId) {
      latestRequestByTab.delete(details.tabId);
    }

    // Invalidate any uncommitted status written by handleResponseStarted for this aborted request
    return enqueueTab(details.tabId, async () => {
      const status = await getTabStatus(details.tabId, storageSession);
      if (status && status.requestId === details.requestId && !status.committed) {
        await commitTabStatus(details.tabId, {
          ...status,
          enforced: false,
          reason: "Navigation was aborted before committing. Reload to verify enforcement.",
          unverifiedKind: "navigation_aborted",
          requestId: null,
          committed: false,
          docToken: null,
        });
      }
    });
  }

  function handleTabUpdated(tabId, changeInfo, tab) {
    return enqueueTab(tabId, async () => {
      const tabUrl = changeInfo.url || tab?.url;
      if (!tabUrl) {
        if (changeInfo.status === "loading") await clearTabStateIfPresent(tabId);
        return;
      }

      const match = findMatchingPolicy(await getPolicies(storageLocal), tabUrl);
      if (!match) {
        await clearTabStateIfPresent(tabId);
        return;
      }

      if (match.parsed.isWildcardHost) {
        const origin = extractExactOrigin(tabUrl);
        if (origin && (await ensureWildcardOriginCleared(origin))) {
          await clearTabState(tabId);
          await chromeApi.tabs.reload(tabId, { bypassCache: true });
          return;
        }
      }

      const normalizedTabUrl = normalizeUrlForMatching(tabUrl);
      const existing = await getTabStatus(tabId, storageSession);

      // URL-only updates on an already-loaded document (#fragment or History API pushState/replaceState).
      // Ignore while tab.status === "loading" so mid-navigation URL updates do not clobber live fetches.
      if (!changeInfo.status && changeInfo.url) {
        if (tab?.status === "loading") return;
        if (
          existing?.enforced &&
          existing.policyId === match.policy.id &&
          existing.extensionPolicy === match.policy.policy
        ) {
          if (existing.url !== tabUrl) {
            await setTabStatus(tabId, { ...existing, url: tabUrl }, storageSession);
          }
          return;
        }

        const hasPerm = await hasOriginPermission(match.parsed.permissionOrigin);
        await commitTabStatus(
          tabId,
          makeTabStatus(match, tabUrl, {
            hasPermission: hasPerm,
            reason: hasPerm
              ? "URL changed via History API without loading under this policy. Reload to enforce."
              : missingPermReason(match),
            unverifiedKind: hasPerm ? "history_navigation" : "no_permission",
          }),
        );
        return;
      }

      if (changeInfo.status === "loading") {
        const latestReqId = latestRequestByTab.get(tabId);
        const hasFreshRequest = Boolean(
          latestReqId &&
            latestReqId !== consumedRequestByTab.get(tabId) &&
            !erroredRequests.has(latestReqId),
        );

        if (!hasFreshRequest && existing?.enforced) {
          const sameDoc =
            !changeInfo.url &&
            existing.committed &&
            existing.policyId === match.policy.id &&
            normalizeUrlForMatching(existing.url) === normalizedTabUrl &&
            (await isSameVerifiedTopDocument(tabId, existing.docToken));
          if (sameDoc) return;

          await commitTabStatus(tabId, {
            ...existing,
            url: tabUrl,
            enforced: false,
            reason: "No network fetch observed for this load (possible Service Worker or cache).",
            unverifiedKind: "service_worker_or_cache",
            requestId: null,
            committed: false,
            docToken: null,
          });
        }
        return;
      }

      if (changeInfo.status === "complete") {
        const consumedReqId = consumedRequestByTab.get(tabId);
        const hasVerifiedFreshLoad =
          existing?.enforced &&
          !existing.committed &&
          existing.policyId === match.policy.id &&
          normalizeUrlForMatching(existing.url) === normalizedTabUrl &&
          existing.requestId &&
          !erroredRequests.has(existing.requestId) &&
          existing.requestId !== consumedReqId;

        if (hasVerifiedFreshLoad) {
          consumedRequestByTab.set(tabId, existing.requestId);
          const docToken = await stampTopDocumentToken(tabId);
          await commitTabStatus(tabId, { ...existing, committed: true, docToken });
          return;
        }

        // Preserve verified status if the top-level Document is provably unchanged (child iframe load)
        if (
          !changeInfo.url &&
          existing?.enforced &&
          existing.committed &&
          existing.policyId === match.policy.id &&
          normalizeUrlForMatching(existing.url) === normalizedTabUrl &&
          (await isSameVerifiedTopDocument(tabId, existing.docToken))
        ) {
          await applyBadge(tabId, existing);
          return;
        }

        const hasPerm = await hasOriginPermission(match.parsed.permissionOrigin);
        const wasHttpCache = Boolean(
          existing?.fromCache && existing.requestId && existing.requestId !== consumedReqId,
        );
        if (wasHttpCache) consumedRequestByTab.set(tabId, existing.requestId);

        const preservedDnrFailure =
          existing?.unverifiedKind === "dnr_not_active" ||
          existing?.unverifiedKind === "dnr_overridden";

        await commitTabStatus(
          tabId,
          makeTabStatus(match, tabUrl, {
            hasPermission: hasPerm,
            reason: !hasPerm
              ? missingPermReason(match)
              : wasHttpCache
                ? existing.reason
                : preservedDnrFailure
                  ? existing.reason
                  : "No live network fetch observed on this load (served by a Service Worker, back/forward cache, or before policy was active).",
            unverifiedKind: !hasPerm
              ? "no_permission"
              : wasHttpCache
                ? "http_cache"
                : preservedDnrFailure
                  ? existing.unverifiedKind
                  : "service_worker_or_cache",
            fromCache: wasHttpCache,
          }),
        );
      }
    });
  }

  function handleTabRemoved(tabId) {
    latestRequestByTab.delete(tabId);
    consumedRequestByTab.delete(tabId);
    return enqueueTab(tabId, () => removeTabStatus(tabId, storageSession));
  }

  async function handlePermissionsChanged() {
    rebindWebRequestListeners();
    await syncRules();
    await refreshOpenTabsAfterPolicyChange();
  }

  function isTrustedSender(sender) {
    return Boolean(
      sender &&
        sender.id === chromeApi.runtime.id &&
        typeof sender.url === "string" &&
        sender.url.startsWith(chromeApi.runtime.getURL("")),
    );
  }

  async function handleMessage(message, sender) {
    if (!isTrustedSender(sender)) return { ok: false, error: "Untrusted sender." };
    if (!message || typeof message.type !== "string")
      return { ok: false, error: "Invalid message." };

    switch (message.type) {
      case "POLICIES_UPDATED": {
        rebindWebRequestListeners();
        await syncRules();
        const policies = await getPolicies(storageLocal);
        const originsToClear = Array.isArray(message.originsToClear)
          ? message.originsToClear
          : collectExactOrigins(policies);
        await clearServiceWorkersForOrigins(originsToClear);
        if (message.resetWildcards === true) await resetClearedWildcardOrigins(storageSession);
        if (message.prunePermissions) await pruneUnusedPermissions();
        await refreshOpenTabsAfterPolicyChange();
        return { ok: true };
      }

      case "CLEAR_SW_FOR_ORIGIN": {
        if (typeof message.origin !== "string" || !message.origin) {
          return { ok: false, error: "Missing origin." };
        }
        const policies = await getPolicies(storageLocal);
        const allowed = policies.some((p) => {
          const parsed = parseUrlPattern(p?.url_pattern);
          return parsed.ok && parsed.exactOrigin === message.origin;
        });
        if (!allowed) return { ok: false, error: "Origin does not match any configured policy." };
        await clearServiceWorkersForOrigins([message.origin]);
        return { ok: true };
      }

      case "CLEAR_SW_AND_RELOAD": {
        rebindWebRequestListeners();
        const { tabId, origin } = message;
        if (typeof origin === "string" && origin) {
          await clearServiceWorkersForOrigins([origin]);
          await addClearedWildcardOrigin(origin, storageSession);
        }
        if (typeof tabId === "number") {
          await enqueueTab(tabId, async () => {
            await clearTabState(tabId);
            await chromeApi.tabs.reload(tabId, { bypassCache: true });
          });
        }
        return { ok: true };
      }

      case "GET_TAB_STATUS": {
        const { tabId, tabUrl } = message;
        const resolveStatus = async () => {
          const policies = await getPolicies(storageLocal);
          const stored =
            typeof tabId === "number" ? await getTabStatus(tabId, storageSession) : null;
          const effectiveUrl = tabUrl || stored?.url || null;
          const match = effectiveUrl ? findMatchingPolicy(policies, effectiveUrl) : null;

          if (!match) {
            return { ok: true, matched: false, status: null, policyCount: policies.length };
          }

          const hasPerm = await hasOriginPermission(match.parsed.permissionOrigin);
          let status = stored;
          if (
            !status?.matched ||
            status.policyId !== match.policy.id ||
            (effectiveUrl &&
              normalizeUrlForMatching(status.url) !== normalizeUrlForMatching(effectiveUrl)) ||
            status.hasPermission !== hasPerm
          ) {
            status = makeTabStatus(match, effectiveUrl, {
              hasPermission: hasPerm,
              reason: hasPerm
                ? "No live network fetch observed on this load (served by a Service Worker, cache, or loaded before the policy was active)."
                : missingPermReason(match),
              unverifiedKind: hasPerm ? "service_worker_or_cache" : "no_permission",
            });
            if (typeof tabId === "number") await commitTabStatus(tabId, status);
          }

          return {
            ok: true,
            matched: true,
            status,
            badge: computeBadge(status),
            permissionOrigin: match.parsed.permissionOrigin,
            exactOrigin: extractExactOrigin(effectiveUrl),
            policyCount: policies.length,
          };
        };

        return typeof tabId === "number" ? enqueueTab(tabId, resolveStatus) : resolveStatus();
      }

      default:
        return { ok: false, error: `Unknown message type: ${message.type}` };
    }
  }

  function registerListeners() {
    // Non-blocking Chrome event listeners (especially chrome.webRequest) expect void/undefined
    // returns; never return a Promise directly to Chrome's event dispatcher.
    const fire =
      (fn) =>
      (...args) => {
        fn(...args).catch(() => {});
      };

    chromeApi.runtime.onInstalled.addListener(fire(initLifecycle));
    chromeApi.runtime.onStartup.addListener(fire(initLifecycle));

    const mainAndSubFilter = {
      urls: ["http://*/*", "https://*/*"],
      types: ["main_frame", "sub_frame"],
    };
    const mainOnlyFilter = { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] };
    const headersSpec = ["responseHeaders"];
    if (chromeApi.webRequest.OnHeadersReceivedOptions?.EXTRA_HEADERS) {
      headersSpec.push(chromeApi.webRequest.OnHeadersReceivedOptions.EXTRA_HEADERS);
    }

    const onBeforeRequestListener = (d) => {
      handleBeforeRequest(d);
    };
    const onHeadersReceivedListener = (d) => {
      handleHeadersReceived(d);
    };
    const onResponseStartedListener = fire(handleResponseStarted);
    const onCompletedListener = fire(handleCompleted);
    const onErrorOccurredListener = fire(handleErrorOccurred);

    // Chrome does not always attach pre-existing webRequest listeners to origins granted
    // later via optional_host_permissions until the listeners are re-added (or the SW restarts).
    const bindWebRequestListeners = (rebind) => {
      const wr = chromeApi.webRequest;
      if (rebind) {
        wr.onBeforeRequest.removeListener?.(onBeforeRequestListener);
        wr.onHeadersReceived.removeListener?.(onHeadersReceivedListener);
        wr.onResponseStarted.removeListener?.(onResponseStartedListener);
        wr.onCompleted.removeListener?.(onCompletedListener);
        wr.onErrorOccurred.removeListener?.(onErrorOccurredListener);
      }
      wr.onBeforeRequest.addListener(onBeforeRequestListener, mainAndSubFilter);
      wr.onHeadersReceived.addListener(onHeadersReceivedListener, mainOnlyFilter, headersSpec);
      wr.onResponseStarted.addListener(onResponseStartedListener, mainOnlyFilter, headersSpec);
      wr.onCompleted.addListener(onCompletedListener, mainOnlyFilter);
      wr.onErrorOccurred.addListener(onErrorOccurredListener, mainOnlyFilter);
    };

    rebindWebRequestListeners = () => bindWebRequestListeners(true);
    bindWebRequestListeners(false);

    chromeApi.tabs.onUpdated.addListener(fire(handleTabUpdated));
    chromeApi.tabs.onRemoved.addListener(fire(handleTabRemoved));
    chromeApi.permissions.onRemoved?.addListener(fire(handlePermissionsChanged));
    chromeApi.permissions.onAdded?.addListener(fire(handlePermissionsChanged));

    chromeApi.runtime.onMessage.addListener((message, sender, sendResponse) => {
      handleMessage(message, sender)
        .then(sendResponse)
        .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));
      return true;
    });
  }

  return {
    registerListeners,
    syncRules,
    handleInstalled: initLifecycle,
    handleStartup: initLifecycle,
    handleBeforeRequest,
    handleHeadersReceived,
    handleResponseStarted,
    handleCompleted,
    handleErrorOccurred,
    handleTabUpdated,
    handleMessage,
  };
}

if (typeof chrome !== "undefined" && chrome?.runtime?.id) {
  createController(chrome).registerListeners();
}
