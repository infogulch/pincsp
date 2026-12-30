// Storage helpers.
// Policies live exclusively in chrome.storage.local (NEVER chrome.storage.sync) so a
// browser-sync account cannot alter enforced policies. Per-tab state lives in storage.session.

const POLICIES_KEY = "policies";
const TAB_STATUS_PREFIX = "tabStatus:";
const CLEARED_WILDCARD_ORIGINS_KEY = "clearedWildcardOrigins";

// Serialize read-modify-write updates to clearedWildcardOrigins per storage instance
const wildcardWriteQueues = new WeakMap();

function enqueueWildcardWrite(storageSession, fn) {
  const prev = wildcardWriteQueues.get(storageSession) || Promise.resolve();
  const next = prev.then(fn, fn);
  wildcardWriteQueues.set(storageSession, next);
  return next;
}

/**
 * @typedef {{ id: string, url_pattern: string, policy: string, enabled: boolean }} PolicyRecord
 * @typedef {{
 *   matched: boolean,
 *   policyId: string,
 *   urlPattern: string,
 *   extensionPolicy: string,
 *   url: string | null,
 *   hasPermission: boolean,
 *   enforced: boolean,
 *   reason: string,
 *   unverifiedKind: string | null,
 *   serverCspStatus: "match" | "missing" | "mismatch" | null,
 *   serverCspReason: string | null,
 *   serverCspHeaders: string[],
 *   fromCache: boolean,
 *   requestId: string | null,
 *   committed: boolean,
 *   docToken: string | null,
 * }} TabStatus
 */

/** @returns {Promise<PolicyRecord[]>} */
export async function getPolicies(storageLocal = chrome.storage.local) {
  const data = await storageLocal.get(POLICIES_KEY);
  return Array.isArray(data[POLICIES_KEY]) ? data[POLICIES_KEY] : [];
}

/** @param {PolicyRecord[]} policies */
export async function savePolicies(policies, storageLocal = chrome.storage.local) {
  await storageLocal.set({ [POLICIES_KEY]: policies });
}

/** @returns {Promise<TabStatus | null>} */
export async function getTabStatus(tabId, storageSession = chrome.storage.session) {
  const key = `${TAB_STATUS_PREFIX}${tabId}`;
  const data = await storageSession.get(key);
  return /** @type {TabStatus | null} */ (data[key] || null);
}

export async function setTabStatus(tabId, status, storageSession = chrome.storage.session) {
  await storageSession.set({ [`${TAB_STATUS_PREFIX}${tabId}`]: status });
}

export async function removeTabStatus(tabId, storageSession = chrome.storage.session) {
  await storageSession.remove(`${TAB_STATUS_PREFIX}${tabId}`);
}

export async function getClearedWildcardOrigins(storageSession = chrome.storage.session) {
  const data = await storageSession.get(CLEARED_WILDCARD_ORIGINS_KEY);
  return new Set(
    Array.isArray(data[CLEARED_WILDCARD_ORIGINS_KEY]) ? data[CLEARED_WILDCARD_ORIGINS_KEY] : [],
  );
}

export function addClearedWildcardOrigin(origin, storageSession = chrome.storage.session) {
  return enqueueWildcardWrite(storageSession, async () => {
    const set = await getClearedWildcardOrigins(storageSession);
    if (!set.has(origin)) {
      set.add(origin);
      await storageSession.set({ [CLEARED_WILDCARD_ORIGINS_KEY]: [...set] });
    }
  });
}

export function resetClearedWildcardOrigins(storageSession = chrome.storage.session) {
  return enqueueWildcardWrite(storageSession, async () => {
    await storageSession.set({ [CLEARED_WILDCARD_ORIGINS_KEY]: [] });
  });
}
