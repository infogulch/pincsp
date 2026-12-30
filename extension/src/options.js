// Options page for managing PinCSP policy records in chrome.storage.local.

import { checkWorkerRestriction, validateCsp } from "./lib/csp.js";
import { originPermissionCovers, parseUrlPattern } from "./lib/patterns.js";
import { getPolicies, savePolicies } from "./lib/storage.js";

const form = /** @type {HTMLFormElement} */ (document.getElementById("policyForm"));
const formHeading = document.getElementById("formHeading");
const editingIdInput = /** @type {HTMLInputElement} */ (document.getElementById("editingId"));
const urlPatternInput = /** @type {HTMLInputElement} */ (document.getElementById("urlPattern"));
const patternHint = document.getElementById("patternHint");
const policyTextInput = /** @type {HTMLTextAreaElement} */ (document.getElementById("policyText"));
const enabledCheckbox = /** @type {HTMLInputElement} */ (
  document.getElementById("enabledCheckbox")
);
const workerHint = document.getElementById("workerHint");
const formError = document.getElementById("formError");
const formSuccess = document.getElementById("formSuccess");
const saveBtn = document.getElementById("saveBtn");
const cancelEditBtn = document.getElementById("cancelEditBtn");
const policyListEl = document.getElementById("policyList");
const policyCountEl = document.getElementById("policyCount");
const exportBtn = document.getElementById("exportBtn");
const importBtn = document.getElementById("importBtn");
const importInput = /** @type {HTMLInputElement} */ (document.getElementById("importInput"));

let cachedPolicies = [];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function actionBtn(text, variant, onClick, title) {
  const btn = el("button", `btn btn-small btn-${variant}`, text);
  btn.type = "button";
  if (title) btn.title = title;
  btn.addEventListener("click", onClick);
  return btn;
}

function showError(msg) {
  formError.textContent = msg;
  formError.classList.remove("hidden");
  formSuccess.classList.add("hidden");
}

function showSuccess(msg) {
  formSuccess.textContent = msg;
  formSuccess.classList.remove("hidden");
  formError.classList.add("hidden");
}

function clearMessages() {
  formError.classList.add("hidden");
  formSuccess.classList.add("hidden");
}

function updatePatternHint() {
  const parsed = parseUrlPattern(urlPatternInput.value.trim());
  if (!parsed.ok || parsed.hasWildcardPath) {
    patternHint.classList.add("hidden");
    return;
  }
  const hostPort = `${parsed.scheme}://${parsed.host}${parsed.port ? `:${parsed.port}` : ""}`;
  patternHint.textContent =
    parsed.path === "/"
      ? `Note: "${parsed.pattern}" matches only the root page "/". Use "${hostPort}/*" to match all paths on this host.`
      : `Note: "${parsed.pattern}" matches only "${parsed.path}" (and its query strings). Add "/*" if you want to cover sub-paths too.`;
  patternHint.classList.remove("hidden");
}

function updateWorkerHint() {
  const raw = policyTextInput.value.trim();
  workerHint.classList.toggle("hidden", !raw || checkWorkerRestriction(raw).restricted);
}

function resetForm() {
  editingIdInput.value = "";
  urlPatternInput.value = "";
  policyTextInput.value = "";
  enabledCheckbox.checked = true;
  formHeading.textContent = "Add Policy";
  saveBtn.textContent = "Save Policy";
  cancelEditBtn.classList.add("hidden");
  updatePatternHint();
  updateWorkerHint();
}

async function notifyBackground(payload) {
  try {
    const resp = await chrome.runtime.sendMessage(payload);
    return resp?.ok ? resp : { ok: false, error: resp?.error || "Background rule sync failed." };
  } catch (err) {
    return { ok: false, error: err?.message || "Failed to contact background service worker." };
  }
}

// IMPORTANT: Must be invoked synchronously inside a user-gesture handler BEFORE any await.
async function requestOriginPermission(permissionOrigin, deniedMessage) {
  try {
    const granted = await chrome.permissions.request({ origins: [permissionOrigin] });
    if (!granted) {
      showError(deniedMessage);
      return false;
    }
    return true;
  } catch (err) {
    showError(
      `Failed to request site access for ${permissionOrigin}: ${err?.message || String(err)}`,
    );
    return false;
  }
}

async function commitPolicyUpdate(prevPolicies, nextPolicies, syncOpts) {
  await savePolicies(nextPolicies);
  const resp = await notifyBackground({ type: "POLICIES_UPDATED", ...syncOpts });
  if (!resp.ok) {
    await savePolicies(prevPolicies);
    await notifyBackground({ type: "POLICIES_UPDATED", originsToClear: [], resetWildcards: false });
  }
  return resp;
}

async function checkDnrRegexSupport(regexFilter) {
  if (typeof chrome.declarativeNetRequest?.isRegexSupported !== "function") return { ok: true };
  try {
    const res = await chrome.declarativeNetRequest.isRegexSupported({
      regex: regexFilter,
      isCaseSensitive: true,
    });
    return res?.isSupported
      ? { ok: true }
      : {
          ok: false,
          error: `Chrome rejected this URL pattern's DNR regex (${res?.reason || "unsupported"}). Simplify the pattern.`,
        };
  } catch (err) {
    return { ok: false, error: `Failed to validate DNR regex: ${err?.message || String(err)}` };
  }
}

async function getGrantedOrigins() {
  try {
    const perms = await chrome.permissions.getAll();
    return Array.isArray(perms?.origins) ? perms.origins : [];
  } catch {
    return [];
  }
}

async function renderPolicies() {
  const [policies, grantedOrigins] = await Promise.all([getPolicies(), getGrantedOrigins()]);
  cachedPolicies = policies;
  policyCountEl.textContent = String(policies.length);
  policyListEl.textContent = "";

  if (policies.length === 0) {
    policyListEl.appendChild(
      el(
        "div",
        "empty-state",
        "No policies configured yet. Add a URL pattern and CSP above to start enforcing.",
      ),
    );
    return;
  }

  for (const record of policies) {
    const parsed = parseUrlPattern(record.url_pattern);
    const hasPerm = parsed.ok && originPermissionCovers(grantedOrigins, parsed.permissionOrigin);
    const workerRestricted = checkWorkerRestriction(record.policy).restricted;

    const card = el("article", `policy-item${record.enabled ? "" : " disabled"}`);
    const top = el("div", "policy-top");
    const titleGroup = el("div", "policy-title");

    const toggleLabel = el("label", "checkbox-label");
    toggleLabel.title = record.enabled ? "Disable policy" : "Enable policy";
    const toggle = document.createElement("input");
    toggle.type = "checkbox";
    toggle.checked = Boolean(record.enabled);
    toggle.addEventListener("change", () => handleToggle(record.id, toggle));
    toggleLabel.appendChild(toggle);
    titleGroup.appendChild(toggleLabel);

    titleGroup.appendChild(el("span", "pattern-text mono", record.url_pattern));

    if (parsed.ok && parsed.isWildcardHost) {
      const wcBadge = el("span", "badge badge-neutral", "wildcard");
      wcBadge.title = "Service workers are cleared on first matching navigation + reload.";
      titleGroup.appendChild(wcBadge);
    }

    titleGroup.appendChild(
      el(
        "span",
        hasPerm ? "badge badge-ok" : "badge badge-err",
        hasPerm ? "Access granted" : "Access needed",
      ),
    );

    if (!workerRestricted) {
      const wBadge = el("span", "badge badge-warn", "No worker-src 'none'");
      wBadge.title =
        "Consider adding worker-src 'none' to block future service worker registrations.";
      titleGroup.appendChild(wBadge);
    }

    const actions = el("div", "policy-actions");
    if (!hasPerm && parsed.ok) {
      actions.appendChild(
        actionBtn("Grant Access", "primary", () =>
          handleGrantAccess(record.id, parsed.permissionOrigin),
        ),
      );
    }
    if (parsed.ok && parsed.exactOrigin) {
      actions.appendChild(
        actionBtn(
          "Clear SW",
          "secondary",
          () => handleClearSw(parsed.exactOrigin),
          `Clear Service Workers for ${parsed.exactOrigin}`,
        ),
      );
    }
    actions.appendChild(actionBtn("Edit", "secondary", () => startEditing(record)));
    actions.appendChild(actionBtn("Delete", "danger", () => handleDelete(record.id)));

    top.append(titleGroup, actions);
    card.append(top, el("pre", "policy-value mono", record.policy));
    policyListEl.appendChild(card);
  }
}

function startEditing(record) {
  clearMessages();
  editingIdInput.value = record.id;
  urlPatternInput.value = record.url_pattern;
  policyTextInput.value = record.policy;
  enabledCheckbox.checked = Boolean(record.enabled);
  formHeading.textContent = "Edit Policy";
  saveBtn.textContent = "Update Policy";
  cancelEditBtn.classList.remove("hidden");
  updatePatternHint();
  updateWorkerHint();
  urlPatternInput.focus();
}

async function handleToggle(id, toggleEl) {
  clearMessages();
  const enabled = toggleEl.checked;
  const cachedTarget = cachedPolicies.find((p) => p.id === id);
  if (!cachedTarget) return;

  const parsed = parseUrlPattern(cachedTarget.url_pattern);
  if (enabled && parsed.ok) {
    const ok = await requestOriginPermission(
      parsed.permissionOrigin,
      `Site access permission for ${parsed.permissionOrigin} was denied. Policy remains disabled.`,
    );
    if (!ok) {
      toggleEl.checked = false;
      return;
    }
  }

  const prevPolicies = await getPolicies();
  const idx = prevPolicies.findIndex((p) => p.id === id);
  if (idx === -1) return;

  const nextPolicies = prevPolicies.map((p, i) => (i === idx ? { ...p, enabled } : p));
  const syncResp = await commitPolicyUpdate(prevPolicies, nextPolicies, {
    originsToClear: enabled && parsed.ok && parsed.exactOrigin ? [parsed.exactOrigin] : [],
    resetWildcards: Boolean(enabled && parsed.ok && parsed.isWildcardHost),
  });
  if (!syncResp.ok) showError(`Failed to update enforcement rules: ${syncResp.error}`);
  await renderPolicies();
}

async function handleGrantAccess(recordId, permissionOrigin) {
  clearMessages();
  const ok = await requestOriginPermission(
    permissionOrigin,
    `Permission request for ${permissionOrigin} was declined.`,
  );
  if (!ok) return;

  const prevPolicies = await getPolicies();
  const idx = prevPolicies.findIndex((p) => p.id === recordId);
  const nextPolicies =
    idx !== -1 && !prevPolicies[idx].enabled
      ? prevPolicies.map((p, i) => (i === idx ? { ...p, enabled: true } : p))
      : prevPolicies;

  // Omit originsToClear so all enabled exact origins (including sibling ports on this host) clear SWs
  const syncResp = await commitPolicyUpdate(prevPolicies, nextPolicies, { resetWildcards: true });
  if (!syncResp.ok) {
    showError(`Site access granted, but rule sync failed: ${syncResp.error}`);
  } else {
    showSuccess(`Granted site access for ${permissionOrigin} and synced rules.`);
  }
  await renderPolicies();
}

async function handleClearSw(exactOrigin) {
  clearMessages();
  const resp = await notifyBackground({ type: "CLEAR_SW_FOR_ORIGIN", origin: exactOrigin });
  if (!resp.ok) {
    showError(`Could not clear Service Workers: ${resp.error}`);
  } else {
    showSuccess(`Cleared Service Workers for ${exactOrigin}.`);
  }
}

async function handleDelete(id) {
  clearMessages();
  const prevPolicies = await getPolicies();
  const nextPolicies = prevPolicies.filter((p) => p.id !== id);
  const syncResp = await commitPolicyUpdate(prevPolicies, nextPolicies, {
    originsToClear: [],
    resetWildcards: false,
    prunePermissions: true,
  });
  if (!syncResp.ok) {
    showError(`Failed to delete policy: ${syncResp.error}`);
  } else {
    if (editingIdInput.value === id) resetForm();
    showSuccess("Policy deleted and unused site permissions cleaned up.");
  }
  await renderPolicies();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearMessages();

  const parsed = parseUrlPattern(urlPatternInput.value);
  if (!parsed.ok) return showError(parsed.error);

  const cspCheck = validateCsp(policyTextInput.value);
  if (!cspCheck.ok) return showError(cspCheck.error);

  const enabled = enabledCheckbox.checked;
  const editingId = editingIdInput.value;
  if (cachedPolicies.some((p) => p.url_pattern === parsed.pattern && p.id !== editingId)) {
    return showError(
      `A policy for ${parsed.pattern} already exists. Edit the existing policy instead.`,
    );
  }

  // Request permission before any awaits so transient user activation is preserved
  if (enabled) {
    const ok = await requestOriginPermission(
      parsed.permissionOrigin,
      `Site access permission for ${parsed.permissionOrigin} was denied. Grant permission to enable this policy, or uncheck Enabled to save it disabled.`,
    );
    if (!ok) return;
  }

  const regexCheck = await checkDnrRegexSupport(parsed.regexFilter);
  if (!regexCheck.ok) return showError(regexCheck.error);

  const prevPolicies = await getPolicies();
  const nextPolicies = editingId
    ? prevPolicies.map((p) =>
        p.id === editingId
          ? { ...p, url_pattern: parsed.pattern, policy: cspCheck.value, enabled }
          : p,
      )
    : [
        ...prevPolicies,
        { id: crypto.randomUUID(), url_pattern: parsed.pattern, policy: cspCheck.value, enabled },
      ];

  const syncResp = await commitPolicyUpdate(prevPolicies, nextPolicies, {
    originsToClear: enabled && parsed.exactOrigin ? [parsed.exactOrigin] : [],
    resetWildcards: Boolean(enabled && parsed.isWildcardHost),
    prunePermissions: Boolean(editingId),
  });
  if (!syncResp.ok) {
    showError(`Policy could not be enforced by Chrome DNR: ${syncResp.error}`);
    await renderPolicies();
    return;
  }

  const actionWord = editingId ? "Updated" : "Saved";
  resetForm();
  showSuccess(
    enabled
      ? `${actionWord} policy for ${parsed.pattern}.` +
          (parsed.exactOrigin
            ? " Existing Service Workers for that origin were cleared."
            : " Service Workers will be cleared on first matching navigation.")
      : `${actionWord} disabled policy for ${parsed.pattern}.`,
  );
  await renderPolicies();
});

cancelEditBtn.addEventListener("click", () => {
  clearMessages();
  resetForm();
});

urlPatternInput.addEventListener("input", updatePatternHint);
policyTextInput.addEventListener("input", updateWorkerHint);

exportBtn.addEventListener("click", async () => {
  clearMessages();
  const policies = await getPolicies();
  const payload = {
    version: 1,
    exportedAt: new Date().toISOString(),
    policies: policies.map(({ url_pattern, policy, enabled }) => ({
      url_pattern,
      policy,
      enabled: Boolean(enabled),
    })),
  };
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = "pincsp-policies.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

importBtn.addEventListener("click", () => importInput.click());

importInput.addEventListener("change", async () => {
  clearMessages();
  const file = importInput.files?.[0];
  importInput.value = "";
  if (!file) return;

  let parsedJson;
  try {
    parsedJson = JSON.parse(await file.text());
  } catch {
    return showError("Import failed: file is not valid JSON.");
  }

  const rawList = Array.isArray(parsedJson) ? parsedJson : parsedJson?.policies;
  if (!Array.isArray(rawList)) {
    return showError('Import failed: expected a JSON array or { "policies": [...] }.');
  }

  const [prevPolicies, grantedOrigins] = await Promise.all([getPolicies(), getGrantedOrigins()]);
  const seenPatterns = new Set(prevPolicies.map((p) => p.url_pattern));
  const nextPolicies = prevPolicies.slice();
  const originsToClear = [];
  let importedCount = 0;
  let skippedDuplicates = 0;
  let needsGrantCount = 0;
  let hasEnabledWildcard = false;

  for (let i = 0; i < rawList.length; i++) {
    const item = rawList[i];
    const p = parseUrlPattern(item?.url_pattern);
    if (!p.ok) return showError(`Import failed on entry #${i + 1}: ${p.error}`);

    const c = validateCsp(item?.policy);
    if (!c.ok) return showError(`Import failed on entry #${i + 1}: ${c.error}`);

    const regexCheck = await checkDnrRegexSupport(p.regexFilter);
    if (!regexCheck.ok) return showError(`Import failed on entry #${i + 1}: ${regexCheck.error}`);

    if (seenPatterns.has(p.pattern)) {
      skippedDuplicates++;
      continue;
    }
    seenPatterns.add(p.pattern);

    let enabled = Boolean(item?.enabled);
    if (enabled && !originPermissionCovers(grantedOrigins, p.permissionOrigin)) {
      enabled = false;
      needsGrantCount++;
    } else if (enabled) {
      if (p.exactOrigin) originsToClear.push(p.exactOrigin);
      if (p.isWildcardHost) hasEnabledWildcard = true;
    }

    nextPolicies.push({
      id: crypto.randomUUID(),
      url_pattern: p.pattern,
      policy: c.value,
      enabled,
    });
    importedCount++;
  }

  if (importedCount === 0) {
    return showError(
      skippedDuplicates > 0
        ? `No new policies imported (${skippedDuplicates} duplicate pattern(s) skipped).`
        : "Import file contained no policies.",
    );
  }

  const syncResp = await commitPolicyUpdate(prevPolicies, nextPolicies, {
    originsToClear,
    resetWildcards: hasEnabledWildcard,
  });
  if (!syncResp.ok) {
    showError(`Import rolled back — DNR rule sync failed: ${syncResp.error}`);
    await renderPolicies();
    return;
  }

  const parts = [`Imported ${importedCount} ${importedCount === 1 ? "policy" : "policies"}.`];
  if (skippedDuplicates > 0) {
    parts.push(
      `Skipped ${skippedDuplicates} duplicate ${skippedDuplicates === 1 ? "pattern" : "patterns"}.`,
    );
  }
  if (needsGrantCount > 0) {
    parts.push(
      `${needsGrantCount} imported disabled pending site access — click "Grant Access" to activate.`,
    );
  }
  showSuccess(parts.join(" "));
  await renderPolicies();
});

renderPolicies();
