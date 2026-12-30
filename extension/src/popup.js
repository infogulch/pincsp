// Popup script: displays per-tab CSP enforcement status, server CSP comparison,
// Service Worker diagnostics, and the Hash Helper (scripts + inline styles vs policy).

import {
  algorithmsForPolicy,
  computeHash,
  matchResourcesAgainstPolicy,
  parseIntegrityAttribute,
} from "./lib/hash.js";

const contentEl = document.getElementById("content");
document.getElementById("openOptionsBtn").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

const RESOURCE_PILLS = {
  match: { text: "Match", cls: "pill pill-match" },
  mismatch: { text: "Mismatch", cls: "pill pill-mismatch" },
  "missing-sri": { text: "Missing SRI", cls: "pill pill-warn" },
  "sri-mismatch": { text: "SRI Mismatch", cls: "pill pill-mismatch" },
  "sri-only": { text: "SRI Match", cls: "pill pill-warn" },
  "allowed-unpinned": { text: "Unpinned", cls: "pill pill-warn" },
};

// Self-contained DOM inspector injected into the tab's extension isolated world.
function inspectPageDom() {
  const NON_EXECUTABLE_SCRIPT_TYPES = new Set([
    "application/json",
    "application/ld+json",
    "importmap",
    "speculationrules",
    "text/template",
    "text/html",
    "text/plain",
  ]);

  const scripts = [];
  let inlineScriptIdx = 0;
  for (const el of document.querySelectorAll("script")) {
    if (el.hasAttribute("nomodule")) continue;
    const rawType = (el.getAttribute("type") || "").trim().toLowerCase().split(";")[0];
    if (rawType && NON_EXECUTABLE_SCRIPT_TYPES.has(rawType)) continue;

    // Handle both HTMLScriptElement (el.src) and SVGScriptElement (el.href.baseVal / href)
    const svgHref = /** @type {any} */ (el).href;
    const externalUrl =
      (typeof el.src === "string" && el.src) ||
      (svgHref && typeof svgHref.baseVal === "string" && svgHref.baseVal) ||
      el.getAttribute("href") ||
      "";

    if (externalUrl) {
      let resolvedUrl = externalUrl;
      try {
        resolvedUrl = new URL(externalUrl, document.baseURI).href;
      } catch {
        // Keep raw attribute if URL resolution fails
      }
      scripts.push({
        kind: "external-script",
        src: resolvedUrl,
        integrity: el.getAttribute("integrity") || null,
      });
    } else {
      inlineScriptIdx++;
      const text = el.textContent || "";
      scripts.push({
        kind: "inline-script",
        index: inlineScriptIdx,
        text,
        preview: text.trim().replace(/\s+/g, " ").slice(0, 60) || "(empty inline script)",
      });
    }
  }

  const inlineStyles = [...document.querySelectorAll("style")].map((el, i) => {
    const text = el.textContent || "";
    return {
      kind: "inline-style",
      index: i + 1,
      text,
      preview: text.trim().replace(/\s+/g, " ").slice(0, 60) || "(empty inline style)",
    };
  });

  const externalStylesheets = [...document.querySelectorAll('link[rel~="stylesheet"][href]')].map(
    (el) => /** @type {HTMLLinkElement} */ (el).href,
  );

  const swController = navigator.serviceWorker?.controller
    ? navigator.serviceWorker.controller.scriptURL
    : null;

  return { scripts, inlineStyles, externalStylesheets, swController };
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function statusSummaryFor(status, badge) {
  if (!status.hasPermission) {
    return {
      icon: "✕",
      heading: "CSP Enforcement Skipped",
      detail: "Site access permission is missing for this policy. Grant access below to enforce.",
    };
  }
  if (!status.enforced) {
    const detail = /reload/i.test(status.reason || "")
      ? status.reason
      : `${status.reason || "Could not verify a live network fetch for this load."} Try reloading.`;
    return {
      icon: "✕",
      heading: "CSP Enforcement Skipped",
      detail,
    };
  }
  if (badge.level === "ok") {
    return {
      icon: "✓",
      heading: "CSP Enforcement Active",
      detail: "Applied on a live network fetch; matches the server's CSP.",
    };
  }
  if (badge.level === "set") {
    return {
      icon: "✓",
      heading: "CSP Enforcement Active",
      detail: "Applied on a live network fetch (the server sent no CSP header).",
    };
  }
  return {
    icon: "✓",
    heading: "CSP Enforcement Active",
    detail: "Applied on a live network fetch, replacing a differing server CSP.",
  };
}

function computeAllHashes(input, algorithms) {
  return Promise.all(algorithms.map((algo) => computeHash(input, algo)));
}

// Fetch external scripts with cache: "no-store" from the popup context so page CSP
// (e.g. connect-src 'none') does not block inspection.
async function hashInspectedResources(inspected, policyStr) {
  const algoSet = new Set(algorithmsForPolicy(policyStr));
  for (const s of inspected.scripts) {
    for (const tok of parseIntegrityAttribute(s.integrity)) {
      algoSet.add(tok.split("-")[0]);
    }
  }
  const algos = [...algoSet];
  const resources = [];

  for (const s of inspected.scripts) {
    if (s.kind === "inline-script") {
      resources.push({
        kind: "inline-script",
        label: `Inline #${s.index}: ${s.preview}`,
        hashes: await computeAllHashes(s.text, algos),
      });
    } else if (s.kind === "external-script") {
      let hashes = [];
      let fetchError = null;
      try {
        const resp = await fetch(s.src, { cache: "no-store", credentials: "same-origin" });
        const contentType = (resp.headers.get("content-type") || "").toLowerCase();
        if (!resp.ok) {
          fetchError = `HTTP ${resp.status}`;
        } else if (resp.redirected && contentType.includes("text/html")) {
          fetchError = "redirected to HTML (likely requires session cookies)";
        } else if (contentType.includes("text/html")) {
          fetchError = "returned text/html instead of JavaScript";
        } else {
          hashes = await computeAllHashes(await resp.arrayBuffer(), algos);
        }
      } catch {
        fetchError = "cross-origin or blocked";
      }
      resources.push({
        kind: "external-script",
        label: s.src,
        hashes,
        integrity: s.integrity,
        fetchError,
      });
    }
  }

  for (const st of inspected.inlineStyles) {
    resources.push({
      kind: "inline-style",
      label: `Inline <style> #${st.index}: ${st.preview}`,
      hashes: await computeAllHashes(st.text, algos),
    });
  }

  return resources;
}

function renderResourceGroup(container, title, items, unusedHashes, directiveName) {
  container.appendChild(
    el("div", "subsection-title", `${title}${directiveName ? ` (${directiveName})` : ""}`),
  );

  if (items.length === 0 && unusedHashes.length === 0) {
    container.appendChild(el("div", "empty-note", `No ${title.toLowerCase()} found on this page.`));
    return;
  }

  const list = el("div", "resource-list");
  for (const item of items) {
    const row = el("div", "resource-item");
    const head = el("div", "resource-head");
    const label = el("span", "resource-label mono", item.label);
    label.title = item.label;
    const pill = RESOURCE_PILLS[item.status] || { text: "Unknown", cls: "pill pill-neutral" };
    head.append(label, el("span", pill.cls, pill.text));
    row.appendChild(head);

    if (item.cspToken) row.appendChild(el("div", "hash-line mono", item.cspToken));
    if (item.integrity)
      row.appendChild(el("div", "note-line mono", `integrity="${item.integrity}"`));
    if (item.note) row.appendChild(el("div", "note-line", item.note));
    list.appendChild(row);
  }

  for (const unused of unusedHashes) {
    const row = el("div", "resource-item");
    const head = el("div", "resource-head");
    head.append(
      el("span", "resource-label", "Policy hash (not seen on page)"),
      el("span", "pill pill-neutral", "Unused"),
    );
    row.append(head, el("div", "hash-line mono", unused));
    list.appendChild(row);
  }

  container.appendChild(list);
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || typeof tab.id !== "number") {
    contentEl.textContent = "";
    contentEl.appendChild(el("div", "status-card status-none", "No active tab."));
    return;
  }

  const resp = await chrome.runtime.sendMessage({
    type: "GET_TAB_STATUS",
    tabId: tab.id,
    tabUrl: tab.url || null,
  });

  contentEl.textContent = "";

  if (!resp?.ok) {
    const errCard = el("div", "status-card status-error");
    errCard.append(
      el("div", "status-title", "Unable to inspect tab"),
      el("p", "status-desc", resp?.error || "Unknown error."),
    );
    contentEl.appendChild(errCard);
    return;
  }

  if (!resp.matched) {
    const card = el("div", "status-card status-none");
    card.append(
      el("div", "status-title", "No active policy for this page"),
      el(
        "p",
        "status-desc",
        resp.policyCount === 0
          ? "No CSP policies are configured yet. Open Options to add one."
          : "This URL does not match any enabled policy.",
      ),
    );
    const actions = el("div", "action-row");
    const btn = el("button", "btn btn-primary", "Configure Policies");
    btn.type = "button";
    btn.addEventListener("click", () => chrome.runtime.openOptionsPage());
    actions.appendChild(btn);
    card.appendChild(actions);
    contentEl.appendChild(card);
    return;
  }

  const { status, badge, permissionOrigin, exactOrigin } = resp;

  async function clearSwAndReload() {
    await chrome.runtime.sendMessage({
      type: "CLEAR_SW_AND_RELOAD",
      tabId: tab.id,
      origin: exactOrigin,
    });
    window.close();
  }

  // 1. Enforcement status banner
  const summary = statusSummaryFor(status, badge);
  const statusCard = el("div", `status-card status-${badge.level || "none"}`);
  const statusTitle = el("div", "status-title");
  statusTitle.append(el("span", "status-icon", summary.icon), el("span", "", summary.heading));
  statusCard.append(statusTitle, el("p", "status-desc", summary.detail));

  const actions = el("div", "action-row");
  if (!status.hasPermission && permissionOrigin) {
    const grantBtn = el("button", "btn btn-primary", `Grant Access (${permissionOrigin})`);
    grantBtn.type = "button";
    grantBtn.addEventListener("click", async () => {
      try {
        if (await chrome.permissions.request({ origins: [permissionOrigin] })) {
          await clearSwAndReload();
        }
      } catch (err) {
        statusCard.appendChild(
          el("p", "status-desc", `Permission request failed: ${err?.message || String(err)}`),
        );
      }
    });
    actions.appendChild(grantBtn);
  } else if (exactOrigin) {
    const reloadBtn = el(
      "button",
      status.enforced ? "btn btn-secondary" : "btn btn-danger",
      "Clear Service Workers & Reload",
    );
    reloadBtn.type = "button";
    reloadBtn.addEventListener("click", clearSwAndReload);
    actions.appendChild(reloadBtn);
  }
  if (actions.childElementCount > 0) statusCard.appendChild(actions);
  contentEl.appendChild(statusCard);

  // 2. Policy Comparison (collapsible; auto-opened when server CSP differed or was missing)
  const cspSection = el("section", "section");
  const cspDetails = document.createElement("details");
  cspDetails.open = badge.level === "diff" || badge.level === "set";
  cspDetails.appendChild(el("summary", "", "Policy Comparison"));

  const patternBlock = el("div", "csp-block");
  patternBlock.append(
    el("div", "csp-label", "Matched Pattern"),
    el("pre", "code-box", status.urlPattern),
  );
  cspDetails.appendChild(patternBlock);

  const extBlock = el("div", "csp-block");
  extBlock.append(
    el("div", "csp-label", "Extension Policy (Enforced)"),
    el("pre", "code-box", status.extensionPolicy),
  );
  cspDetails.appendChild(extBlock);

  const srvBlock = el("div", "csp-block");
  const srvText = !status.enforced
    ? "(not observed — no live network fetch on this load)"
    : status.serverCspHeaders?.length > 0
      ? status.serverCspHeaders.join("\n")
      : "(server sent no Content-Security-Policy header)";
  srvBlock.append(
    el("div", "csp-label", "Server Response Header(s)"),
    el("pre", "code-box", srvText),
  );
  cspDetails.appendChild(srvBlock);

  cspSection.appendChild(cspDetails);
  contentEl.appendChild(cspSection);

  // 3. Hash Helper (default-collapsed unless a hash/SRI issue is found)
  const hashSection = el("section", "section");
  const hashDetails = document.createElement("details");
  hashDetails.id = "hashHelperDetails";
  const hashSummary = el("summary", "", "Hash Helper");
  hashDetails.appendChild(hashSummary);
  const hashBody = el("div", "details-body");
  const hashLoading = el("div", "empty-note", "Computing resource hashes…");
  hashBody.appendChild(hashLoading);
  hashDetails.appendChild(hashBody);
  hashSection.appendChild(hashDetails);
  contentEl.appendChild(hashSection);

  if (!status.hasPermission) {
    hashLoading.textContent = "Grant site access above to inspect scripts and styles on this page.";
    return;
  }

  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: inspectPageDom,
    });
    const inspected = results?.[0]?.result;
    if (!inspected) {
      hashLoading.textContent = "Could not inspect page DOM.";
      return;
    }

    if (inspected.swController) {
      const swAlert = el("div", "status-card status-error");
      swAlert.append(
        el("div", "status-title", "Controlling Service Worker Detected"),
        el(
          "p",
          "status-desc mono",
          `${inspected.swController} — Clear Service Workers & Reload to remove it.`,
        ),
      );
      contentEl.insertBefore(swAlert, cspSection);
    }

    const resources = await hashInspectedResources(inspected, status.extensionPolicy);
    const analysis = matchResourcesAgainstPolicy(resources, status.extensionPolicy);
    hashBody.removeChild(hashLoading);

    const issueStatuses = new Set(["mismatch", "sri-mismatch", "missing-sri"]);
    const issueCount = [...analysis.scripts, ...analysis.styles].filter((item) =>
      issueStatuses.has(item.status),
    ).length;
    if (issueCount > 0) {
      hashDetails.open = true;
      hashSummary.appendChild(
        el(
          "span",
          "pill pill-mismatch summary-pill",
          `${issueCount} ${issueCount === 1 ? "mismatch" : "mismatches"}`,
        ),
      );
    }

    if (inspected.swController) {
      hashBody.appendChild(
        el(
          "div",
          "note-line",
          "Warning: A Service Worker controls this page. External script bytes fetched here bypass that Service Worker and may differ from what the page ran.",
        ),
      );
    }

    renderResourceGroup(
      hashBody,
      "Scripts",
      analysis.scripts,
      analysis.unusedScriptHashes,
      analysis.allowed.script.directive,
    );
    renderResourceGroup(
      hashBody,
      "Inline Styles",
      analysis.styles,
      analysis.unusedStyleHashes,
      analysis.allowed.style.directive,
    );

    if (inspected.externalStylesheets.length > 0) {
      hashBody.appendChild(
        el(
          "div",
          "note-line",
          `Note: ${inspected.externalStylesheets.length} external stylesheet(s) detected. Chrome cannot pin external stylesheets by CSP hash; use inline <style> blocks for hash pinning.`,
        ),
      );
    }

    hashBody.appendChild(
      el(
        "div",
        "trust-note",
        "If pinning for tamper protection, get updated hashes from a trusted source rather than copying from this page.",
      ),
    );
  } catch (err) {
    hashLoading.textContent = `Could not inspect page resources: ${err?.message || String(err)}`;
  }
}

init();
