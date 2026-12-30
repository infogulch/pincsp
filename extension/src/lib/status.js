// Pure per-tab badge computation.
// Security invariant: `enforced` is ONLY true when the background service worker observed
// a live main_frame network fetch (!fromCache, !304) while host permission and an active
// DNR rule matched. Pages can never forge this state.

export const BADGE_COLORS = {
  OK: "#15803d", // Green: enforced on live network fetch, server CSP matches
  SET: "#2563eb", // Blue:  enforced on live network fetch, server sent no CSP
  DIFF: "#d97706", // Amber: enforced on live network fetch, server CSP differed (replaced)
  WARN: "#dc2626", // Red:   NOT enforced / unverified on this load
};

export function computeBadge(tabStatus) {
  if (!tabStatus?.matched) {
    return {
      text: "",
      color: null,
      title: "PinCSP — No active policy for this page",
      level: "none",
    };
  }
  if (!tabStatus.hasPermission) {
    return {
      text: "!",
      color: BADGE_COLORS.WARN,
      title: `CSP NOT ENFORCED — Site access permission missing for ${tabStatus.urlPattern}`,
      level: "error",
    };
  }
  if (!tabStatus.enforced) {
    return {
      text: "!",
      color: BADGE_COLORS.WARN,
      title: `CSP NOT VERIFIED on this load — ${tabStatus.reason || "Reload required"}`,
      level: "error",
    };
  }
  if (tabStatus.serverCspStatus === "match") {
    return {
      text: "OK",
      color: BADGE_COLORS.OK,
      title: "CSP Enforced — Real network fetch; server CSP matches extension policy",
      level: "ok",
    };
  }
  if (tabStatus.serverCspStatus === "missing") {
    return {
      text: "SET",
      color: BADGE_COLORS.SET,
      title: "CSP Enforced — Real network fetch; server sent no CSP (extension set it)",
      level: "set",
    };
  }
  return {
    text: "DIFF",
    color: BADGE_COLORS.DIFF,
    title: `CSP Enforced (Replaced) — ${tabStatus.serverCspReason || "Server CSP differed from extension policy"}`,
    level: "diff",
  };
}
