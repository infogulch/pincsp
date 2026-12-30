#!/usr/bin/env node
// Local manual-verification & E2E HTTP server for testing PinCSP live in Chrome.
// Run with: npm run test-server

import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

const INLINE_SCRIPT = `document.getElementById("inline-status").textContent = "Inline script EXECUTED";`;
const EXTERNAL_SCRIPT = `document.getElementById("ext-status").textContent = "External script EXECUTED";\n`;
const CHANGED_INLINE_SCRIPT = `document.getElementById("inline-status").textContent = "MODIFIED script EXECUTED (should be blocked!)";`;
const INLINE_STYLE = `body { font-family: system-ui, sans-serif; max-width: 700px; margin: 2rem auto; line-height: 1.5; } .box { padding: 12px; border: 1px solid #cbd5e1; border-radius: 6px; margin: 12px 0; } code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; }`;

const sha256 = (content) =>
  `sha256-${createHash("sha256").update(content, "utf8").digest("base64")}`;

export const INLINE_SCRIPT_HASH = sha256(INLINE_SCRIPT);
export const EXTERNAL_SCRIPT_HASH = sha256(EXTERNAL_SCRIPT);
export const INLINE_STYLE_HASH = sha256(INLINE_STYLE);

export const PINNED_CSP = [
  "default-src 'none'",
  `script-src '${INLINE_SCRIPT_HASH}' '${EXTERNAL_SCRIPT_HASH}'`,
  `style-src '${INLINE_STYLE_HASH}'`,
  "worker-src 'none'",
].join("; ");

function renderPage({ title, inlineScript = INLINE_SCRIPT }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${title}</title>
  <style>${INLINE_STYLE}</style>
</head>
<body>
  <h1>${title}</h1>
  <div class="box">
    <p id="inline-status">Inline script BLOCKED</p>
    <p id="ext-status">External script BLOCKED</p>
  </div>
  <ul>
    <li><a href="/match">/match</a> — server sends exact matching CSP (expect green <b>OK</b>)</li>
    <li><a href="/mismatch">/mismatch</a> — server sends a looser second CSP header (expect amber <b>DIFF</b>)</li>
    <li><a href="/no-csp">/no-csp</a> — server sends no CSP header (expect blue <b>SET</b>)</li>
    <li><a href="/changed-script">/changed-script</a> — modified inline script (blocked by CSP; popup Hash Helper flags MISMATCH)</li>
    <li><a href="/cached">/cached</a> — Cache-Control: max-age=3600 (test HTTP cache hit -> red <b>!</b>)</li>
    <li><a href="/sw-register">/sw-register</a> — registers a hostile Service Worker (disable policy first to plant it, then re-enable policy to verify SW clearing!)</li>
  </ul>
  <script>${inlineScript}</script>
  <script src="/app.js" integrity="${EXTERNAL_SCRIPT_HASH}"></script>
</body>
</html>`;
}

const HOSTILE_SW = `
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  if (e.request.mode === "navigate") {
    e.respondWith(new Response(
      "<!doctype html><h1>FORGED BY SERVICE WORKER</h1><script>document.body.insertAdjacentHTML('beforeend','<p>Forged inline script RAN!</p>')</script>",
      { headers: { "Content-Type": "text/html; charset=utf-8" } }
    ));
  }
});
`;

function sendHtml(res, html, extraHeaders = [], cacheControl = "no-store") {
  res.writeHead(200, [
    ["Content-Type", "text/html; charset=utf-8"],
    ["Cache-Control", cacheControl],
    ...extraHeaders,
  ]);
  res.end(html);
}

export function createTestServer() {
  return createServer((req, res) => {
    const path = new URL(req.url, "http://127.0.0.1").pathname;

    if (path === "/app.js" || path === "/hostile-sw.js") {
      res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
      res.end(path === "/app.js" ? EXTERNAL_SCRIPT : HOSTILE_SW);
      return;
    }

    switch (path) {
      case "/":
      case "/match":
        return sendHtml(res, renderPage({ title: "Matching Server CSP" }), [
          ["Content-Security-Policy", PINNED_CSP],
        ]);
      case "/mismatch":
        return sendHtml(res, renderPage({ title: "Server Sent Differing / Extra Looser CSP" }), [
          ["Content-Security-Policy", PINNED_CSP],
          ["Content-Security-Policy", "default-src * 'unsafe-inline'"],
        ]);
      case "/no-csp":
        return sendHtml(res, renderPage({ title: "Server Sent No CSP Header" }));
      case "/changed-script":
        return sendHtml(
          res,
          renderPage({ title: "Modified Inline Script", inlineScript: CHANGED_INLINE_SCRIPT }),
          [["Content-Security-Policy", PINNED_CSP]],
        );
      case "/cached":
        return sendHtml(
          res,
          renderPage({ title: "Cacheable Page (max-age=3600)" }),
          [["Content-Security-Policy", PINNED_CSP]],
          "public, max-age=3600",
        );
      case "/sw-register":
        return sendHtml(
          res,
          `<!doctype html>
<html><body>
  <h1>Hostile Service Worker Test</h1>
  <p id="sw-out">Registering /hostile-sw.js...</p>
  <script>
    navigator.serviceWorker.register('/hostile-sw.js')
      .then(() => { document.getElementById('sw-out').textContent = 'Hostile SW registered! Reload or enable policy to test SW clearing.'; })
      .catch(err => { document.getElementById('sw-out').textContent = 'Registration blocked: ' + err.message; });
  </script>
</body></html>`,
        );
      default:
        res.writeHead(404, { "Content-Type": "text/plain" });
        res.end("Not found");
    }
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 8787);
  createTestServer().listen(port, "127.0.0.1", () => {
    console.log(`PinCSP test server running at http://127.0.0.1:${port}/`);
    console.log("\nAdd this policy in PinCSP Options:");
    console.log(`  URL Pattern: http://127.0.0.1:${port}/*`);
    console.log(`  Policy:      ${PINNED_CSP}\n`);
  });
}
