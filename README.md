# PinCSP

A small, zero-dependency Manifest V3 browser extension that pins user-chosen `Content-Security-Policy` headers on matching URLs.

## Use Cases

- **Pin sensitive web UIs to reviewed code:** Lock an approval console, admin panel, or browser-based signing/wallet page to exact `sha256` script and style hashes so a compromised server or CDN cannot silently swap in malicious JavaScript.
- **Harden apps with missing or weak CSPs:** Enforce a strict `Content-Security-Policy` (and block Service Workers with `worker-src 'none'`) on legacy or third-party web apps that send no CSP or an overly permissive one.
- **Spot server CSP drift:** Pin a policy alongside a server you operate and use the per-tab badge (`OK` vs `DIFF`) to notice immediately if the server starts sending a different or weaker CSP header.
- **Test strict CSPs before deploying:** Try out hash-pinned policies on live pages and use the popup's Hash Helper to inspect script/style hashes before shipping server-side header changes.

## How It Works

- **Local-only policy list:** Configure `{ url_pattern, policy, enabled }` records on the Options page. Policies live strictly in `chrome.storage.local` (never `chrome.storage.sync`) and cannot be read or modified by web pages.
- **Header replacement (`declarativeNetRequestWithHostAccess`):** Each enabled policy installs a dynamic rule that **replaces** (`operation: "set"`) the `Content-Security-Policy` header on matching `main_frame` and `sub_frame` responses, stripping any extra/looser server CSP headers. The browser enforces the actual blocking.
- **Per-site permissions:** Site access is requested per host when a policy is added or enabled (`optional_host_permissions`). PinCSP never requests `<all_urls>`, `"tabs"`, or `"webNavigation"`, and automatically revokes unused host permissions when policies are deleted.
- **Service Worker clearing:** Existing Service Workers can intercept navigations and bypass `declarativeNetRequest`. PinCSP clears Service Workers (`chrome.browsingData.remove({ origins }, { serviceWorkers: true })`) for matching exact origins on install, startup, and policy updates—and on the first matching navigation (+ cache-bypassing reload) for wildcard patterns. Include `worker-src 'none'` where possible to block future registrations.
- **Tamper-proof per-tab badge:** Reflects browser-level network observation (`chrome.webRequest` main-frame fetch, active DNR rule, not from cache):
  - **`OK` (green):** Enforced on a live network fetch; server CSP matches your policy.
  - **`SET` (blue):** Enforced on a live network fetch; server sent no CSP header.
  - **`DIFF` (amber):** Enforced on a live network fetch; server sent a different or multiple CSP header(s) that were replaced.
  - **`!` (red):** Not verified on this load (Service Worker, HTTP cache/304, bfcache, aborted navigation, cross-policy History API navigation, pre-existing tab, or inactive DNR rule). Reload bypassing cache or use **Clear Service Workers & Reload** in the popup. _(Note: if site access was revoked or not granted, Chrome hides the tab URL until you click the icon, so the badge stays blank until clicked.)_
- **Hash Helper (popup):** Shows computed hashes of `<script>` (inline and external) and inline `<style>` elements alongside your policy's allowed hashes, unused hashes, and SRI `integrity` status.

## Updating Pinned Hashes

> **Note for script pinning:** Get updated `sha256` hashes from a trusted source (such as a reviewed commit or CI build log)—never from the live page or protected server, or a compromised server can bypass the pin.

The popup's Hash Helper is strictly diagnostic and deliberately has no "update policy from page" button. To compute a CSP SHA-256 hash locally from a reviewed file:

```bash
printf "sha256-%s\n" "$(openssl dgst -sha256 -binary path/to/script.js | openssl base64 -A)"
```

## URL Pattern Syntax

Patterns use `http://` or `https://` with an exact host, optional port, or leading subdomain wildcard (`<all_urls>`, `*://*/*`, TLD wildcards like `*.com`, and non-HTTP(S) schemes are rejected):

- `https://example.com/*` — exact origin, all paths
- `https://example.com/app/*` — exact origin, path prefix
- `https://example.com/approve` — exact path (also matches optional `?query` parameters)
- `https://*.example.com/*` — apex and all subdomains
- `http://localhost:8080/*` — exact host and port (Chrome grants host-wide `http://localhost/*` permission; enforcement stays scoped to port `8080`)

## Known Browser Behaviors & Caveats

- **External stylesheets cannot be pinned by hash in Chrome.** External scripts can (with a matching SRI `integrity="sha256-..."` attribute), and inline `<style>` blocks can.
- **`<meta>` CSP tags** in HTML can only tighten the replaced header, never weaken it.
- **`<meta http-equiv="refresh">` cannot be blocked by CSP.** Origin-bound credentials (such as WebAuthn/passkeys) remain protected by origin binding.
- **Other header-modifying extensions:** In Chrome's `declarativeNetRequest`, the most recently installed extension wins `modifyHeaders` conflicts on the same header. Avoid running other header-modifying extensions on pinned sites.

## Installation & Distribution

- **Load unpacked (Chrome / Chromium):** Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `extension/`.
- **Package for Chrome Web Store:** Run `npm run pack` to validate `extension/manifest.json` and build `dist/pincsp-<version>.zip`. See [store/CHROME_WEB_STORE_SUBMISSION.md](store/CHROME_WEB_STORE_SUBMISSION.md) for the submitted listing copy, permission justifications, and screenshots (`npm run store-assets`), and [PRIVACY.md](PRIVACY.md) for the privacy policy.
- **Browser support:** Designed and tested for desktop Chrome / Chromium (Manifest V3, Chrome 102+). Firefox (including Android) and Brave on Android (`#brave-android-extensions`) are untested.

## Development & Testing

The packaged extension in `extension/` has zero runtime dependencies and no build step. Development checks require Node 20+ and install `devDependencies` via npm:

```bash
npm install
npm run ci       # runs lint, typecheck, unit tests, Chromium E2E, asset checks, and pack
```

- `npm run check` — fast local check (Biome lint/format, `tsc --noEmit`, unit tests, and asset/manifest guards).
- `npm test` — runs unit and MV3 controller integration tests.
- `npm run test:e2e` — runs real-Chromium Playwright E2E tests against `scripts/test-server.mjs` (first run `npx playwright install chromium`).
- `npm run check:assets` — verifies icons match `scripts/generate-icons.mjs` byte-for-byte, store screenshots/tile match Chrome Web Store dimensions, and manifest/source invariants hold.
- `npm run lint` / `npm run format` — checks or formats `.js`, `.css`, and `.json` with Biome.
- `npm run typecheck` — type-checks `extension/src/**/*.js` with TypeScript (`checkJs`) and `@types/chrome`.
- `npm run pack` — validates `extension/manifest.json` and builds `dist/pincsp-<version>.zip`.
- `npm run test-server` — starts a local server on `http://127.0.0.1:8787` and prints a ready-to-paste policy for testing `/match`, `/mismatch`, `/no-csp`, `/changed-script`, `/cached`, and `/sw-register` live in Chrome.

## License

MIT — see [LICENSE](LICENSE).
