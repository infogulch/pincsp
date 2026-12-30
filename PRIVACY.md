# Privacy Policy — PinCSP

**PinCSP collects, transmits, sells, or shares zero user data.**

- **Local-only storage:** Your configured URL patterns and Content-Security-Policy rules are stored exclusively on your device in `chrome.storage.local` (never synced to a browser account via `chrome.storage.sync`). Ephemeral per-tab badge status is kept in `chrome.storage.session` and cleared when the browser closes.
- **Per-site access only:** PinCSP requests host permission strictly for the specific sites you configure. It never requests `<all_urls>`, `"tabs"`, or `"webNavigation"`, and automatically revokes host permissions for deleted policies.
- **No external servers or telemetry:** PinCSP does not phone home, include analytics, or communicate with any third-party servers.
- **Hash Helper inspection:** Only when you click the toolbar icon on a matching pinned page does PinCSP inspect that page's `<script>` and `<style>` elements (and fetch same-page external scripts directly from their configured URLs) locally in your browser to compute SHA-256/384/512 digests for display in the popup.

If you have questions or security reports, open an issue on the project's public repository.
