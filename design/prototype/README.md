# Cyphrnex — design prototype, desktop + mobile PWA

**Design reference only. NOT a real password manager. All records and credentials are fictional.**
This build extends the earlier desktop prototype; no remote services or real vault are used.

## Preview

- Open `dist/index.html` directly to inspect the desktop UI and click **Mobile** in the top bar to preview the compact phone layout. Narrow screens automatically switch to mobile.
- Or use the separate portable HTML file. Direct file opening does not install a PWA.
- For the PWA, serve the entire `dist/` directory. From this folder:

  ```sh
  python -m http.server 8080 --bind 127.0.0.1 --directory dist
  ```

  Open http://localhost:8080 in a desktop browser. To install directly on a phone,
  serve from a hostname reachable by the phone using trusted HTTPS. The hostname may be
  private / behind NAT. Use the browser's Install or Add to Home Screen action.
  The mobile Settings screen includes installation guidance and uses the native install
  prompt when available.

## Contents

- `dist/index.html`, `styles.css`, `app.js`: complete desktop, admin, organization, migration, extension UI.
- `dist/mobile.js`: responsive mobile PWA vault, collections, access, generator, settings and themes.
- `dist/manifest.webmanifest`, `pwa.js`, `sw.js`, icons: installable app shell and explicit static offline cache.
- `CLAUDE.md`: starting instructions for Claude Code.
- `docs/PRODUCT-SPEC.md`: product requirements, decisions and implementation milestones.

Four color schemes use the same tokens across desktop and mobile:
Graphite Sakura, Pure OLED, Snow Sakura and Midnight.
Only the theme preference is saved in browser storage.
Sample records, permissions and simulated configuration reset on page reload.
The service worker caches only allowlisted public demo static assets; no secret payloads.
Do not enter real secrets, API tokens, certificates or passwords. Native mobile installation
and offline operation must still be tested on real Android and iOS devices.
