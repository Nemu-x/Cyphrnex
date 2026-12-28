import extension from './package.json' with { type: 'json' };

export const targets = ['chrome', 'edge', 'firefox'] as const;
export type Target = (typeof targets)[number];

export function isTarget(value: string): value is Target {
  return targets.some((target) => target === value);
}

/**
 * Permissions stay minimal. `contextMenus` only adds an entry to the menu of inputs. No host is accessible by default: `activeTab` covers
 * the current page after a click on the toolbar icon or that entry, and access to the person's
 * own server is requested when the extension is connected.
 */
export function manifest(target: Target) {
  const icons = Object.fromEntries(
    [16, 32, 48, 128].map((size) => [size, `icon-${String(size)}.png`]),
  );
  const shared = {
    manifest_version: 3,
    name: 'Cyphrnex',
    version: extension.version,
    default_locale: 'en',
    description: 'Client for a self-hosted Cyphrnex vault. Experimental, not for real secrets.',
    icons,
    action: { default_title: 'Cyphrnex', default_icon: icons },
    optional_host_permissions: ['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*'],
    content_security_policy: {
      extension_pages: [
        "default-src 'none'",
        "script-src 'self' 'wasm-unsafe-eval'",
        "style-src 'self'",
        "img-src 'self'",
        "connect-src 'self' https: http://localhost:* http://127.0.0.1:*",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
        "require-trusted-types-for 'script'",
        "trusted-types 'none'",
      ].join('; '),
    },
  };
  if (target === 'firefox') {
    return {
      ...shared,
      permissions: ['activeTab', 'contextMenus', 'scripting'],
      background: { scripts: ['background.js'] },
      sidebar_action: {
        default_title: 'Cyphrnex',
        default_panel: 'sidepanel.html',
        default_icon: icons,
        open_at_install: false,
      },
      browser_specific_settings: {
        gecko: {
          id: '{5d0c1a52-6f0e-4b7b-9a43-2f1f2c9b7e64}',
          strict_min_version: '140.0',
          // Sent only to the server that the person connects. The addresses are those of
          // websites that the person saves, and encrypted.
          data_collection_permissions: {
            required: ['authenticationInfo', 'personallyIdentifyingInfo', 'browsingActivity'],
          },
        },
      },
    };
  }
  return {
    ...shared,
    // Older ones ignore parts of the check for hidden inputs.
    minimum_chrome_version: '121',
    permissions: ['activeTab', 'contextMenus', 'scripting', 'sidePanel'],
    background: { service_worker: 'background.js' },
    side_panel: { default_path: 'sidepanel.html' },
  };
}
