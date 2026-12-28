import { createI18n, languages } from '@cyphrnex/i18n';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';
import { isTarget, manifest, type Target } from './manifest.ts';

function extensionManifest(target: Target): Plugin {
  return {
    name: 'cyphrnex-extension-manifest',
    generateBundle() {
      const source = `${JSON.stringify(manifest(target), null, 2)}\n`;
      this.emitFile({ type: 'asset', fileName: 'manifest.json', source });
      // The browser itself shows this one, in its own language.
      for (const { id } of languages) {
        const message = createI18n(id).t('extension.fillMenu');
        this.emitFile({
          type: 'asset',
          fileName: `_locales/${id}/messages.json`,
          source: `${JSON.stringify({ fill: { message } }, null, 2)}\n`,
        });
      }
    },
  };
}

export default defineConfig(({ mode }) => {
  if (!isTarget(mode)) throw new Error(`Unknown browser: ${mode}`);
  return {
    plugins: [react(), extensionManifest(mode)],
    define: { 'process.env.NODE_ENV': '"production"' },
    build: {
      outDir: `dist/${mode}`,
      emptyOutDir: true,
      assetsInlineLimit: 0,
      modulePreload: { polyfill: false },
      rolldownOptions: {
        input: { sidepanel: 'sidepanel.html', background: 'src/background.ts' },
        output: {
          entryFileNames: (chunk) =>
            chunk.name === 'background' ? 'background.js' : 'assets/[name]-[hash].js',
        },
      },
    },
  };
});
