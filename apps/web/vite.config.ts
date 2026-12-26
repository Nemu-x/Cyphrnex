import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';
import { serviceWorker } from './service-worker.ts';

/** Lists the built files in the service worker, which caches exactly those. */
function pwa(): Plugin {
  return {
    name: 'cyphrnex-pwa',
    apply: 'build',
    generateBundle(_options, bundle) {
      const files = Object.keys(bundle).filter((file) => file.startsWith('assets/'));
      this.emitFile({ type: 'asset', fileName: 'sw.js', source: serviceWorker(files) });
    },
  };
}

export default defineConfig({
  plugins: [react(), pwa()],
  server: { proxy: { '/api': 'http://127.0.0.1:8080' } },
  // Inlined assets would need `data:` in the content security policy.
  build: { assetsInlineLimit: 0 },
});
