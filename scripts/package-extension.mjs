// Packs the built extension for each store, with the licences of everything in it.
// Usage: node scripts/package-extension.mjs <version> <existing output directory>
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { zip } from './zip.mjs';

const [version, output] = process.argv.slice(2);
if (!/^[\w.-]+$/.test(version ?? '') || !output) {
  throw new Error('Expected a version and an output directory');
}
const licenses = {
  LICENSE: readFileSync('LICENSE'),
  'npm-licenses.txt': execFileSync(process.execPath, [
    'scripts/npm-licenses.mjs',
    '@cyphrnex/browser-extension',
  ]),
  'rust-licenses.txt': readFileSync('packages/client-core/generated/rust-licenses.txt'),
};
for (const browser of ['chrome', 'edge', 'firefox']) {
  const source = join('apps/browser-extension/dist', browser);
  const files = { ...licenses };
  for (const entry of readdirSync(source, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const path = join(entry.parentPath, entry.name);
    files[path.slice(source.length + 1).replaceAll('\\', '/')] = readFileSync(path);
  }
  if (!files['manifest.json']) throw new Error(`the extension for ${browser} is not built`);
  const file = `cyphrnex-${version}-${browser}.zip`;
  writeFileSync(join(output, file), zip(files));
  console.log(`${file}: ${Object.keys(files).length} files`);
}
