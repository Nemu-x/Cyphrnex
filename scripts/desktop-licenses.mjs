// Collects the license texts of everything in the desktop application, which its packages
// have to contain. Includes crates for other systems, which does no harm.
// Usage: node scripts/desktop-licenses.mjs
// Writes to apps/desktop/src-tauri/licenses, which `tauri build` adds with bundle.conf.json.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const root = join(import.meta.dirname, '..');
const output = join(root, 'apps/desktop/src-tauri/licenses');
const read = (command, ...args) =>
  execFileSync(command, args, { cwd: root, encoding: 'utf8', maxBuffer: 2 ** 28 });

const packages = new Map();
// The program itself, and the client core inside its interface.
for (const manifest of ['apps/desktop/src-tauri/Cargo.toml', 'Cargo.toml']) {
  const report = read(
    ...['cargo', 'metadata', '--locked', '--format-version', '1', '--manifest-path', manifest],
  );
  for (const found of JSON.parse(report).packages) {
    if (found.source) packages.set(`${found.name} ${found.version}`, found);
  }
}

/** Many crates share the very same text. */
const texts = new Map();
const silent = [];
for (const [name, { license, authors, manifest_path: manifest }] of [...packages].sort()) {
  const folder = dirname(manifest);
  const files = readdirSync(folder, { withFileTypes: true }).filter(
    (entry) => entry.isFile() && /^(licen[cs]e|copying|notice|unlicense)/i.test(entry.name),
  );
  if (files.length === 0) {
    silent.push(
      `${name}: ${license ?? 'see its source'}, by ${authors.join(', ') || 'its authors'}`,
    );
  }
  for (const file of files) {
    const text = readFileSync(join(folder, file.name), 'utf8').replaceAll('\r\n', '\n').trim();
    texts.set(text, [...(texts.get(text) ?? []), `${name} (${license ?? file.name})`]);
  }
}
if (packages.size < 100 || texts.size < 10) throw new Error('Far fewer licenses than expected');

rmSync(output, { recursive: true, force: true });
mkdirSync(output);
copyFileSync(join(root, 'LICENSE'), join(output, 'LICENSE.txt'));
writeFileSync(
  join(output, 'rust-licenses.txt'),
  [
    'Third-party Rust crates. The Rust standard library is available under MIT or Apache-2.0.',
    'The source of every crate is available at https://crates.io in the version named here.',
    `\nWithout a text of their own in the package. Texts of these licenses follow below:\n${silent.join('\n')}`,
    ...[...texts].map(([text, names]) => `\n==== ${names.join('\n==== ')}\n\n${text}`),
  ].join('\n'),
);
writeFileSync(
  join(output, 'npm-licenses.txt'),
  read(process.execPath, 'scripts/npm-licenses.mjs', '@cyphrnex/desktop'),
);
console.log(`${packages.size} crates, ${texts.size} texts, ${silent.length} without a text`);
