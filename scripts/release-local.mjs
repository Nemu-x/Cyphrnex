// Builds everything that a release consists of on this computer. Publishes nothing, creates no
// tag and signs nothing. See docs/operations/releases.md.
// Usage: node scripts/release-local.mjs <new output directory>
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [output] = process.argv.slice(2);
if (!output || existsSync(output)) throw new Error('Expected a new output directory');
const read = (command, ...args) => execFileSync(command, args, { encoding: 'utf8' }).trim();
const run = (command, ...args) => execFileSync(command, args, { stdio: 'inherit' });
const script = (name, ...args) => run(process.execPath, `scripts/${name}`, ...args);

if (read('git', 'status', '--porcelain')) throw new Error('Commit all changes first');
const commit = read('git', 'rev-parse', 'HEAD');
const [, version] = /^version = "([\w.-]+)"$/m.exec(readFileSync('Cargo.toml', 'utf8'));
const versionOf = (file) => JSON.parse(readFileSync(file, 'utf8')).version;
// Stores accept numbers only, and each one once: prereleases must not use the final one.
const numbers = version.startsWith('1.0.0-') ? /^0\.99\.\d+$/ : version.split('-')[0];
const extension = versionOf('apps/browser-extension/package.json');
if (!(numbers instanceof RegExp ? numbers.test(extension) : extension === numbers)) {
  throw new Error(`the extension has version ${extension} instead of ${numbers}`);
}
if (!readFileSync('CHANGELOG.md', 'utf8').includes(`## ${version}`)) {
  console.warn(`CHANGELOG.md has no section for ${version} yet, only unreleased changes`);
}

mkdirSync(output, { recursive: true });
script('bundle.mjs', join(output, 'server'));

// The same reproducible environment as for the image, and with the licences.
run(
  ...['docker', 'buildx', 'build', '--file', 'deploy/docker/Dockerfile'],
  ...['--target', 'client-core', '--output', 'packages/client-core/generated', '.'],
);
execFileSync('pnpm --filter @cyphrnex/browser-extension build', { shell: true, stdio: 'inherit' });
script('package-extension.mjs', version, output);

// Mozilla asks for the source of extensions, and the licence promises it to everyone.
const source = `cyphrnex-${version}-source.tar.gz`;
run(
  ...['git', 'archive', '--format', 'tar.gz', '--prefix', `cyphrnex-${version}/`],
  ...['--output', join(output, source), 'HEAD'],
);

const compose = readFileSync(join(output, 'server', 'compose.yaml'), 'utf8');
const [, image] = /image: (cyphrnex:\S+)/.exec(compose);
const [, database] = /image: (cyphrnex-postgres:\S+)/.exec(compose);
script('inventory.mjs', image, output, database);

writeFileSync(join(output, 'COMMIT'), `${commit}\n`);
// The folder of the server has checksums of its own.
const files = readdirSync(output, { withFileTypes: true }).filter((entry) => entry.isFile());
const names = [...files.map(({ name }) => name), 'server/SHA256SUMS'].sort();
const sums = names.map((name) => {
  const hash = createHash('sha256').update(readFileSync(join(output, name)));
  return `${hash.digest('hex')}  ${name}\n`;
});
writeFileSync(join(output, 'SHA256SUMS'), sums.join(''));
console.log(`${version} from ${commit} is ready in ${output}. Nothing was published.`);
