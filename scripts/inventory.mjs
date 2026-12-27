// Lists all components (SBOM, CycloneDX) of the images and the source, and compares them with
// known vulnerabilities. The scanners run without network and without access to Docker. Only
// their list of vulnerabilities is downloaded, and nothing is sent.
// Usage: node scripts/inventory.mjs <image> <output directory> [database image]
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const syft =
  'anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03';
const grype =
  'anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77';
const lists = [
  'Cargo.lock',
  'apps/desktop/src-tauri/Cargo.lock',
  'pnpm-lock.yaml',
  '.github/workflows',
];

const [image, output, database] = process.argv.slice(2);
if (!image || !output) throw new Error('Expected an image and an output directory');
mkdirSync(output, { recursive: true });
const run = (command, args, options) =>
  execFileSync(command, args, {
    maxBuffer: 2 ** 28,
    stdio: ['pipe', 'pipe', 'inherit'],
    ...options,
  });
const work = mkdtempSync(join(tmpdir(), 'cyphrnex-inventory-'));
const volume = 'cyphrnex-grype';
const scan = (...args) =>
  run('docker', ['run', '--rm', '--network', 'none', '--volume', `${work}:/work:ro`, ...args]);

try {
  run('docker', [
    ...['run', '--rm', '--volume', `${volume}:/db`, '--env', 'GRYPE_DB_CACHE_DIR=/db'],
    ...[grype, 'db', 'update'],
  ]);
  const sources = { image: `docker-archive:/work/image.tar`, source: 'dir:/work/source' };
  run('docker', ['save', '--output', join(work, 'image.tar'), image]);
  if (database) {
    run('docker', ['save', '--output', join(work, 'database.tar'), database]);
    sources.database = 'docker-archive:/work/database.tar';
  }
  mkdirSync(join(work, 'source'));
  const archive = run('git', ['archive', 'HEAD', ...lists]);
  run('tar', ['-x', '-f', '-'], { cwd: join(work, 'source'), input: archive });

  const report = [];
  for (const [name, source] of Object.entries(sources)) {
    const inventory = scan(syft, 'scan', source, '--quiet', '--output', 'cyclonedx-json');
    writeFileSync(join(output, `sbom-${name}.cdx.json`), inventory);
    writeFileSync(join(work, `${name}.cdx.json`), inventory);
    const { matches } = JSON.parse(
      scan(
        ...['--volume', `${volume}:/db:ro`, '--env', 'GRYPE_DB_CACHE_DIR=/db'],
        ...['--env', 'GRYPE_DB_AUTO_UPDATE=false', '--env', 'GRYPE_CHECK_FOR_APP_UPDATE=false'],
        ...[grype, `sbom:/work/${name}.cdx.json`, '--quiet', '--output', 'json'],
      ),
    );
    const { components } = JSON.parse(inventory);
    const packages = components.filter(({ purl }) => purl);
    report.push(
      `${name}: ${packages.length} components, ${matches.length} possible vulnerabilities`,
    );
    const found = matches.map(({ artifact, vulnerability }) =>
      [
        vulnerability.severity.padEnd(10),
        vulnerability.id.padEnd(22),
        `${artifact.name} ${artifact.version}`,
        vulnerability.fix.versions.length > 0 ? `(fixed in ${vulnerability.fix.versions})` : '',
      ].join(' '),
    );
    report.push(...[...new Set(found)].sort().map((line) => `  ${line.trimEnd()}`));
  }
  const text = `${report.join('\n')}\n`;
  writeFileSync(join(output, 'vulnerabilities.txt'), text);
  console.log(text);
} finally {
  rmSync(resolve(work), { recursive: true, force: true });
}
