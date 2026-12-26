// Fails when an installed npm package uses a licence outside the allowlist.
import { execSync } from 'node:child_process';

const allowed = new Set([
  '0BSD',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'BlueOak-1.0.0',
  'CC-BY-4.0',
  'CC0-1.0',
  'ISC',
  'MIT',
  'MIT-0',
  'MPL-2.0',
  'Python-2.0',
]);

const report = JSON.parse(execSync('pnpm licenses list --json', { encoding: 'utf8' }));
const accepts = (expression) =>
  expression
    .replace(/[()]/g, '')
    .split(' OR ')
    .some((option) => option.split(' AND ').every((id) => allowed.has(id.trim())));

const rejected = Object.entries(report).filter(([license]) => !accepts(license));
for (const [license, packages] of rejected) {
  console.error(`${license}: ${packages.map((entry) => entry.name).join(', ')}`);
}
if (rejected.length > 0) process.exit(1);
console.log(`Licences accepted: ${Object.keys(report).join(', ')}`);
