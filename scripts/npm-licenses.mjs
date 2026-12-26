// Prints the license texts of the npm packages that an application ships. Needs the
// pnpm store that the packages were installed from.
// Usage: node scripts/npm-licenses.mjs <workspace package>
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const application = process.argv[2];
if (!/^@cyphrnex\/[a-z-]+$/.test(application ?? '')) throw new Error('Expected a package name');

const report = JSON.parse(
  execFileSync('pnpm', ['licenses', 'list', '--prod', '--json', '--filter', `${application}...`], {
    encoding: 'utf8',
    // Windows can only start pnpm through a shell. The argument was checked above.
    shell: process.platform === 'win32',
  }),
);
console.log('Third-party npm packages.');
for (const [license, packages] of Object.entries(report)) {
  for (const { name, versions, paths } of packages) {
    console.log(`\n==== ${name} ${versions.join(', ')}: ${license}`);
    const files = readdirSync(paths[0]).filter((file) =>
      /^(licen[cs]e|copying|notice)/i.test(file),
    );
    for (const file of files) console.log(`\n${readFileSync(join(paths[0], file), 'utf8')}`);
  }
}
