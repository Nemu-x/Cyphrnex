// Checks the desktop application on Linux and builds its packages in Docker, on any system.
//
//   node scripts/build-desktop-linux.mjs          packages in apps/desktop/linux/packages
//   node scripts/build-desktop-linux.mjs --test   only the image for tests/desktop
//
// Needs the client core and Rust, see docs/DEVELOPMENT.md.
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

const cwd = join(import.meta.dirname, '..');
const run = (command) => execFileSync(command, { cwd, shell: true, stdio: 'inherit' });

run('pnpm --filter @cyphrnex/desktop build');
run('node scripts/desktop-licenses.mjs');
const output = process.argv.includes('--test')
  ? '--target test --tag cyphrnex-desktop-test'
  : '--target packages --output apps/desktop/linux/packages';
run(`docker build --file apps/desktop/linux/Dockerfile ${output} .`);
