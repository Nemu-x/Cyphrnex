// Drives the installed Linux package in a container, next to the test stack. Build it first:
// node scripts/build-desktop-linux.mjs --test
import { execFileSync, spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { newEmail, password, register, url } from '../browser/helpers.mjs';

const image = 'cyphrnex-desktop-test';
const isBuilt = spawnSync('docker', ['image', 'inspect', image]).status === 0;

test(
  'the Linux package works against the real stack',
  { skip: !isBuilt && 'the image was not built', timeout: 300_000 },
  async (t) => {
    const browser = await chromium.launch({ channel: 'chromium' });
    t.after(() => browser.close());
    const page = await browser.newPage();
    await page.goto(url);
    const email = newEmail();
    await register(page, email);
    const script = join(import.meta.dirname, 'linux-window.mjs').replaceAll('\\', '/');
    const shots = process.env.SCREENSHOTS;
    execFileSync(
      'docker',
      [
        ...[
          'run',
          '--rm',
          '--init',
          '--shm-size=512m',
          '--network=container:cyphrnex-test-cyphrnex-1',
        ],
        ...['--env', `EMAIL=${email}`, '--env', `PASSWORD=${password}`],
        // The port inside of the container.
        ...['--env', 'SERVER=http://localhost:8080'],
        ...['--volume', `${script}:/test/window.mjs:ro`],
        ...(shots ? ['--volume', `${shots}:/shots`] : []),
        ...[image, '--test', '--test-reporter=spec', '/test/window.mjs'],
      ],
      { stdio: 'inherit' },
    );
  },
);
