import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { saveImages } from '../../scripts/images.mjs';
import { docker, eventually, ignoringErrors, logs } from './containers.mjs';

// An empty server with its own Docker and no network at all, not even a name server.
const server = 'cyphrnex-test-closed';
const image =
  'docker:29-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c';

test('a bundle starts on a server without any network', { timeout: 300_000 }, async (t) => {
  const folder = mkdtempSync(join(tmpdir(), 'cyphrnex-bundle-'));
  const bundle = join(folder, 'bundle');
  const cleanUp = () => ignoringErrors('rm', '--force', '--volumes', server);
  cleanUp();
  t.after(() => {
    cleanUp();
    rmSync(folder, { recursive: true });
  });
  const script = ['scripts/package-deployment.mjs', '--local', 'cyphrnex:test', bundle];
  execFileSync(process.execPath, script);
  await saveImages('cyphrnex:test', join(bundle, 'image.tar.gz'), 'linux/amd64');

  docker('run', '--detach', '--privileged', '--network', 'none', '--name', server, image);
  const run = (command) => docker('exec', server, 'sh', '-ec', `cd /bundle; ${command}`);
  docker('cp', bundle, `${server}:/bundle`);
  await eventually(server, async () => run('docker info'));
  run('docker load --input image.tar.gz && sh setup.sh');
  run(`echo COMPOSE_FILE=compose.yaml:compose.server.yaml >> .env
    echo CYPHRNEX_ORIGIN=https://vault.example.test >> .env`);
  assert.throws(() => run('docker pull alpine'));

  try {
    run('docker compose up --detach --wait');
  } catch (error) {
    throw new Error(`${error.stderr}\n${run('docker compose logs')}\n${logs(server)}`, {
      cause: error,
    });
  }
  run('wget -q --no-check-certificate -O - https://127.0.0.1/api/health/ready');
  assert.match(run('docker compose logs cyphrnex 2>&1'), /fingerprint/);
  const page = run('wget -q --no-check-certificate -O - https://127.0.0.1/');
  assert.match(page, /<title>/);
  // Nothing on the first page would be loaded from elsewhere.
  assert.doesNotMatch(page, /(src|href)="(https?:)?\/\//);
});
