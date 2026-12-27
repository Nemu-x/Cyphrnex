import { execFileSync, spawn } from 'node:child_process';
import { createWriteStream, readFileSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { createGzip } from 'node:zlib';

/** Writes everything that a server without internet has to load: Cyphrnex and PostgreSQL. */
export async function saveImages(image, file, platform) {
  const compose = readFileSync('deploy/docker/compose.yaml', 'utf8');
  const [, source, version] = /image: (postgres:([\w.-]+)@sha256:[0-9a-f]{64})/.exec(compose);
  // The name that package-deployment.mjs writes into the files of the bundle.
  const database = `cyphrnex-postgres:${version}`;
  // Built instead of tagged, because a tag could stand for another platform.
  execFileSync('docker', ['build', '--platform', platform, '--tag', database, '--load', '-'], {
    input: `FROM ${source}\n`,
    stdio: ['pipe', 'inherit', 'inherit'],
  });
  const save = spawn('docker', ['save', image, database], { stdio: ['ignore', 'pipe', 'inherit'] });
  const ended = new Promise((resolve, reject) => {
    save.on('error', reject);
    save.on('close', resolve);
  });
  await pipeline(save.stdout, createGzip(), createWriteStream(file));
  if ((await ended) !== 0) throw new Error('docker save failed');
}
