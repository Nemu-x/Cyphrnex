// Builds everything a server needs into one folder, without publishing anything: the image,
// the deployment files and their checksums. See docs/operations/production.md.
// Usage: node scripts/bundle.mjs <new output directory> [linux/amd64 | linux/arm64]
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  createReadStream,
  createWriteStream,
  readdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { createGzip } from 'node:zlib';

const [output, platform = 'linux/amd64'] = process.argv.slice(2);
if (!output || !/^linux\/(amd64|arm64)$/.test(platform)) {
  throw new Error('Expected a new output directory, and optionally linux/amd64 or linux/arm64');
}
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
if (git('status', '--porcelain')) {
  throw new Error('Commit all changes first, so that the image can be traced to a commit');
}
const [, version] = /^version = "([\w.-]+)"$/m.exec(readFileSync('Cargo.toml', 'utf8'));
const image = `cyphrnex:${version}-${git('rev-parse', '--short=10', 'HEAD')}`;
const run = (command, args) => execFileSync(command, args, { stdio: 'inherit' });

run(process.execPath, ['scripts/package-deployment.mjs', '--local', image, output]);
run('docker', [
  ...['build', '--platform', platform, '--file', 'deploy/docker/Dockerfile'],
  ...['--tag', image, '--load', '.'],
]);

const save = spawn('docker', ['save', image], { stdio: ['ignore', 'pipe', 'inherit'] });
const ended = new Promise((resolve, reject) => {
  save.on('error', reject);
  save.on('close', resolve);
});
await pipeline(save.stdout, createGzip(), createWriteStream(join(output, 'image.tar.gz')));
if ((await ended) !== 0) throw new Error('docker save failed');

const sums = [];
for (const file of readdirSync(output).sort()) {
  const hash = createHash('sha256');
  await pipeline(createReadStream(join(output, file)), hash);
  sums.push(`${hash.digest('hex')}  ${file}\n`);
}
writeFileSync(join(output, 'SHA256SUMS'), sums.join(''));
console.log(`${image} for ${platform} is ready in ${output}`);
