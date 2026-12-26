// Prepares the deployment files of a release: the same Compose files as in the
// repository, but with the published image instead of a local build.
// Usage: node scripts/package-deployment.mjs <image@digest> <output directory>
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [image, output] = process.argv.slice(2);
if (!/^[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}$/.test(image ?? '') || !output) {
  throw new Error('Expected an image with tag and digest, and an output directory');
}

const source = 'deploy/docker';
const compose = readFileSync(join(source, 'compose.yaml'), 'utf8')
  .replace('${CYPHRNEX_IMAGE:-cyphrnex:dev}', image)
  .replace(/^ {4}build:\n(?: {6}.*\n)+/m, '');
if (!compose.includes(image) || compose.includes('build:')) {
  throw new Error('compose.yaml has an unexpected structure');
}

mkdirSync(output);
writeFileSync(join(output, 'compose.yaml'), compose);
for (const file of ['compose.server.yaml', 'setup.sh', 'setup.ps1']) {
  copyFileSync(join(source, file), join(output, file));
}
copyFileSync('docs/operations/docker.md', join(output, 'README.md'));
copyFileSync('docs/operations/backup.md', join(output, 'backup.md'));
copyFileSync('LICENSE', join(output, 'LICENSE'));
