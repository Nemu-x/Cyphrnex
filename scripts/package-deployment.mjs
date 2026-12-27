// Prepares the deployment files of a release: the same Compose files as in the
// repository, but with a finished image instead of a local build.
// Usage: node scripts/package-deployment.mjs <image@digest> <output directory>
// With --local the image is not published and comes with the files, see bundle.mjs.
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const local = process.argv.includes('--local');
const [image, output] = process.argv.slice(2).filter((argument) => argument !== '--local');
const expected = local ? /^cyphrnex:[\w.-]+$/ : /^[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}$/;
if (!expected.test(image ?? '') || !output) {
  throw new Error('Expected an image with tag and digest, and an output directory');
}

const source = 'deploy/docker';
const postgres = /image: (postgres:([\w.-]+)@sha256:[0-9a-f]{64})/;
let compose = readFileSync(join(source, 'compose.yaml'), 'utf8')
  .replace(
    '${CYPHRNEX_IMAGE:-cyphrnex:dev}',
    // Never look for an unpublished image in a public registry.
    local ? `${image}\n    pull_policy: never` : image,
  )
  .replace(/^ {4}build:\n(?: {6}.*\n)+/m, '');
if (!compose.includes(image) || compose.includes('build:') || !postgres.test(compose)) {
  throw new Error('compose.yaml has an unexpected structure');
}

// A saved image has no digest any more. SHA256SUMS protects the file instead.
if (local) {
  compose = compose.replace(postgres, 'image: cyphrnex-postgres:$2\n    pull_policy: never');
}

mkdirSync(output);
writeFileSync(join(output, 'compose.yaml'), compose);
for (const file of ['compose.server.yaml', 'setup.sh', 'setup.ps1']) {
  copyFileSync(join(source, file), join(output, file));
}
copyFileSync('docs/operations/docker.md', join(output, 'README.md'));
for (const file of [
  'production.md',
  'backup.md',
  'company-sign-in.md',
  'closed-network.md',
  'microsoft-365-mail.md',
]) {
  copyFileSync(join('docs/operations', file), join(output, file));
}
copyFileSync('docs/migration/psono.md', join(output, 'psono.md'));
copyFileSync('scripts/psono-access.sql', join(output, 'psono-access.sql'));
copyFileSync('LICENSE', join(output, 'LICENSE'));
