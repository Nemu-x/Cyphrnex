/**
 * Starts the directory for the tests of LDAP and Active Directory, and returns the
 * environment the tests need. Run directly, it prints that for use in a shell.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const name = 'cyphrnex-check-directory';

function docker(...command) {
  return execFileSync('docker', command, { encoding: 'utf8', stdio: 'pipe' });
}

export function stopDirectory() {
  try {
    docker('rm', '--force', name);
  } catch {
    // Without Docker, starting reports the reason.
  }
}

export function startDirectory() {
  stopDirectory();
  docker('build', '--quiet', '--tag', name, join(import.meta.dirname, '../tests/directory'));
  const ports = ['--publish', '127.0.0.1:55389:389', '--publish', '127.0.0.1:55636:636'];
  docker('run', '--rm', '--detach', '--name', name, ...ports, name);
  const certificate = join(mkdtempSync(join(tmpdir(), 'cyphrnex-directory-')), 'ca.crt');
  docker('cp', `${name}:/certs/ca.crt`, certificate);
  // The server trusts what this file contains, as it does with an own authority of a company.
  return { SSL_CERT_FILE: certificate };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const [key, value] of Object.entries(startDirectory())) {
    console.log(`export ${key}='${value.replaceAll('\\', '/')}'`);
  }
}
