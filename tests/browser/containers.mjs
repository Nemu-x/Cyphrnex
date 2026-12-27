/** A server of its own next to the test stack, for what cannot be tested in the stack. */
import { execFileSync, spawnSync } from 'node:child_process';
import { get } from 'node:http';
import { setTimeout } from 'node:timers/promises';
import { connect } from 'node:tls';
import { compose } from './helpers.mjs';

export const host = 'vault.example.test';
const database = 'certificate_test';

export const docker = (...command) =>
  execFileSync('docker', command, { encoding: 'utf8', stdio: 'pipe' });

/** Everything, because the server writes to one stream and the scripts to the other. */
export function logs(container) {
  const { stdout, stderr } = spawnSync('docker', ['logs', container], { encoding: 'utf8' });
  return stdout + stderr;
}

export function ignoringErrors(...command) {
  try {
    docker(...command);
  } catch {
    // It does not exist.
  }
}

function sql(command) {
  const psql = ['psql', '--username=cyphrnex', '--quiet', `--command=${command}`];
  compose('cyphrnex-test', ['exec', '--no-TTY', 'postgres', ...psql]);
}

/** Removes the containers, their network and the database. */
export function cleanUp(network, containers) {
  for (const name of containers) ignoringErrors('rm', '--force', '--volumes', name);
  ignoringErrors('network', 'rm', network);
  sql(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
}

export function createDatabase() {
  sql(`CREATE DATABASE ${database}`);
}

/** Creates the server without starting it, so that files can be added before. */
export function createServer(name, network, environment, ...options) {
  const all = {
    CYPHRNEX_ORIGIN: `https://${host}`,
    CYPHRNEX_DATABASE_URL: `postgres://cyphrnex:synthetic@postgres/${database}`,
    ...environment,
  };
  docker(
    ...['create', '--name', name, '--network', network, '--network-alias', host],
    ...['--read-only', '--tmpfs', '/tmp:uid=101,gid=101,mode=0700', ...options],
    ...Object.entries(all).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
    'cyphrnex:test',
  );
  docker('network', 'connect', 'cyphrnex-test_database', name);
}

/** Reads a file of a container through an archive, which also works while it is stopped. */
export function extract(container, path) {
  const archive = execFileSync('docker', ['cp', `${container}:${path}`, '-'], { stdio: 'pipe' });
  const size = parseInt(archive.subarray(124, 136).toString(), 8);
  return archive.subarray(512, 512 + size).toString();
}

export function insert(container, path, content) {
  const name = path.split('/').at(-1);
  const header = Buffer.alloc(512);
  header.write(name, 0);
  header.write('0000644\0', 100);
  header.write('0000000\0'.repeat(2), 108);
  header.write(`${Buffer.byteLength(content).toString(8).padStart(11, '0')}\0`, 124);
  header.write('00000000000\0', 136);
  header.write('        0', 148);
  header.write('ustar\0' + '00', 257);
  const sum = header.reduce((total, byte) => total + byte, 0);
  header.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
  const data = Buffer.from(content);
  const padding = Buffer.alloc((512 - (data.length % 512)) % 512);
  const input = Buffer.concat([header, data, padding, Buffer.alloc(1024)]);
  execFileSync('docker', ['cp', '-', `${container}:${path.slice(0, -name.length)}`], { input });
}

/** The certificate that browsers get. With an authority it is verified, otherwise not judged. */
export function presented(authority) {
  return new Promise((resolve, reject) => {
    const trust = authority ? { ca: authority } : { rejectUnauthorized: false };
    const options = { host: '127.0.0.1', port: 8092, servername: host, ...trust };
    const socket = connect(options, () => {
      resolve(socket.getPeerCertificate());
      socket.end();
    });
    socket.on('error', reject);
  });
}

export function plain(path, more = {}) {
  return new Promise((resolve, reject) => {
    get({ host: '127.0.0.1', port: 8091, path, headers: { host, ...more } }, (response) => {
      response.resume();
      resolve({ status: response.statusCode, location: response.headers.location });
    }).on('error', reject);
  });
}

export async function eventually(server, action) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    const result = await action().catch(() => null);
    if (result) return result;
    await setTimeout(500);
  }
  throw new Error(logs(server));
}

/** Connects again and again during a change. Returns how many visits failed. */
export async function visitDuring(action) {
  let failures = 0;
  let visits = 0;
  let isDone = false;
  const visitor = (async () => {
    while (!isDone) {
      await presented().catch(() => (failures += 1));
      visits += 1;
      await setTimeout(50);
    }
  })();
  try {
    await action();
  } finally {
    isDone = true;
    await visitor;
  }
  return { failures, visits };
}
