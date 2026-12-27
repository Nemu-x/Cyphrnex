import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import * as containers from './containers.mjs';
import {
  createDatabase,
  docker,
  extract,
  host,
  insert,
  logs,
  plain,
  presented,
} from './containers.mjs';

// Pebble is the test server of Let's Encrypt. It issues certificates that nobody trusts.
const authority =
  'ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef';
const nameserver =
  'ghcr.io/letsencrypt/pebble-challtestsrv@sha256:0152c8cb506e2ecba2900ed47d23932e27e3e6575a7d2c8ef93c7719ee3dea4c';
const network = 'cyphrnex-test-acme';
const server = `${network}-server`;
const names = ['pebble', 'dns', 'cloudflare'];

const inServer = (...command) => docker('exec', server, ...command);

const eventually = (action) => containers.eventually(server, action);

function cleanUp() {
  containers.cleanUp(network, [server, ...names.map((name) => `${network}-${name}`)]);
}

function startAuthority(...pebbleOptions) {
  const start = (name, ...rest) =>
    docker(
      ...['run', '--detach', '--name', `${network}-${name}`],
      ...['--network', network, '--network-alias', name, ...rest],
    );
  start('dns', nameserver, '-defaultIPv6', '', '-defaultIPv4', '127.0.0.1');
  const dockerfile = join(import.meta.dirname, '../../deploy/docker/Dockerfile');
  const node = / (node:\S+)/.exec(readFileSync(dockerfile, 'utf8'))[1];
  const script = readFileSync(join(import.meta.dirname, 'cloudflare.mjs'), 'utf8');
  start('cloudflare', node, 'node', '--input-type=module', '--eval', script);

  const pebble = `${network}-pebble`;
  docker(
    ...['create', '--name', pebble, '--network', network, '--network-alias', 'pebble'],
    ...['--env', 'PEBBLE_VA_NOSLEEP=1', authority, '-config', '/test/config/pebble-config.json'],
    ...pebbleOptions,
  );
  // Nginx of the server listens on 8080, which port 80 usually leads to.
  const file = '/test/config/pebble-config.json';
  const config = JSON.parse(extract(pebble, file));
  config.pebble.httpPort = 8080;
  insert(pebble, file, JSON.stringify(config));
  docker('start', pebble);
  return extract(pebble, '/test/certs/pebble.minica.pem');
}

function startServer(settings) {
  containers.createServer(
    server,
    network,
    {
      CYPHRNEX_TLS: 'acme',
      CYPHRNEX_ACME_TERMS: 'agreed',
      CYPHRNEX_ACME_AUTHORITY: 'https://pebble:14000/dir',
      SSL_CERT_FILE: '/data/authority.crt',
      ...settings,
    },
    ...['--publish', '127.0.0.1:8091:8080', '--publish', '127.0.0.1:8092:8443'],
  );
}

function prepare() {
  cleanUp();
  docker('network', 'create', network);
  createDatabase();
}

async function obtain(settings, ...pebbleOptions) {
  prepare();
  const trusted = startAuthority(...pebbleOptions);
  startServer(settings);
  insert(server, '/data/authority.crt', trusted);
  docker('start', server);
  // Nginx presents it a moment before the health check has confirmed it.
  await eventually(async () => logs(server).includes('a new one is in use'));
  return eventually(presented);
}

test('certificates through ACME', { timeout: 300_000 }, async (t) => {
  t.after(cleanUp);
  let first;

  await t.test('a proof on port 80 is enough for the first certificate', async () => {
    first = await obtain({});
    assert.equal(first.subjectaltname, `DNS:${host}`);
    assert.match(first.issuer.CN, /^Pebble/);
    assert.deepEqual(await plain('/vault'), { status: 308, location: `https://${host}/vault` });
    assert.doesNotMatch(inServer('ls', '/data/tls'), /failed/);
    // The proof is gone, and private files are private.
    assert.equal(inServer('find', '/tmp/acme', '-type', 'f'), '');
    assert.equal(inServer('find', '/data/tls', '-type', 'f', '!', '-perm', '600'), '');
  });

  await t.test('nothing happens until it is time', async () => {
    inServer('certificates', 'renew');
    assert.equal((await presented()).serialNumber, first.serialNumber);
  });

  await t.test('a renewal replaces it without an interruption', async () => {
    // Does not block this process, so that the visitor can come meanwhile.
    const renewal = ['exec', server, 'certificates', 'renew', '--force'];
    const { failures, visits } = await containers.visitDuring(() =>
      promisify(execFile)('docker', renewal),
    );
    assert.equal(failures, 0);
    assert.ok(visits > 10, `only ${visits} visits`);
    const second = await presented();
    assert.notEqual(second.serialNumber, first.serialNumber);
    first = second;
  });

  await t.test('without the authority, the certificate stays', async () => {
    docker('stop', '--time', '0', `${network}-pebble`);
    assert.throws(() => inServer('certificates', 'renew', '--force'));
    assert.equal((await presented()).serialNumber, first.serialNumber);
    assert.match(inServer('ls', '/data/tls'), /failed/);
    // Also after a restart.
    docker('restart', server);
    assert.equal((await eventually(presented)).serialNumber, first.serialNumber);
  });

  await t.test('a certificate that Nginx refuses is taken back', async () => {
    // Stands in for a mistake that the check of the server does not notice.
    const broken = '/data/tls/broken';
    const command = `mkdir ${broken} && cp /data/tls/current/tls.key ${broken} && echo no > ${broken}/tls.crt
      printf '#!/bin/sh\\necho ${broken}\\n' > /data/cyphrnex-server && chmod +x /data/cyphrnex-server
      PATH=/data:$PATH certificates renew`;
    assert.throws(() => inServer('sh', '-c', command), /going back/);
    assert.equal((await presented()).serialNumber, first.serialNumber);
    assert.equal((await eventually(presented)).serialNumber, first.serialNumber);
  });

  // Offers a copy of the present certificate as a new one.
  const offer = (name, before) => {
    const folder = `/data/tls/${name}`;
    const command = `cp -rL /data/tls/current ${folder} && ${before}
      printf '#!/bin/sh\\necho ${folder}\\n' > /data/cyphrnex-server && chmod +x /data/cyphrnex-server
      PATH=/data:$PATH certificates renew`;
    return inServer('sh', '-c', command);
  };

  await t.test('a certificate that cannot be stored is not taken for a new one', async () => {
    // A folder in the way of the link.
    assert.throws(() => offer('homeless', 'mkdir /data/tls/next'), /could not be stored/);
    assert.match(inServer('ls', '/data/tls'), /failed/);
    assert.doesNotMatch(inServer('readlink', '/data/tls/current'), /homeless/);
    inServer('rm', '-r', '/data/tls/next', '/data/tls/homeless');
  });

  await t.test('a missing database does not cost a good certificate', async () => {
    docker('network', 'disconnect', 'cyphrnex-test_database', server);
    offer('good', 'true');
    assert.match(inServer('readlink', '/data/tls/current'), /good/);
    assert.doesNotMatch(inServer('ls', '/data/tls'), /failed/);
  });

  await t.test('a record at Cloudflare works without port 80', async () => {
    const certificate = await obtain(
      {
        CYPHRNEX_ACME_CHALLENGE: 'cloudflare',
        CYPHRNEX_ACME_DNS_SECONDS: '0',
        CYPHRNEX_CLOUDFLARE_TOKEN: 'synthetic-token',
        CYPHRNEX_CLOUDFLARE_API: 'http://cloudflare:8080',
      },
      '-dnsserver',
      'dns:8053',
    );
    assert.equal(certificate.subjectaltname, `DNS:${host}`);
    const open = inServer('wget', '-q', '-O', '-', 'http://cloudflare:8080/open');
    assert.equal(JSON.parse(open).result, 0, 'the record was removed');
    assert.ok(!logs(server).includes('synthetic-token'));
  });
});

test('addresses come only from trusted proxies', { timeout: 120_000 }, async (t) => {
  t.after(cleanUp);
  // The first address is what a visitor claims, the second is what the proxy saw.
  const forwarded = { 'x-forwarded-for': '198.51.100.1, 203.0.113.9' };
  const visit = async (trusted) => {
    prepare();
    const subnet = docker('network', 'inspect', network, '--format', '{{json .IPAM.Config}}');
    const own = JSON.parse(subnet).map((config) => config.Subnet);
    startServer({ CYPHRNEX_TLS: 'off', CYPHRNEX_TRUSTED_PROXIES: trusted ?? own.join(', ') });
    docker('start', server);
    await eventually(async () => (await plain('/api/health/ready')).status === 200);
    await plain('/from-a-visitor', forwarded);
    // The log of Nginx starts each line with the address.
    return eventually(async () => /^(\S+) .*from-a-visitor/m.exec(logs(server))?.[1]);
  };
  assert.equal(await visit(null), '203.0.113.9');
  for (const others of ['', '192.0.2.1']) {
    assert.doesNotMatch(await visit(others), /^(203|198)\./);
  }
});
