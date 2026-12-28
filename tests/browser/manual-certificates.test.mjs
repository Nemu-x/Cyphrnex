import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright-core';
import * as containers from './containers.mjs';
import { docker, extract, host, insert, logs, presented, visitDuring } from './containers.mjs';
import { administer, networkSettled, password } from './helpers.mjs';

const network = 'cyphrnex-test-manual';
const server = `${network}-server`;
const gateway = `${network}-gateway`;
const authority = `${network}-authority`;
const address = `https://${host}:8092`;
const inServer = (...command) => docker('exec', server, ...command);
const openssl = (script) => docker('exec', authority, 'sh', '-ec', `cd /tmp; ${script}`);
const read = (file) => extract(authority, `/tmp/${file}`);
const cleanUp = () => containers.cleanUp(network, [server, gateway, authority]);

/** Lets an authority in the middle sign, as companies do it. */
function sign(name, request, names = `DNS:${host}`) {
  openssl(`printf 'subjectAltName=${names}\\n' > ${name}.ext
    openssl x509 -req -in ${request} -CA middle.crt -CAkey middle.key -days 90 -extfile ${name}.ext -out ${name}.own
    cat ${name}.own middle.crt > ${name}.crt`);
}

function issue(name, names) {
  openssl(
    `openssl req -newkey rsa:2048 -nodes -subj /CN=${name} -keyout ${name}.key -out ${name}.csr`,
  );
  sign(name, `${name}.csr`, names);
}

function startAuthority() {
  docker('build', '--quiet', '--tag', authority, join(import.meta.dirname, '../directory'));
  docker('run', '--detach', '--name', authority, '--network', 'none', authority, 'sleep', '600');
  const ca = '-extfile ca.ext -days 365';
  openssl(`printf 'basicConstraints=critical,CA:TRUE\\n' > ca.ext
    for name in root middle; do
      openssl req -newkey rsa:2048 -nodes -subj "/CN=Synthetic $name" -keyout $name.key -out $name.csr
    done
    openssl x509 -req -in root.csr -signkey root.key ${ca} -out root.crt
    openssl x509 -req -in middle.csr -CA root.crt -CAkey root.key ${ca} -out middle.crt`);
  issue('good');
  issue('second');
  issue('other', 'DNS:other.example.test');
}

/** The server is in networks without any way out. Only this container leads to it. */
function startGateway() {
  const dockerfile = join(import.meta.dirname, '../../deploy/docker/Dockerfile');
  const node = / (node:\S+)/.exec(readFileSync(dockerfile, 'utf8'))[1];
  const script = `const net = require('node:net');
    for (const port of [8080, 8443]) net.createServer((from) => {
      const to = net.connect(port, '${host}');
      from.pipe(to).pipe(from);
      from.on('error', () => to.destroy());
      to.on('error', () => from.destroy());
    }).listen(port);`;
  docker(
    ...['create', '--name', gateway, '--publish', '127.0.0.1:8091:8080'],
    ...['--publish', '127.0.0.1:8092:8443', node, 'node', '--eval', script],
  );
  docker('network', 'connect', network, gateway);
  docker('start', gateway);
}

let browser;
let page;
before(async () => {
  cleanUp();
  docker('network', 'create', '--internal', network);
  containers.createDatabase();
  startAuthority();
  startGateway();
  containers.createServer(
    server,
    network,
    {
      CYPHRNEX_ORIGIN: address,
      CYPHRNEX_TLS: 'manual',
      CYPHRNEX_SETUP_CODE: 'synthetic-setup-code',
    },
    ...['--volume', '/certs'],
  );
  docker('start', server);
  browser = await chromium.launch({
    channel: 'chromium',
    args: [`--host-resolver-rules=MAP ${host} 127.0.0.1`],
  });
  // The temporary certificate is one that browsers warn about.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'en-US' });
  page = await context.newPage();
});
after(async () => {
  await browser?.close();
  cleanUp();
});

const pem = (name, text) => ({ name, mimeType: 'text/plain', buffer: Buffer.from(text) });
const click = (name) => page.getByRole('button', { name, exact: true }).click();

async function check(chain, key) {
  await page.getByLabel(/^Certificate, followed/).setInputFiles(pem('tls.crt', chain));
  await page.getByLabel(/^Private key/).setInputFiles(key ? pem('tls.key', key) : []);
  await click('Check');
}

/** Asks for the master password only if the last time was long ago. */
async function confirmed(result) {
  const prompt = page.getByRole('form', { name: 'Confirm it is you' });
  await result.or(prompt).first().waitFor();
  if (await prompt.isVisible()) {
    await prompt.getByLabel('Master password').fill(password);
    await prompt.getByRole('button').first().click();
    await result.waitFor();
  }
}

test('manual certificates in a closed network', { timeout: 300_000 }, async (t) => {
  let present;
  const root = () => read('root.crt');

  await t.test('without any, the server starts with a temporary one', async () => {
    present = await containers.eventually(server, presented);
    assert.equal(present.subjectaltname, `DNS:${host}`);
    // Compared by administrators before they enter anything.
    assert.ok(logs(server).includes(present.fingerprint256.replaceAll(':', '')));
    await assert.rejects(presented(root()));
    assert.throws(() => inServer('wget', '-q', '-T', '3', '-O', '-', 'http://1.1.1.1/'));
    // The same one after a restart.
    docker('restart', server);
    const again = await containers.eventually(server, presented);
    assert.equal(again.fingerprint256, present.fingerprint256);
    // Shown each time, because the log ends with its container.
    const shown = logs(server).split(present.fingerprint256.replaceAll(':', ''));
    assert.equal(shown.length, 3);
  });

  await t.test('mistakes are named, and change nothing', async () => {
    await containers.eventually(server, async () => inServer('entrypoint', 'health') === '');
    await networkSettled();
    await administer(page, address);
    await page.getByText(/There is no certificate yet/).waitFor();
    await page.getByText(present.fingerprint256).waitFor();
    for (const [chain, key, message] of [
      ['nothing', 'nothing', /no certificate in the PEM format/],
      [read('good.crt'), read('second.key'), /does not belong to this certificate/],
      [read('other.crt'), read('other.key'), /not for the address of this server/],
      [read('good.crt') + read('second.own'), read('good.key'), /do not lead to each other/],
    ]) {
      await check(chain, key);
      await page.getByText(message).waitFor();
      assert.equal(await page.getByRole('button', { name: 'Use this certificate' }).count(), 0);
    }
    assert.equal((await presented()).fingerprint256, present.fingerprint256);
  });

  await t.test('an authority signs a request, whose key never leaves the server', async () => {
    const download = page.waitForEvent('download');
    download.catch(() => {});
    await click('Create a request for an authority');
    await confirmed(page.getByLabel(/^Private key \(not needed/));
    const request = readFileSync(await (await download).path(), 'utf8');
    assert.match(request, /^-----BEGIN CERTIFICATE REQUEST-----/);
    insert(authority, '/tmp/requested.csr', request);
    sign('requested', 'requested.csr');
    await check(read('requested.crt'));
    await page.getByText(/does not know this authority/).waitFor();
    await click('Use this certificate');
    await confirmed(page.getByText(/new certificate is in use/));
    present = await presented(root());
    assert.equal(present.issuer.CN, 'Synthetic middle');
    await page.getByText(present.fingerprint256).waitFor();
    assert.equal(await page.getByText(/There is no certificate yet/).count(), 0);
    // The key was used up.
    await page.getByLabel('Private key', { exact: true }).waitFor();
    assert.doesNotMatch(inServer('ls', '/data/certificates'), /request/);
  });

  await t.test('a replacement interrupts nobody and does not expose the key', async () => {
    // Something that cannot be cleaned up is no reason to lose the new certificate.
    const stuck = 'mkdir /data/certificates/stuck; umask 077; touch /data/certificates/stuck/file';
    docker('exec', '--user', '0', server, 'sh', '-c', stuck);
    const answers = [];
    page.on('response', (response) => {
      if (response.url().includes('/api/admin/')) answers.push(response.text().catch(() => ''));
    });
    await check(read('good.crt'), read('good.key'));
    const { failures, visits } = await visitDuring(async () => {
      await click('Use this certificate');
      await confirmed(page.getByText(/new certificate is in use/));
    });
    assert.equal(failures, 0);
    assert.ok(visits > 5, `only ${visits} visits`);
    const next = await presented(root());
    assert.notEqual(next.fingerprint256, present.fingerprint256);
    present = next;
    const known = (await Promise.all(answers)).join() + logs(server);
    assert.ok(known.includes('Synthetic middle'));
    assert.ok(!known.includes('PRIVATE KEY'));
    assert.ok(!known.includes(read('good.key').split('\n')[3]));
    assert.equal(inServer('find', '/data/certificates', '-type', 'f', '!', '-perm', '600'), '');
    await page
      .getByRole('row', { name: /Certificate replaced/ })
      .or(page.getByText('Certificate replaced'))
      .first()
      .waitFor({ state: 'attached' });
  });

  await t.test('whatever goes wrong, the previous one stays', async () => {
    // Something that the check of the server does not notice.
    const broken = '/data/certificates/broken';
    inServer('sh', '-c', `mkdir ${broken}; echo no | tee ${broken}/tls.crt > ${broken}/tls.key`);
    assert.throws(() => inServer('certificates', 'use', broken), /going back/);
    assert.equal((await presented()).fingerprint256, present.fingerprint256);
    // Only what is in the folder for certificates.
    for (const other of ['/certs', '/data/certificates/current', '/data/certificates/../x', '']) {
      assert.throws(() => inServer('certificates', 'use', other), /no new certificate/);
    }
    // A folder in the way of the link.
    inServer('mkdir', '/data/certificates/next');
    await check(read('second.crt'), read('second.key'));
    await click('Use this certificate');
    await confirmed(page.getByText(/could not be put to use/));
    inServer('rm', '-r', '/data/certificates/next');
    assert.equal((await presented()).fingerprint256, present.fingerprint256);
    docker('restart', server);
    const again = await containers.eventually(server, () => presented(root()));
    assert.equal(again.fingerprint256, present.fingerprint256);
  });

  await t.test('files in the folder count again after a reset', async () => {
    assert.throws(() => inServer('certificates', 'reset'), /put tls.crt and tls.key/);
    insert(server, '/certs/tls.crt', read('second.crt'));
    insert(server, '/certs/tls.key', read('second.key'));
    docker('restart', server);
    const uploaded = await containers.eventually(server, presented);
    assert.equal(uploaded.fingerprint256, present.fingerprint256);
    assert.match(logs(server), /the one from the administration counts/);
    inServer('certificates', 'reset');
    // Together with the key.
    assert.throws(() => inServer('ls', '/data/certificates/current/tls.key'));
    const files = await presented(root());
    assert.notEqual(files.fingerprint256, present.fingerprint256);
    docker('restart', server);
    const again = await containers.eventually(server, presented);
    assert.equal(again.fingerprint256, files.fingerprint256);
  });

  await t.test('a damaged certificate locks nobody out', async () => {
    const good = '/data/certificates/00000000-0000-4000-8000-000000000000';
    const upload = `mkdir ${good}; cp /certs/tls.crt /certs/tls.key ${good}`;
    inServer('sh', '-c', `${upload}; certificates use ${good}; echo no > ${good}/tls.key`);
    inServer('test', '-e', '/data/certificates/current/tls.crt');
    docker('restart', server);
    await containers.eventually(server, () => presented(root()));
    assert.match(logs(server), /does not accept the certificate in/);
    // Files that cannot be read are a mistake, and not the same as none.
    inServer('certificates', 'configure');
    for (const mistake of ['ln -s /nowhere /certs/tls.crt', 'chmod 700 /certs']) {
      const start = `rm -f /certs/*; ${mistake}; exec su -s /bin/sh nginx -c entrypoint`;
      const options = [
        'run',
        '--rm',
        '--user',
        '0',
        '--volume',
        '/certs',
        '--env',
        'CYPHRNEX_TLS=manual',
      ];
      const run = () => docker(...options, '--entrypoint', 'sh', 'cyphrnex:test', '-c', start);
      assert.throws(run, /not readable by user 101/);
    }
  });
});
