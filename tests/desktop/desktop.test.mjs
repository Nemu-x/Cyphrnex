// Drives the real desktop application through the remote debugging of WebView2, so only on
// Windows. Build it first: pnpm --filter @cyphrnex/desktop tauri build --no-bundle
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createServer as createTcpServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import {
  collectProblems,
  enrolApp,
  newEmail,
  password,
  register,
  signIn,
  url,
} from '../browser/helpers.mjs';

const program = join(
  import.meta.dirname,
  '../../apps/desktop/src-tauri/target/release/cyphrnex-desktop.exe',
);
const skip =
  process.platform !== 'win32'
    ? 'needs Windows'
    : !existsSync(program) && 'the application was not built';
const secret = 'synthetic-record-secret';

/** What closing the window does. */
async function close(child) {
  const closing = spawn('taskkill', ['/PID', String(child.pid)], { stdio: 'ignore' });
  await new Promise((resolve) => closing.once('exit', resolve));
}

/**
 * Sends the message of Windows that the computer was locked, without locking it. Whether
 * Windows itself sends it to the application can only be tried by hand.
 */
function pretendToLock() {
  const script = `
    $type = Add-Type -PassThru -Namespace Native -Name Windows -MemberDefinition '
      [DllImport("user32.dll", CharSet = CharSet.Unicode)]
      public static extern System.IntPtr FindWindowExW(
        System.IntPtr parent, System.IntPtr after, string name, string title);
      [DllImport("user32.dll")]
      public static extern System.IntPtr SendMessageW(
        System.IntPtr window, uint message, System.IntPtr reason, System.IntPtr detail);'
    $window = $type::FindWindowExW(-3, 0, "CyphrnexSession", [NullString]::Value)
    if ($window -eq 0) { exit 1 }
    [void]$type::SendMessageW($window, 0x2B1, 7, 0)`;
  execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', script]);
}

/** Counts whatever reaches one port of this computer. */
async function listen() {
  let count = 0;
  const tcp = createTcpServer((socket) => {
    count += 1;
    socket.destroy();
  });
  await new Promise((resolve) => tcp.listen(0, '127.0.0.1', resolve));
  const { port } = tcp.address();
  const udp = createSocket('udp4').on('message', () => (count += 1));
  await new Promise((resolve) => udp.bind(port, '127.0.0.1', resolve));
  const end = () => {
    tcp.close();
    udp.close();
  };
  return { port, count: () => count, end };
}

async function freePort() {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

test(
  'the desktop application works against the real stack',
  { skip, timeout: 180_000 },
  async (t) => {
    const data = await mkdtemp(join(tmpdir(), 'cyphrnex-desktop-'));
    const browser = await chromium.launch({ channel: 'chromium' });
    const started = [];
    const listener = await listen();
    t.after(async () => {
      listener.end();
      await browser.close();
      for (const child of started) if (child.exitCode === null) child.kill();
      await wait(1000);
      await rm(data, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
    });

    async function start() {
      const port = await freePort();
      const child = spawn(program, {
        env: {
          ...process.env,
          CYPHRNEX_DESKTOP_DATA: data,
          WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}`,
        },
        stdio: 'ignore',
      });
      started.push(child);
      for (let attempt = 0; ; attempt++) {
        try {
          const connected = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
          const [window] = connected.contexts()[0].pages();
          if (!window) throw new Error('no window yet');
          window.setDefaultTimeout(15_000);
          return { child, window, problems: collectProblems(window) };
        } catch (error) {
          if (attempt > 60) throw error;
          await wait(250);
        }
      }
    }

    const email = newEmail();
    const context = await browser.newContext();
    const web = await context.newPage();
    web.setDefaultTimeout(15_000);
    await web.goto(url);
    await register(web, email);

    let { child, window, problems } = await start();
    const press = (keys) => window.keyboard.press(keys);
    const invoke = (command, args) =>
      window.evaluate(
        ([name, input]) =>
          globalThis.__TAURI_INTERNALS__.invoke(name, input).then(
            (value) => ({ value }),
            (error) => ({ error: error ?? 'refused' }),
          ),
        [command, args],
      );

    await t.test('connect to a safe server only', async () => {
      await window.getByLabel('Server address').fill('http://vault.example.test');
      await window.getByRole('button', { name: 'Connect' }).click();
      await window.getByText('Enter an https:// address.').waitFor();
      await window.getByLabel('Server address').fill('http://localhost:1');
      await window.getByRole('button', { name: 'Connect' }).click();
      await window.getByText('No Cyphrnex server answers').waitFor();
      await window.getByLabel('Server address').fill(url);
      await window.getByRole('button', { name: 'Connect' }).click();
    });

    await t.test('sign in, save a login and find it', async () => {
      await signIn(window, email);
      await window.getByRole('button', { name: 'Add record' }).waitFor();
      await press('Control+n');
      await window.getByLabel('Title').fill('Example portal');
      await window.getByLabel('Username').fill('synthetic-user');
      await window.getByLabel('Password', { exact: true }).fill(secret);
      await window.getByRole('button', { name: 'Save', exact: true }).click();
      await window.getByRole('heading', { name: 'Example portal' }).waitFor();
      await press('Control+k');
      await window.keyboard.type('portal');
      await window.getByRole('button', { name: /Example portal/ }).waitFor();
      if (process.env.SCREENSHOTS) {
        await window.screenshot({ path: `${process.env.SCREENSHOTS}/desktop.png` });
      }
    });

    await t.test('lock, and unlock with the master password only', async () => {
      await press('Control+l');
      await window.getByRole('button', { name: 'Unlock' }).waitFor();
      assert.equal(await window.getByText('Example portal').count(), 0);
      await window.getByLabel('Master password', { exact: true }).fill('synthetic but wrong');
      await window.getByRole('button', { name: 'Unlock' }).click();
      await window.getByText(/is wrong/).waitFor();
      await window.getByLabel('Master password', { exact: true }).fill(password);
      await window.getByRole('button', { name: 'Unlock' }).click();
      await window.getByRole('button', { name: /Example portal/ }).waitFor();
    });

    await t.test('keep the window away from the network and the system', async () => {
      const reached = await window.evaluate(
        (address) =>
          Promise.all(
            [`${address}/api/health/live`, 'https://example.com/'].map((target) =>
              fetch(target, { mode: 'no-cors' }).then(
                () => true,
                () => false,
              ),
            ),
          ),
        url,
      );
      assert.deepEqual(reached, [false, false]);
      for (const path of ['/', '//example.com/api/x', 'https://example.com/api/x', '/api/../x']) {
        const request = {
          server: url,
          method: 'GET',
          path,
          body: null,
          token: null,
          account: null,
        };
        assert.deepEqual(await invoke('request', { request }), { error: 'refused' }, path);
      }
      const elsewhere = { server: 'https://example.com', method: 'GET', path: '/api/vault' };
      assert.deepEqual(await invoke('request', { request: elsewhere }), { error: 'refused' });
      const target = { kind: 'Any' };
      for (const [command, input] of [
        ['plugin:dialog|open', { options: {} }],
        ['plugin:window|title', { label: 'main' }],
        ['plugin:webview|create_webview_window', { options: { label: 'other', url: '/' } }],
        ['plugin:event|listen', { event: 'x', target, handler: 1 }],
        ['plugin:app|version', {}],
      ]) {
        const { error } = await invoke(command, input);
        assert.match(String(error), /not allowed|not found/, command);
      }
      // Not covered by the policy for content.
      const sent = await window.evaluate(async (port) => {
        const frame = document.createElement('iframe');
        document.body.append(frame);
        const known = [globalThis, frame.contentWindow].map((of) => of.RTCPeerConnection);
        const Connection = known.find(Boolean);
        if (!Connection) return 'unavailable';
        const connection = new Connection({
          iceServers: ['udp', 'tcp'].map((transport) => ({
            urls: `turn:127.0.0.1:${port}?transport=${transport}`,
            username: 'x',
            credential: 'x',
          })),
        });
        connection.createDataChannel('x');
        await connection.setLocalDescription(await connection.createOffer());
        return 'tried';
      }, listener.port);
      t.diagnostic(`WebRTC: ${sent}`);
      await wait(3000);
      assert.equal(listener.count(), 0);
      const address = window.url();
      await window.evaluate(() => {
        location.assign('https://example.com/');
        globalThis.open('https://example.com/');
      });
      await wait(1000);
      assert.equal(window.url(), address);
      await window.getByRole('button', { name: /Example portal/ }).waitFor();
      // The attempts above are reported, as they should be.
      problems.splice(0).forEach((problem) => {
        assert.match(problem, /Content Security Policy|Failed to fetch|not allowed|not found/i);
      });
    });

    await t.test('lock when closed to the tray, and return for a second start', async () => {
      await press('Control+,');
      await window.getByLabel(/Keep running/).check();
      await window.getByLabel(/Lock when the window is closed/).check();
      await wait(500);
      await close(child);
      await window.getByRole('button', { name: 'Unlock' }).waitFor();
      assert.equal(child.exitCode, null);
      const second = spawn(program, { env: { ...process.env, CYPHRNEX_DESKTOP_DATA: data } });
      assert.equal(await new Promise((resolve) => second.once('exit', resolve)), 0);
      await window.getByLabel('Master password', { exact: true }).fill(password);
      await window.getByRole('button', { name: 'Unlock' }).click();
      await window.getByRole('button', { name: /Example portal/ }).waitFor();
      await press('Control+,');
      await window.getByLabel(/Keep running/).uncheck();
      await window.getByLabel(/Lock when the window is closed/).uncheck();
      await window.getByRole('button', { name: 'All items' }).click();
    });

    await t.test('lock together with Windows, unless switched off', async () => {
      pretendToLock();
      await window.getByLabel('Master password', { exact: true }).fill(password);
      await window.getByRole('button', { name: 'Unlock' }).click();
      await window.getByRole('button', { name: /Example portal/ }).waitFor();
      await press('Control+,');
      await window.getByLabel(/Lock together with Windows/).uncheck();
      await wait(500);
      pretendToLock();
      await window.getByRole('button', { name: 'All items' }).click();
      await window.getByRole('button', { name: /Example portal/ }).waitFor();
      assert.equal(await window.getByRole('button', { name: 'Unlock' }).count(), 0);
    });

    await t.test('connect an account with a second factor through a code', async () => {
      await signIn(web, email);
      await web.getByRole('button', { name: 'Settings', exact: true }).click();
      await web.getByRole('button', { name: 'Set up', exact: true }).waitFor();
      // Ends all other sessions, also the one of the application.
      await enrolApp(web);
      await press('Control+l');
      await window.getByLabel('Master password', { exact: true }).fill(password);
      await window.getByRole('button', { name: 'Unlock' }).click();
      await window.getByText('The session has ended.').waitFor();
      await web.getByRole('button', { name: 'Create code' }).click();
      const code = await web.locator('.recovery-code').textContent();
      await window.getByRole('button', { name: 'Use a code from the web vault' }).click();
      await window.getByLabel('Code from the web vault').fill(code);
      await signIn(window, email);
      await window.getByRole('button', { name: /Example portal/ }).waitFor();
      problems.splice(0);
    });

    await t.test('remember the settings, and nothing else', async () => {
      await press('Control+,');
      const box = window.getByLabel(/Lock when the window is closed/);
      await box.check();
      await window.getByText(/^Version .+localhost/).waitFor();
      let stored;
      for (let attempt = 0; attempt < 50 && !stored?.lockWhenHidden; attempt += 1) {
        await wait(100);
        stored = JSON.parse(await readFile(join(data, 'settings.json'), 'utf8'));
      }
      assert.deepEqual(stored, {
        server: url,
        closeToTray: false,
        lockWhenHidden: true,
        lockWithSystem: false,
      });
      const storage = await window.evaluate(async () => ({
        local: Object.keys({ ...localStorage }).sort(),
        session: { ...sessionStorage },
        databases: await indexedDB.databases(),
        cookies: document.cookie,
      }));
      assert.deepEqual(storage, {
        local: ['cyphrnex.clipboardSeconds', 'cyphrnex.lockMinutes', 'cyphrnex.theme'],
        session: {},
        databases: [],
        cookies: '',
      });
      assert.deepEqual(problems, []);
    });

    await t.test('end the session when quitting, and start again locked', async () => {
      await web.getByRole('button', { name: 'All items' }).click();
      await web.getByRole('button', { name: 'Settings', exact: true }).click();
      await web.getByText(/Desktop, Windows/).waitFor();
      const exited = new Promise((resolve) => child.once('exit', resolve));
      await close(child);
      await exited;
      await web.getByRole('button', { name: 'All items' }).click();
      await web.getByRole('button', { name: 'Settings', exact: true }).click();
      await web.getByText(/this session/i).waitFor();
      assert.equal(await web.getByText(/Desktop, Windows/).count(), 0);
      ({ child, window, problems } = await start());
      await window.getByLabel('Email').waitFor();
      await window.getByText(url).waitFor();
      assert.deepEqual(problems, []);
    });
  },
);
