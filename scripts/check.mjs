// Runs the same checks as CI on this computer and reports every result.
//
//   node scripts/check.mjs             everything
//   node scripts/check.mjs --no-stack  without Docker images and browsers
//
// Needs what docs/DEVELOPMENT.md lists. A check whose tool is missing counts as
// "could not run", never as passed.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { startDirectory, stopDirectory } from './test-directory.mjs';

const database = 'cyphrnex-check-db';
const image = /image: (postgres:\S+)/.exec(readFileSync('deploy/docker/compose.yaml', 'utf8'))[1];
const compose =
  'docker compose --project-name cyphrnex-test --env-file deploy/docker/test.env --file deploy/docker/compose.yaml';
const withStack = !process.argv.includes('--no-stack');
const desktop = '--manifest-path apps/desktop/src-tauri/Cargo.toml';

/** Groups run one after the other, their checks at the same time. */
const groups = [
  [
    ['Rust format', 'cargo fmt --all --check'],
    ['Rust lint', 'cargo clippy --workspace --all-targets --locked -- -D warnings'],
    ['Encryption vectors', 'node crates/crypto/tests/vectors/generate.mjs --check'],
    ['Rust licences and advisories', 'cargo deny --locked check'],
    ['Desktop format', `cargo fmt ${desktop} --check`],
    ['Desktop licences and advisories', `cargo deny ${desktop} --locked check`],
    ['npm advisories', 'pnpm audit'],
    ['npm licences', 'pnpm run licenses'],
    ['Secrets in the history', 'gitleaks git --redact --no-banner .'],
    ['WebAssembly', 'node scripts/build-wasm.mjs'],
  ],
  [
    // More threads than this only wait for the database.
    ['Rust tests', 'cargo test --workspace --locked -- --test-threads=8'],
    ['Format', 'pnpm format:check'],
    ['Types', 'pnpm typecheck'],
    ['Lint', 'pnpm lint'],
    ['Interface tests', 'pnpm test'],
    ['Web and extension builds', 'pnpm build'],
    // Empty like in CI. Organizations of earlier runs would add up until Nginx slows them down.
    ...(withStack
      ? [
          [
            'Docker image and stack',
            `${compose} down --volumes && ${compose} up --detach --wait --build`,
          ],
        ]
      : []),
  ],
  // Contains the interface that was built above.
  [
    [
      'Desktop lint and tests',
      `cargo clippy ${desktop} --all-targets --locked -- -D warnings && cargo test ${desktop} --locked`,
    ],
  ],
  ...(withStack
    ? [
        [['Browser tests, backup and restore', 'pnpm test:browser']],
        [['Desktop application', 'pnpm --filter @cyphrnex/desktop tauri build --no-bundle']],
        [['Desktop package for Linux', 'node scripts/build-desktop-linux.mjs --test']],
        [['Desktop tests', 'pnpm test:desktop']],
      ]
    : []),
];

function run(command, environment = {}) {
  return new Promise((resolve) => {
    let output = '';
    const child = spawn(command, { shell: true, env: { ...process.env, ...environment } });
    for (const stream of [child.stdout, child.stderr]) {
      stream.on('data', (data) => (output += data));
    }
    child.on('close', (code) => resolve({ code, output }));
  });
}

/** Shells report a missing program with these codes, cargo with its own message. */
function isMissing({ code, output }) {
  return code === 127 || code === 9009 || /no such command|is not recognized as/.test(output);
}

await run(`docker rm --force ${database}`);
const started = await run(
  // Nothing here has to survive a power failure, so writing to disk can wait.
  `docker run --rm --detach --name ${database} --publish 127.0.0.1:55433:5432 --env POSTGRES_PASSWORD=synthetic ${image} -c fsync=off`,
);
if (started.code !== 0) {
  console.error(`could not run any check without a test database: ${started.output}`);
  process.exit(1);
}
const environment = {
  DATABASE_URL: 'postgres://postgres:synthetic@127.0.0.1:55433/postgres',
  ...startDirectory(),
};

const results = [];
for (const group of groups) {
  await Promise.all(
    group.map(async ([name, command]) => {
      const begin = Date.now();
      const result = await run(command, environment);
      const state = result.code === 0 ? 'passed' : isMissing(result) ? 'could not run' : 'FAILED';
      const seconds = Math.round((Date.now() - begin) / 1000);
      console.log(`${state.padEnd(14)}${name} (${seconds} s)`);
      if (state === 'FAILED') console.log(result.output.split('\n').slice(-60).join('\n'));
      results.push(state);
    }),
  );
}
if (!withStack) console.log('skipped       Docker stack, browsers and desktop windows');
await run(`docker rm --force ${database}`);
stopDirectory();
process.exitCode = results.every((state) => state === 'passed') ? 0 : 1;
