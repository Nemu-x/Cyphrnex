// Compiles crates/client-wasm and generates its JavaScript bindings.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

// wasm-bindgen reads metadata that `strip = "symbols"` removes, and strips names itself.
// rust-embed, a dependency of age, stores the time its files were unpacked. A fixed one gives
// the same result everywhere.
const env = {
  ...process.env,
  CARGO_PROFILE_RELEASE_STRIP: 'debuginfo',
  SOURCE_DATE_EPOCH: '0',
};
const run = (command, args) => execFileSync(command, args, { stdio: 'inherit', env });

const [, required] = /wasm-bindgen = "=([\d.]+)"/.exec(readFileSync('Cargo.toml', 'utf8'));
let installed;
try {
  installed = execFileSync('wasm-bindgen', ['--version'], { encoding: 'utf8' })
    .split(' ')[1]
    .trim();
} catch {
  installed = 'none';
}
if (installed !== required) {
  console.error(`wasm-bindgen CLI ${required} is required, found ${installed}. Install it with:`);
  console.error(`  cargo install wasm-bindgen-cli --version ${required} --locked`);
  process.exit(1);
}

run('cargo', [
  ...['build', '--locked', '--release'],
  ...['--package', 'cyphrnex-client-wasm', '--target', 'wasm32-unknown-unknown'],
]);
run('wasm-bindgen', [
  ...['--target', 'web', '--out-name', 'cyphrnex_client'],
  ...['--remove-name-section', '--remove-producers-section'],
  ...['--out-dir', 'packages/client-core/generated'],
  'target/wasm32-unknown-unknown/release/cyphrnex_client_wasm.wasm',
]);
