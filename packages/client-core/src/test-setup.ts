import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { initSync } from '../generated/cyphrnex_client.js';

// Tests cannot fetch the module, so it is initialized from disk.
initSync({
  module: readFileSync(join(import.meta.dirname, '../generated/cyphrnex_client_bg.wasm')),
});
