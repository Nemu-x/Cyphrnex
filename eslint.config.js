import js from '@eslint/js';
import reactHooks from 'eslint-plugin-react-hooks';
import { defineConfig, globalIgnores } from 'eslint/config';
import tseslint from 'typescript-eslint';

const browserGlobals = Object.fromEntries(
  [
    ...[
      'URL',
      'URLSearchParams',
      'Event',
      'HTMLInputElement',
      'fetch',
      'caches',
      'document',
      'indexedDB',
      'innerWidth',
      'location',
    ],
    ...['localStorage', 'sessionStorage', 'chrome'],
    ...['Buffer', 'ClipboardEvent', 'DataTransfer', 'File', 'OffscreenCanvas'],
  ].map((name) => [name, 'readonly']),
);

export default defineConfig(
  globalIgnores(['design/', '**/dist/', '**/generated/', '**/target/']),
  js.configs.recommended,
  {
    files: ['**/*.{ts,tsx}'],
    extends: [tseslint.configs.strictTypeChecked, reactHooks.configs.flat.recommended],
    languageOptions: {
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      'no-console': 'error',
      'no-restricted-syntax': [
        'error',
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: 'Raw HTML is forbidden: XSS in this application exposes decrypted vaults.',
        },
      ],
    },
  },
  {
    files: ['scripts/**/*.mjs', 'tests/**/*.mjs', '*.js'],
    languageOptions: { globals: { console: 'readonly', process: 'readonly' } },
  },
  {
    // Browser tests also contain functions that run inside a page.
    files: ['tests/**/*.mjs'],
    languageOptions: { globals: browserGlobals },
  },
);
