# Cyphrnex

Self-hosted, open-source password and access management. Security-sensitive and experimental.
Requirements: `docs/PRODUCT-SPEC.md`. State and next steps: `docs/ROADMAP.md`. Commands: `docs/DEVELOPMENT.md`.

## Commits and pull requests (mandatory)

- Never add `Co-Authored-By` trailers for Claude, Anthropic or any other AI, "Generated with" footers, or AI attribution in pull requests. Check messages before pushing.
- Use the existing Git identity. Never change the global Git configuration.
- Small, logical conventional commits, for example `feat(vault): add item editor`.
- Never force-push, rewrite published history or delete user files.

## Ask the owner first

- Irreversible choices about architecture, license, cryptography or publication. ADRs marked *Proposed* are not approved.
- Releases, images, store entries, and enabling paid features or third-party services. The repository is public: whatever is pushed can be read by anyone.

Decide routine, reversible matters independently.

## Security rules

- No custom cryptographic primitives or protocols. No cryptographic code beyond the design approved in ADR 0005; changes to it need the owner's approval.
- `crates/server` must never depend on `crates/vault`, `crates/migration`, `crates/crypto`, `crates/client` or `crates/client-wasm`: they handle plaintext or client keys.
- No secrets in logs, errors, URLs, browser storage, caches or telemetry. In Rust, wrap them in `SecretString`.
- In the browser, only `apps/web/src/preferences.ts` and `apps/browser-extension/src/preferences.ts` may use persistent storage, for non-sensitive preferences.
- Authorization denies by default. Unknown or ambiguous access never grants rights. Test the denied case.
- Synthetic data only. Never request or commit real exports, keys or credentials.
- Do not claim zero knowledge, production readiness or audited status.
- Never disable TLS verification, security checks or failing tests to make something work.

## Conventions

- `design/prototype/` is a frozen visual reference. Do not edit it or reuse its logic.
- User-visible text goes through `packages/i18n`, in English and Russian. Colours come from `packages/themes`.
- Create a crate or package only with real content.
- Pin versions and check current official documentation before adding a dependency.
- State clearly what is implemented, mocked or missing. Update the roadmap and changelog with each milestone.
- Run all checks before committing: `node scripts/check.mjs`. GitHub Actions does not cover everything, see `docs/TESTING.md`.
- Record findings of security reviews in `docs/architecture/`, and prove each fix with a test that failed before.
- Never touch other Docker projects than `cyphrnex-test` and `cyphrnex-restore-test` in tests. The project `cyphrnex` holds the owner's data.
