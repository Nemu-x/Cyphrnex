# Releases

Every release is a prerelease as long as there was no external review, and none may be described as production-ready before.

## Publish

1. Set the version in `Cargo.toml` and `apps/desktop/src-tauri/Cargo.toml` (for example `1.0.0-alpha.1`) and in `apps/browser-extension/package.json` (numbers only: `0.99.1`, `0.99.2` and so on for prereleases of 1.0.0, which itself gets `1.0.0`). Give the changelog a section for it.
2. Merge into `main` and wait for CI. Then start the workflow *Release* by hand: it builds everything, publishes nothing and keeps the files for a week. A published tag can neither be moved nor deleted.
3. Test backup, update and restore from the previous version.
4. Tag that commit and push the tag:

   ```sh
   git tag v1.0.0-alpha.1 && git push origin v1.0.0-alpha.1
   ```

The [workflow](../../.github/workflows/release.yml) stops unless the versions match and the commit is on `main` with green CI. It then publishes:

- `ghcr.io/nemu-x/cyphrnex:<version>` for AMD64 and ARM64, with SBOM and provenance. There is no `latest` tag.
- Archives of the extension for Chrome, Edge and Firefox.
- Deployment files that refer to the image by digest.
- [Desktop applications](desktop.md#install) for Windows, Linux and macOS.
- The source, and `SHA256SUMS`.

The text of the release comes from the [changelog](../../CHANGELOG.md) and [release-notes.mjs](../../scripts/release-notes.mjs). A trial shows it in the summary of the run.

Browser stores need a higher number for every upload, so raise the extension version with each prerelease.

Files and image get an [attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations): proof that this workflow built them from this commit. It says nothing about whether the source is safe. Check it with

```sh
gh attestation verify <file> --repo Nemu-x/Cyphrnex
gh attestation verify oci://ghcr.io/nemu-x/cyphrnex:<version> --repo Nemu-x/Cyphrnex
```

The desktop applications have no signature of Microsoft or Apple, which needs paid certificates.

## Build without publishing

```sh
node scripts/release-local.mjs ../cyphrnex-release
```

This needs Docker, a clean working copy and, the first time, about ten minutes. It publishes nothing, creates no tag and signs nothing. The new folder contains:

- `server`: the [bundle for a server](production.md) with both images.
- `cyphrnex-<version>-chrome.zip`, `-edge.zip`, `-firefox.zip`: the extension as the stores expect it. The same files always give the same archive.
- `cyphrnex-<version>-source.tar.gz`: the source, which Mozilla asks for.
- `sbom-image.cdx.json`, `sbom-database.cdx.json`, `sbom-source.cdx.json`: all components in the CycloneDX format.
- `vulnerabilities.txt`: these components compared with known vulnerabilities by [Grype](https://github.com/anchore/grype). What has to be true about each one is written [below](#known-vulnerabilities-of-components).
- `COMMIT` and `SHA256SUMS`.

Not in it: the image for ARM64, and [desktop applications](desktop.md), which every system builds itself. Two builds of the image are not identical, because it takes the current packages of Alpine.

## Known vulnerabilities of components

State of 2026-12-27. A scanner compares version numbers. It does not know whether the code is used, so every line needs a look:

| Component | Where | Why it stays |
| --- | --- | --- |
| Go standard library and `golang.org/x/crypto` | The program `age` from Alpine, for backups | All findings are about HTTP, TLS, certificates, host names, SSH connections or OpenPGP. `age` encrypts and decrypts our own files and uses none of this. Alpine has to rebuild it |
| Go standard library | `gosu` in the official PostgreSQL image | It only changes the user at the start and has no network |
| `krb5-libs`, `busybox` | The official PostgreSQL image | The flaw is in `kadmind`, a server that is not in the image, and in tools that PostgreSQL does not call. The database is reachable only by Cyphrnex. A new image of PostgreSQL brings the fixes |
| `rsa` 0.9 | The server, through `openidconnect` | It concerns private keys. The server only verifies signatures with public ones |

Before a release: look at every new line, and take newer base images if there are any.

## Branch rules

[main.json](../../.github/rulesets/main.json) allows changes to `main` only through pull requests with green CI, and forbids force pushes and deletion, for administrators too. [tags.json](../../.github/rulesets/tags.json) makes release tags immutable.

GitHub enforces them since 2026-12-28. Apply changes of these files with:

```sh
sh scripts/protect-branches.sh
```

For a security fix, publish the advisory together with the release.
