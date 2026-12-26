# Releases

Every release is a prerelease until the external review is done, and none may be described as production-ready before.

## Publish

1. Set the version in `Cargo.toml` (for example `0.1.0-alpha.1`) and in `apps/browser-extension/package.json` (numbers only, `0.1.0`). Complete the changelog.
2. Merge into `main` and wait for CI.
3. Test backup, update and restore from the previous version.
4. Tag that commit and push the tag:

   ```sh
   git tag v0.1.0-alpha.1 && git push origin v0.1.0-alpha.1
   ```

The [workflow](../../.github/workflows/release.yml) stops unless the versions match and the commit is on `main` with green CI. It then publishes:

- `ghcr.io/nemu-x/cyphrnex:<version>` for AMD64 and ARM64, with SBOM and provenance. There is no `latest` tag.
- Archives of the extension for Chrome, Edge and Firefox.
- Deployment files that refer to the image by digest.
- `SHA256SUMS`.

Browser stores need a higher number for every upload, so raise the extension version when a second prerelease goes there.

Not signed yet: signatures and GitHub attestations follow with the publication of the repository, because private repositories need a paid plan for them.

While the repository is private, so is the image. Sign in with `docker login ghcr.io` and a token with `read:packages`.

## Branch rules

[main.json](../../.github/rulesets/main.json) allows changes to `main` only through pull requests with green CI, and forbids force pushes and deletion, for administrators too. [tags.json](../../.github/rulesets/tags.json) makes release tags immutable.

GitHub enforces rules for public repositories, or with a paid plan. Then apply them once:

```sh
sh scripts/protect-branches.sh
```

For a security fix, publish the advisory together with the release.
