# Releases

There are no releases yet, and none may be described as production-ready before an independent audit.

Planned procedure, to be automated in Stage 7:

1. CI is green on `main`, and the changelog and upgrade notes are complete.
2. Upgrade and restore are tested from the previous version.
3. Tag `vX.Y.Z` (semantic versioning). CI builds AMD64 and ARM64 images and client packages.
4. Publish with SBOM, checksums, signatures and provenance. Images use version tags and digests, never `latest`.
5. For security fixes, publish the advisory together with the release.

Deployment, backup and restore documentation will be added with the container in Stage 4.
