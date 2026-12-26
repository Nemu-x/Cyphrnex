# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versions will follow semantic versioning.

## Unreleased

### Added

- Client-side encryption library: key wrapping, signed records, shared collection keys and recovery codes. Not externally reviewed and not used by the interface yet
- Authenticator view with live codes, search and manual entry, kept in memory only
- WebAssembly build of the Rust client core
- AGPL-3.0-only license
- Rust libraries for TOTP configurations and for planning Psono imports, including effective rights
- API server foundation with a liveness endpoint
- Web interface shell with synthetic data, four themes, English and Russian
- Architecture decisions, threat model, security and migration documentation
- Continuous integration with dependency, license and secret checks
