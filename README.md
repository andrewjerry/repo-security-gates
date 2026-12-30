# repo-security-gates

Governance-as-code CLI and GitHub Action for Actions permissions, lockfile CVE floors, MV3 archives, and SBOM/Grype gates.

**Target format:** Node.js CLI + reusable GitHub Action

## Planned Capabilities

- Static and live GitHub API auditing of workflow permissions and rulesets
- Lockfile CVE version-floor enforcement with expiring compensating-control exceptions
- Chrome MV3 extension archive verification and bundle leak checks
- SHA-pinned Docker build, CycloneDX SBOM, and Grype SARIF upload workflow

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
