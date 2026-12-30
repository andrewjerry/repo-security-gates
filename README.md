# repo-security-gates

[![CI](https://github.com/andrewjerry/repo-security-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/repo-security-gates/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/repo-security-gates)](https://www.npmjs.com/package/repo-security-gates)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](https://nodejs.org/)

Zero-dependency governance-as-code CLI, programmatic library, and composite GitHub Action for enforcing Actions permissions, lockfile CVE version floors, provider security baselines, and Chrome MV3 extension archive checks.

## Quickstart

```bash
npm install repo-security-gates
```

```js
import { auditWorkflowDirectory, verifyDependencyFloors } from "repo-security-gates";

const gov = await auditWorkflowDirectory(".github/workflows", {
  exceptions: [{ workflow: "release-please.yml", job: "release-please", permissions: ["contents", "pull-requests"] }],
});
console.log("github-governance:", { ok: gov.errors.length === 0, workflowCount: gov.workflowCount });
```

Verified output from `npm run quickstart`:

```text
github-governance: { ok: true, workflowCount: 3 }
dependency-floors (pass): { ok: true, errorCount: 0 }
dependency-floors (fail): {
  ok: false,
  errors: [
    'example-parser@2.3.9 is below example-parser floor 2.4.1 (GHSA-0000-0000-0001)'
  ]
}
```

CLI subcommands: `github-governance`, `dependency-floors`, `provider-baseline`, and `extension-archive` (run `repo-security-gates --help` for flags). Reusable composite Actions live at `action.yml` and `actions/docker-build-scan-push/action.yml`, and drop-in config templates live in `templates/`.

## Scope & Non-Goals

**Does**

- Audit `.github/workflows/*.yml` for top-level `permissions: { contents: read }`, full 40-char SHA-pinned `uses:` refs, `pull_request_target` with checkout, unapproved write permissions, and optional JSON repo-governance policies.
- Enforce declarative JSON dependency CVE floors, forbidden packages, and expiring exceptions against `package-lock.json` and `pnpm-lock.yaml`, catching silent lockfile downgrades.
- Verify declarative JSON provider security inventories (HTTPS-only endpoints, timeout ceilings, allowed auth schemes, no plaintext secret literals) and Chrome MV3 extension directories or `.zip` archives (`manifest_version: 3`, no `unsafe-eval`/remote scripts, restricted `host_permissions`, optional pinned extension ID, zero disallowed dotfiles/sourcemaps).

**Does not**

- Call live GitHub, cloud provider, or Chrome Web Store APIs or mutate repository settings, rulesets, or lockfiles.
- Replace dedicated SCA, SAST, or secret scanners; pair with Grype, Syft, and Gitleaks using the included templates and container scan Action.
- Support arbitrary YAML anchors/aliases, custom YAML tags, or non-MV3 browser extension formats.

## Design Notes

- **Zero runtime dependencies:** Uses only Node 22+ stdlib APIs plus a minimal built-in YAML parser (`src/yaml.mjs`) that rejects tab indentation and duplicate mapping keys so policy entries cannot be shadowed.
- **Fail-closed, parameterized policies:** No org names, hostnames, extension IDs, or workflow exception filenames are hardcoded. Every exception is explicit, narrow, and passed via CLI flags or JSON config.
- **Self-verifying CI:** `.github/workflows/ci.yml` dogfoods `github-governance` against this repository's own workflows alongside Gitleaks secret scanning and pinned 40-char commit SHAs across all Actions.

## Status

Active v0.x — APIs and JSON policy schemas may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
