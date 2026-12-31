# repo-security-gates

[![CI](https://github.com/andrewjerry/repo-security-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/repo-security-gates/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/repo-security-gates)](https://www.npmjs.com/package/repo-security-gates)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

Zero-dependency governance-as-code CLI, library, and composite GitHub Action for checking workflow permissions, lockfile CVE version floors, provider security baselines, and Chrome MV3 extension archives.

## Quickstart

```bash
npm install repo-security-gates
```

```js
import { auditWorkflowDirectory } from "repo-security-gates";

const gov = await auditWorkflowDirectory(".github/workflows", {
  exceptions: [
    {
      workflow: "publish.yml",
      job: "release-please",
      permissions: ["contents", "pull-requests"],
    },
    {
      workflow: "publish.yml",
      job: "publish",
      permissions: ["id-token"],
    },
  ],
});
console.log("github-governance:", { ok: gov.errors.length === 0, workflowCount: gov.workflowCount });
```

Output from `npm run quickstart`:

```text
github-governance: { ok: true, workflowCount: 2 }
dependency-floors (pass): { ok: true, errorCount: 0 }
dependency-floors (fail): {
  ok: false,
  errors: [
    'example-parser@2.3.9 is below example-parser floor 2.4.1 (GHSA-0000-0000-0001)'
  ]
}
```

CLI subcommands: `github-governance`, `dependency-floors`, `provider-baseline`, and `extension-archive` (run `repo-security-gates --help` for flags). Composite Actions live at `action.yml` and `actions/docker-build-scan-push/action.yml`, and starter policy templates live in `templates/`.

GitHub Actions usage (pin a 40-char commit SHA in production):

```yaml
- name: Verify workflow governance
  uses: andrewjerry/repo-security-gates@v0
  with:
    command: github-governance
    args: --workflows-dir .github/workflows --config .github/governance-exceptions.json
```

## What It Checks

- Audits `.github/workflows/*.yml` for top-level `permissions: { contents: read }`, full 40-char SHA-pinned `uses:` refs, `pull_request_target` with checkout, unapproved write permissions (`contents`, `pull-requests`, `actions`, `packages`, `id-token`, `security-events`), and JSON repo-governance policies (including required `recoveryEvidence` unless explicitly waived).
- Enforces declarative JSON dependency CVE floors, forbidden packages, and expiring exceptions against `package-lock.json` and `pnpm-lock.yaml`, catching silent lockfile downgrades.
- Checks declarative JSON provider security inventories (HTTPS-only endpoints, timeout ceilings, allowed auth schemes, no plaintext secret literals) and Chrome MV3 extension directories or `.zip` archives (`manifest_version: 3`, no `unsafe-eval` or remote scripts, restricted `host_permissions`, optional pinned extension ID, no disallowed dotfiles or sourcemaps).

This tool runs offline against local files and JSON snapshots. It leaves live GitHub, cloud provider, and Chrome Web Store API calls out of scope, and is meant to sit alongside scanners like Grype, Syft, and Gitleaks rather than replace them. The built-in YAML parser (`src/yaml.mjs`) rejects tab indentation, duplicate mapping keys, and multi-document markers so policy entries cannot be shadowed; YAML anchors/aliases, custom tags, and non-MV3 extension manifests are unsupported.

## Design Notes

- **Explicit exceptions:** No org names, hostnames, extension IDs, or workflow exception filenames are hardcoded. Every exception is passed via CLI flags or JSON config.
- **Self-verifying CI:** `.github/workflows/ci.yml` runs `github-governance` against this repository's own workflows alongside Gitleaks and 40-char SHA-pinned Actions.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
