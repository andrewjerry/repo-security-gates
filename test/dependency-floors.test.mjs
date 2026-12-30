import assert from "node:assert/strict";
import test from "node:test";

import { verifyDependencyFloors } from "../src/dependency-floors.mjs";

const samplePolicy = JSON.stringify({
  schemaVersion: 1,
  maxReviewAgeDays: 31,
  floors: [
    {
      package: "example-parser",
      advisory: "GHSA-0000-0000-0001",
      reviewedAt: "2026-12-01",
      tracks: [
        {
          selector: "example-parser",
          major: 2,
          minimumVersion: "2.4.1",
        },
      ],
    },
    {
      package: "example-glob",
      advisory: "GHSA-0000-0000-0002",
      reviewedAt: "2026-12-01",
      tracks: [
        {
          selector: "example-glob@<2.0.0",
          major: 1,
          minimumVersion: "1.1.21",
        },
        {
          selector: "example-glob@^5.0.0",
          major: 5,
          minimumVersion: "5.0.12",
        },
      ],
    },
  ],
  forbiddenPackages: [
    {
      package: "banned-pkg",
      advisories: ["GHSA-0000-0000-0003"],
      reviewedAt: "2026-12-01",
      reason: "Unpatched vulnerability with no compatible upgrade.",
    },
  ],
  exceptions: [],
});

test("accepts compliant pnpm lockfile with matching workspace overrides", () => {
  const result = verifyDependencyFloors({
    policyText: samplePolicy,
    lockfileText: `lockfileVersion: '9.0'
packages:
  example-parser@2.4.1:
  example-glob@1.1.21:
  example-glob@5.0.12:
`,
    packageJsonText: "{}",
    workspaceYamlText: `overrides:
  example-parser: 2.4.1
  "example-glob@<2.0.0": 1.1.21
  "example-glob@^5.0.0": 5.0.12
`,
    today: "2026-12-15",
  });
  assert.equal(result.ok, true);
  assert.equal(result.lockfileType, "pnpm");
  assert.deepEqual(result.errors, []);
});

test("catches silent CVE floor downgrade in pnpm-lock.yaml", () => {
  const result = verifyDependencyFloors({
    policyText: samplePolicy,
    lockfileText: `packages:
  example-parser@2.4.0:
  example-glob@1.1.21:
  example-glob@5.0.12:
`,
    workspaceYamlText: `overrides:
  example-parser: 2.4.1
  "example-glob@<2.0.0": 1.1.21
  "example-glob@^5.0.0": 5.0.12
`,
    today: "2026-12-15",
  });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => /example-parser@2\.4\.0 is below example-parser floor 2\.4\.1/u.test(e)));
});

test("catches silent CVE floor downgrade in package-lock.json", () => {
  const lockfile = JSON.stringify({
    name: "demo-app",
    lockfileVersion: 3,
    packages: {
      "": { name: "demo-app" },
      "node_modules/example-parser": { version: "2.3.9" },
      "node_modules/example-glob": { version: "1.1.21" },
      "node_modules/nested/node_modules/example-glob": { version: "5.0.12" },
    },
  });
  const result = verifyDependencyFloors({
    policyText: samplePolicy,
    lockfileText: lockfile,
    today: "2026-12-15",
  });
  assert.equal(result.ok, false);
  assert.equal(result.lockfileType, "npm");
  assert.ok(result.errors.some((e) => /example-parser@2\.3\.9 is below example-parser floor 2\.4\.1/u.test(e)));
});

test("catches forbidden package reintroduced into lockfile", () => {
  const lockfile = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "node_modules/example-parser": { version: "2.4.1" },
      "node_modules/example-glob": { version: "1.1.21" },
      "node_modules/nested/node_modules/example-glob": { version: "5.0.12" },
      "node_modules/banned-pkg": { version: "0.9.0" },
    },
  });
  const result = verifyDependencyFloors({
    policyText: samplePolicy,
    lockfileText: lockfile,
    today: "2026-12-15",
  });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => /banned-pkg is forbidden by GHSA-0000-0000-0003/u.test(e)));
});

test("rejects expired exception and stale floor review", () => {
  const policyWithException = JSON.stringify({
    schemaVersion: 1,
    maxReviewAgeDays: 31,
    floors: [
      {
        package: "example-parser",
        advisory: "GHSA-0000-0000-0001",
        reviewedAt: "2026-10-01",
        tracks: [{ selector: "example-parser", major: 2, minimumVersion: "2.4.1" }],
      },
    ],
    forbiddenPackages: [],
    exceptions: [
      {
        package: "legacy-lib",
        fixedVersion: "2.0.0",
        affectedMaximumVersion: "1.9.9",
        advisory: "GHSA-0000-0000-0004",
        owner: "security",
        reviewedAt: "2026-11-01",
        expiresAt: "2026-12-01",
        compensatingControls: ["internal-only"],
      },
    ],
  });
  const lockfile = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "node_modules/example-parser": { version: "2.4.1" },
      "node_modules/legacy-lib": { version: "1.5.0" },
    },
  });
  const result = verifyDependencyFloors({
    policyText: policyWithException,
    lockfileText: lockfile,
    today: "2026-12-15",
  });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => /review is stale/u.test(e)));
  assert.ok(result.errors.some((e) => /exception expired on 2026-12-01/u.test(e)));
});

test("rejects legacy pnpm overrides in package.json", () => {
  assert.throws(
    () =>
      verifyDependencyFloors({
        policyText: samplePolicy,
        lockfileText: "packages:\n  example-parser@2.4.1:\n",
        packageJsonText: JSON.stringify({ pnpm: { overrides: {} } }),
        workspaceYamlText: "overrides: {}\n",
        today: "2026-12-15",
      }),
    /pnpm configuration must live in pnpm-workspace\.yaml/u,
  );
});
