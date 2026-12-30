import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { auditWorkflowDirectory, verifyDependencyFloors } from "../src/index.mjs";

const workflowsDir = resolve(import.meta.dirname, "../.github/workflows");
const exceptions = JSON.parse(
  await readFile(resolve(import.meta.dirname, "../.github/governance-exceptions.json"), "utf8"),
);
const gov = await auditWorkflowDirectory(workflowsDir, exceptions);
console.log("github-governance:", { ok: gov.errors.length === 0, workflowCount: gov.workflowCount });

const policyText = JSON.stringify({
  schemaVersion: 1,
  maxReviewAgeDays: 31,
  floors: [
    {
      package: "example-parser",
      advisory: "GHSA-0000-0000-0001",
      reviewedAt: "2026-12-15",
      tracks: [{ selector: "example-parser", major: 2, minimumVersion: "2.4.1" }],
    },
  ],
  forbiddenPackages: [],
  exceptions: [],
});

const passLock = JSON.stringify({
  lockfileVersion: 3,
  packages: { "node_modules/example-parser": { version: "2.4.1" } },
});
const failLock = JSON.stringify({
  lockfileVersion: 3,
  packages: { "node_modules/example-parser": { version: "2.3.9" } },
});

const pass = verifyDependencyFloors({ policyText, lockfileText: passLock, today: "2026-12-20" });
const fail = verifyDependencyFloors({ policyText, lockfileText: failLock, today: "2026-12-20" });

console.log("dependency-floors (pass):", { ok: pass.ok, errorCount: pass.errorCount });
console.log("dependency-floors (fail):", { ok: fail.ok, errors: fail.errors });
