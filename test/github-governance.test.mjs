import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  auditGovernanceState,
  auditWorkflowDirectory,
  auditWorkflowDocument,
  parseGovernancePolicy,
} from "../src/github-governance.mjs";

const PINNED_CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
const PINNED_NODE = "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce";

test("accepts hardened workflow with top-level contents: read and SHA-pinned actions", () => {
  const doc = {
    on: { push: { branches: ["main"] } },
    permissions: { contents: "read" },
    jobs: {
      verify: {
        steps: [{ uses: PINNED_CHECKOUT }, { uses: PINNED_NODE }],
      },
    },
  };
  assert.deepEqual(auditWorkflowDocument("ci.yml", doc), []);
});

test("rejects unpinned @v4 Action tag", () => {
  const doc = {
    on: { push: { branches: ["main"] } },
    permissions: { contents: "read" },
    jobs: {
      verify: {
        steps: [{ name: "Checkout", uses: "actions/checkout@v4" }],
      },
    },
  };
  const errors = auditWorkflowDocument("ci.yml", doc);
  assert.ok(errors.some((e) => /unpinned ref "actions\/checkout@v4"/u.test(e)));
});

test("rejects unpinned docker:// action without sha256 digest", () => {
  const doc = {
    on: { push: { branches: ["main"] } },
    permissions: { contents: "read" },
    jobs: {
      scan: {
        steps: [{ uses: "docker://ghcr.io/example/scanner:latest" }],
      },
    },
  };
  const errors = auditWorkflowDocument("scan.yml", doc);
  assert.ok(errors.some((e) => /unpinned container action/u.test(e)));
});

test("rejects missing top-level permissions: { contents: read }", () => {
  const missing = {
    on: { push: { branches: ["main"] } },
    jobs: { verify: { steps: [{ uses: PINNED_CHECKOUT }] } },
  };
  assert.ok(
    auditWorkflowDocument("ci.yml", missing).some((e) =>
      /must declare top-level workflow permissions/u.test(e),
    ),
  );

  const missingContents = {
    on: { push: { branches: ["main"] } },
    permissions: { actions: "read" },
    jobs: { verify: { steps: [{ uses: PINNED_CHECKOUT }] } },
  };
  assert.ok(
    auditWorkflowDocument("ci.yml", missingContents).some((e) =>
      /must set top-level permissions\.contents to "read"/u.test(e),
    ),
  );

  const writeAll = {
    on: { push: { branches: ["main"] } },
    permissions: "write-all",
    jobs: { verify: { steps: [{ uses: PINNED_CHECKOUT }] } },
  };
  assert.ok(
    auditWorkflowDocument("ci.yml", writeAll).some((e) => /write-all/u.test(e)),
  );
});

test("rejects pull_request_target with PR checkout even when exception exists", () => {
  const doc = {
    on: { pull_request_target: null },
    permissions: { contents: "read" },
    jobs: {
      triage: {
        steps: [{ uses: PINNED_CHECKOUT }],
      },
    },
  };
  const exceptions = [
    {
      workflow: "triage.yml",
      job: "triage",
      allowPullRequestTarget: true,
      requireNoCheckout: true,
      permissions: ["pull-requests"],
    },
  ];
  const errors = auditWorkflowDocument("triage.yml", doc, { exceptions });
  assert.ok(errors.some((e) => /pull_request_target with actions\/checkout/u.test(e)));
});

test("allows parameterized job write exception only when environment matches", () => {
  const doc = {
    on: { release: { types: ["published"] } },
    permissions: { contents: "read" },
    jobs: {
      release: {
        environment: "release",
        permissions: { contents: "write", "pull-requests": "write" },
        steps: [{ uses: PINNED_CHECKOUT }],
      },
    },
  };
  const exceptions = [
    {
      workflow: "release-please.yml",
      job: "release",
      environment: "release",
      permissions: ["contents", "pull-requests"],
    },
  ];
  assert.deepEqual(auditWorkflowDocument("release-please.yml", doc, { exceptions }), []);

  const wrongEnv = structuredClone(doc);
  wrongEnv.jobs.release.environment = "dev";
  const errors = auditWorkflowDocument("release-please.yml", wrongEnv, { exceptions });
  assert.equal(errors.length, 2);
  assert.ok(errors.every((e) => /unapproved/u.test(e)));
});

test("auditWorkflowDirectory fails closed on malformed YAML and passes on clean dir", async () => {
  const dir = mkdtempSync(join(tmpdir(), "rsg-gov-"));
  try {
    writeFileSync(
      join(dir, "ok.yml"),
      `name: ok\non: push\npermissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - uses: ${PINNED_CHECKOUT}\n`,
    );
    writeFileSync(join(dir, "bad.yml"), "permissions:\n\tcontents: read\n");
    const result = await auditWorkflowDirectory(dir);
    assert.equal(result.workflowCount, 2);
    assert.ok(result.errors.some((e) => /bad\.yml failed YAML parse/u.test(e)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("auditGovernanceState validates parameterized policy and catches drift", () => {
  const policy = parseGovernancePolicy(
    JSON.stringify({
      schemaVersion: 1,
      organization: "example-org",
      repository: "example-repo",
      expectedOwnerCount: 1,
      requiredApprovals: 1,
      requireLastPushApproval: true,
      recoveryReviewMaximumDays: 92,
      mainRuleset: {
        name: "Protect main",
        requiredStatusContexts: ["verify"],
        strictStatusChecks: true,
      },
    }),
  );

  const compliantState = {
    organization: {
      login: "example-org",
      default_repository_permission: "read",
      two_factor_requirement_enabled: true,
    },
    repository: { name: "example-repo" },
    ownerCount: 1,
    actions: {
      default_workflow_permissions: "read",
      can_approve_pull_request_reviews: false,
    },
    ruleset: {
      name: "Protect main",
      enforcement: "active",
      bypass_actors: [],
      rules: [
        { type: "deletion" },
        { type: "non_fast_forward" },
        {
          type: "pull_request",
          parameters: {
            required_review_thread_resolution: true,
            required_approving_review_count: 1,
            require_last_push_approval: true,
          },
        },
        {
          type: "required_status_checks",
          parameters: {
            required_status_checks: [{ context: "verify" }],
            strict_required_status_checks_policy: true,
          },
        },
      ],
    },
    recoveryEvidence: {
      completedAt: "2026-10-01",
      nextDueAt: "2026-12-31",
      result: "passed",
      discrepancyCount: 0,
    },
  };

  assert.equal(
    auditGovernanceState({ policy, state: compliantState, checkedAt: "2026-10-15" }).ok,
    true,
  );

  const drifted = structuredClone(compliantState);
  drifted.actions.default_workflow_permissions = "write";
  drifted.ruleset.bypass_actors = [{ actor_id: 1 }];
  drifted.recoveryEvidence.nextDueAt = "2026-10-10";
  const result = auditGovernanceState({ policy, state: drifted, checkedAt: "2026-10-15" });
  assert.equal(result.ok, false);
  assert.equal(result.errors.length, 3);

  const missingRecovery = structuredClone(compliantState);
  delete missingRecovery.recoveryEvidence;
  const missingResult = auditGovernanceState({
    policy,
    state: missingRecovery,
    checkedAt: "2026-10-15",
  });
  assert.equal(missingResult.ok, false);
  assert.ok(missingResult.errors.some((e) => /recoveryEvidence is required/u.test(e)));

  const waivedResult = auditGovernanceState({
    policy,
    state: missingRecovery,
    checkedAt: "2026-10-15",
    requireRecoveryEvidence: false,
  });
  assert.equal(waivedResult.ok, true);
});

test("rejects expanded default forbidden write permissions without explicit exception", () => {
  for (const capability of ["actions", "packages", "id-token", "security-events", "pages", "attestations"]) {
    const doc = {
      on: { push: { branches: ["main"] } },
      permissions: { contents: "read", [capability]: "write" },
      jobs: {
        verify: {
          steps: [{ uses: PINNED_CHECKOUT }],
        },
      },
    };
    const errors = auditWorkflowDocument("ci.yml", doc);
    assert.ok(
      errors.some((e) => e.includes(`forbidden top-level ${capability}: write permission`)),
      `expected top-level ${capability}: write to be rejected`,
    );

    const jobDoc = {
      on: { push: { branches: ["main"] } },
      permissions: { contents: "read" },
      jobs: {
        verify: {
          permissions: { contents: "read", [capability]: "write" },
          steps: [{ uses: PINNED_CHECKOUT }],
        },
      },
    };
    const jobErrors = auditWorkflowDocument("ci.yml", jobDoc);
    assert.ok(
      jobErrors.some((e) => e.includes(`unapproved ${capability}: write permission`)),
      `expected job-level ${capability}: write to be rejected`,
    );
  }
});
