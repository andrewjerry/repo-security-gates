import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { parseYaml } from "./yaml.mjs";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/u;
const SHA_PIN = /^[a-f0-9]{40}$/u;
const LOCAL_USE = /^\.\//u;
const DOCKER_SHA_PIN = /^docker:\/\/.+@sha256:[a-f0-9]{64}$/u;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseDate(value, field) {
  if (typeof value !== "string" || !ISO_DATE.test(value)) {
    throw new Error(`${field} must be an ISO date (YYYY-MM-DD)`);
  }
  const parsed = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(parsed.valueOf()) || parsed.toISOString().slice(0, 10) !== value) {
    throw new Error(`${field} must be an ISO date (YYYY-MM-DD)`);
  }
  return parsed;
}

function hasCheckoutStep(steps) {
  if (!Array.isArray(steps)) return false;
  return steps.some(
    (step) => typeof step?.uses === "string" && /^actions\/checkout(?:@|$)/u.test(step.uses),
  );
}

function hasTrigger(onClause, name) {
  if (!onClause) return false;
  if (typeof onClause === "string") return onClause === name;
  if (Array.isArray(onClause)) return onClause.includes(name);
  if (isObject(onClause)) return Object.hasOwn(onClause, name);
  return false;
}

function isJobExceptionAllowed(workflowName, jobName, capability, job, exceptions) {
  if (!Array.isArray(exceptions)) return false;
  return exceptions.some((entry) => {
    if (!isObject(entry)) return false;
    if (entry.workflow !== workflowName) return false;
    if (entry.job && entry.job !== jobName) return false;
    if (!Array.isArray(entry.permissions) || !entry.permissions.includes(capability)) return false;
    if (entry.environment) {
      const envName = typeof job.environment === "string" ? job.environment : job.environment?.name;
      if (envName !== entry.environment) return false;
    }
    if (entry.requireNoCheckout && hasCheckoutStep(job.steps)) return false;
    return true;
  });
}

function checkActionPin(uses, location, { allowLocalActions = true } = {}) {
  if (typeof uses !== "string" || uses.trim() === "") return null;
  if (allowLocalActions && LOCAL_USE.test(uses)) return null;
  if (uses.startsWith("docker://")) {
    if (!DOCKER_SHA_PIN.test(uses)) {
      return `${location} uses unpinned container action "${uses}" (pin with @sha256:<64-hex>)`;
    }
    return null;
  }
  const atIndex = uses.lastIndexOf("@");
  if (atIndex === -1) {
    return `${location} uses "${uses}" without a 40-char commit SHA pin`;
  }
  const ref = uses.slice(atIndex + 1);
  if (!SHA_PIN.test(ref)) {
    return `${location} uses unpinned ref "${uses}" (must pin to a 40-char commit SHA)`;
  }
  return null;
}

export function auditWorkflowDocument(name, document, options = {}) {
  const {
    exceptions = [],
    requireShaPins = true,
    allowLocalActions = true,
    forbiddenWritePermissions = [
      "contents",
      "pull-requests",
      "actions",
      "packages",
      "id-token",
      "security-events",
      "pages",
      "attestations",
    ],
    requireTopLevelContentsRead = true,
  } = options;

  const errors = [];
  if (!isObject(document)) {
    return [`${name} must be a YAML mapping`];
  }

  const topPerms = document.permissions;
  if (topPerms === undefined) {
    errors.push(`${name} must declare top-level workflow permissions`);
  } else if (topPerms === "write-all") {
    errors.push(`${name} grants forbidden top-level write-all permission`);
  } else if (!isObject(topPerms)) {
    errors.push(`${name} must use an explicit top-level permission map`);
  } else if (requireTopLevelContentsRead && topPerms.contents !== "read") {
    errors.push(`${name} must set top-level permissions.contents to "read"`);
  }

  const usesPullRequestTarget = hasTrigger(document.on, "pull_request_target");
  const jobs = isObject(document.jobs) ? Object.entries(document.jobs) : [];

  if (usesPullRequestTarget) {
    const anyCheckout = jobs.some(([, job]) => isObject(job) && hasCheckoutStep(job.steps));
    if (anyCheckout) {
      errors.push(`${name} must not combine pull_request_target with actions/checkout`);
    } else {
      const allActorGated =
        jobs.length > 0 &&
        jobs.every(
          ([jobName, job]) =>
            isObject(job) &&
            exceptions.some(
              (entry) =>
                entry?.workflow === name &&
                (!entry.job || entry.job === jobName) &&
                entry.allowPullRequestTarget === true &&
                (!entry.requireNoCheckout || !hasCheckoutStep(job.steps)),
            ),
        );
      if (!allActorGated) {
        errors.push(`${name} must not use pull_request_target without an explicit exception`);
      }
    }
  }

  if (isObject(topPerms)) {
    for (const capability of forbiddenWritePermissions) {
      if (topPerms[capability] === "write") {
        const allowed = exceptions.some(
          (entry) =>
            entry?.workflow === name &&
            entry.allowTopLevel === true &&
            Array.isArray(entry.permissions) &&
            entry.permissions.includes(capability),
        );
        if (!allowed) {
          errors.push(`${name} grants forbidden top-level ${capability}: write permission`);
        }
      }
    }
  }

  for (const [jobName, job] of jobs) {
    if (!isObject(job)) continue;
    const perms = job.permissions;
    if (perms === "write-all") {
      errors.push(`${name}:${jobName} grants forbidden write-all permission`);
    } else if (isObject(perms)) {
      for (const capability of forbiddenWritePermissions) {
        if (
          perms[capability] === "write" &&
          !isJobExceptionAllowed(name, jobName, capability, job, exceptions)
        ) {
          errors.push(`${name}:${jobName} grants unapproved ${capability}: write permission`);
        }
      }
    }

    if (requireShaPins) {
      if (typeof job.uses === "string") {
        const pinError = checkActionPin(job.uses, `${name}:${jobName}`, { allowLocalActions });
        if (pinError) errors.push(pinError);
      }
      if (Array.isArray(job.steps)) {
        job.steps.forEach((step, idx) => {
          if (isObject(step) && typeof step.uses === "string") {
            const label = step.name ? `${name}:${jobName} (${step.name})` : `${name}:${jobName} step[${idx}]`;
            const pinError = checkActionPin(step.uses, label, { allowLocalActions });
            if (pinError) errors.push(pinError);
          }
        });
      }
    }
  }

  return errors;
}

export async function auditWorkflowDirectory(workflowsDir, options = {}) {
  const resolvedDir = resolve(workflowsDir);
  const names = (await readdir(resolvedDir))
    .filter((entry) => entry.endsWith(".yml") || entry.endsWith(".yaml"))
    .sort();
  const errors = [];
  for (const name of names) {
    const content = await readFile(resolve(resolvedDir, name), "utf8");
    let doc;
    try {
      doc = parseYaml(content);
    } catch (error) {
      errors.push(`${name} failed YAML parse: ${error.message}`);
      continue;
    }
    errors.push(...auditWorkflowDocument(name, doc, options));
  }
  return { workflowCount: names.length, errors };
}

export function parseGovernancePolicy(text) {
  let policy;
  try {
    policy = JSON.parse(text);
  } catch {
    throw new Error("GitHub governance policy must be valid JSON");
  }
  if (!isObject(policy) || policy.schemaVersion !== 1) {
    throw new Error("GitHub governance policy must use schemaVersion 1");
  }
  if (typeof policy.organization !== "string" || policy.organization.length === 0) {
    throw new Error("policy.organization must be a non-empty string");
  }
  if (typeof policy.repository !== "string" || policy.repository.length === 0) {
    throw new Error("policy.repository must be a non-empty string");
  }
  if (
    !isObject(policy.mainRuleset) ||
    typeof policy.mainRuleset.name !== "string" ||
    !Array.isArray(policy.mainRuleset.requiredStatusContexts) ||
    typeof policy.mainRuleset.strictStatusChecks !== "boolean"
  ) {
    throw new Error("policy.mainRuleset must define name, requiredStatusContexts, and strictStatusChecks");
  }
  if (
    !Number.isSafeInteger(policy.expectedOwnerCount) ||
    policy.expectedOwnerCount < 1 ||
    !Number.isSafeInteger(policy.requiredApprovals) ||
    policy.requiredApprovals < 0 ||
    typeof policy.requireLastPushApproval !== "boolean" ||
    !Number.isSafeInteger(policy.recoveryReviewMaximumDays) ||
    policy.recoveryReviewMaximumDays < 1
  ) {
    throw new Error("policy numeric/boolean governance fields are invalid");
  }
  return policy;
}

export function auditGovernanceState({
  policy,
  state,
  checkedAt,
  requireRecoveryEvidence = true,
}) {
  const checkedDate = parseDate(checkedAt, "checkedAt");
  const errors = [];

  if (state?.organization?.login !== policy.organization) {
    errors.push("organization identity does not match policy");
  }
  if (state?.repository?.name !== policy.repository) {
    errors.push("repository identity does not match policy");
  }
  if (state?.ownerCount !== policy.expectedOwnerCount) {
    errors.push(`organization owner count must be ${policy.expectedOwnerCount}`);
  }
  if (state?.organization?.default_repository_permission !== "read") {
    errors.push("organization default repository permission must be read");
  }
  if (state?.organization?.two_factor_requirement_enabled !== true) {
    errors.push("organization-required 2FA is disabled");
  }
  if (state?.actions?.default_workflow_permissions !== "read") {
    errors.push("Actions default workflow permissions must be read-only");
  }
  if (state?.actions?.can_approve_pull_request_reviews !== false) {
    errors.push("Actions workflows must be unable to approve pull requests");
  }
  if (
    state?.ruleset?.name !== policy.mainRuleset.name ||
    state?.ruleset?.enforcement !== "active"
  ) {
    errors.push("the named main ruleset must be active");
  }
  if ((state?.ruleset?.bypass_actors ?? []).length !== 0) {
    errors.push("the main ruleset bypass list must be empty");
  }

  const rules = new Map((state?.ruleset?.rules ?? []).map((rule) => [rule.type, rule]));
  for (const requiredType of ["deletion", "non_fast_forward", "pull_request"]) {
    if (!rules.has(requiredType)) {
      errors.push(`the main ruleset is missing ${requiredType}`);
    }
  }
  const prRule = rules.get("pull_request");
  if (prRule?.parameters?.required_review_thread_resolution !== true) {
    errors.push("the main ruleset must require conversation resolution");
  }
  if (prRule?.parameters?.required_approving_review_count !== policy.requiredApprovals) {
    errors.push(`the main ruleset requires ${policy.requiredApprovals} pull-request approvals`);
  }
  if (prRule?.parameters?.require_last_push_approval !== policy.requireLastPushApproval) {
    errors.push("the main ruleset has incorrect last-push approval enforcement");
  }

  const statusChecks = rules.get("required_status_checks");
  const actualContexts = (statusChecks?.parameters?.required_status_checks ?? [])
    .map((check) => check.context)
    .filter((ctx) => typeof ctx === "string")
    .sort();
  const expectedContexts = [...policy.mainRuleset.requiredStatusContexts].sort();
  if (JSON.stringify(actualContexts) !== JSON.stringify(expectedContexts)) {
    errors.push(
      `the main ruleset required status contexts must match ${JSON.stringify(expectedContexts)}`,
    );
  }
  if (
    statusChecks?.parameters?.strict_required_status_checks_policy !==
    policy.mainRuleset.strictStatusChecks
  ) {
    errors.push("the main ruleset strict-status-check policy has drifted");
  }

  if (state?.recoveryEvidence) {
    const drill = state.recoveryEvidence;
    const completedAt = parseDate(drill.completedAt, "recoveryEvidence.completedAt");
    const nextDueAt = parseDate(drill.nextDueAt, "recoveryEvidence.nextDueAt");
    if (completedAt > checkedDate) errors.push("recovery drill completion is in the future");
    if (nextDueAt < checkedDate) errors.push("recovery drill evidence is overdue");
    const maxDue = new Date(completedAt);
    maxDue.setUTCDate(maxDue.getUTCDate() + policy.recoveryReviewMaximumDays);
    if (nextDueAt > maxDue) {
      errors.push("recovery drill nextDueAt exceeds recoveryReviewMaximumDays");
    }
    if (drill.result !== "passed" || drill.discrepancyCount !== 0) {
      errors.push("recovery drill must pass without unresolved discrepancies");
    }
  } else if (requireRecoveryEvidence) {
    errors.push("recoveryEvidence is required");
  }

  return {
    ok: errors.length === 0,
    errorCount: errors.length,
    errors,
  };
}
