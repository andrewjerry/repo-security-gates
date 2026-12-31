#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { verifyDependencyFloorsFiles } from "./dependency-floors.mjs";
import { verifyExtensionArchive } from "./extension-archive.mjs";
import {
  auditGovernanceState,
  auditWorkflowDirectory,
  parseGovernancePolicy,
} from "./github-governance.mjs";
import { auditProviderBaselineFiles } from "./provider-baseline.mjs";

function parseFlags(args) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token === "--") {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (!token.startsWith("--")) {
      positional.push(token);
      continue;
    }
    const eqIndex = token.indexOf("=");
    if (eqIndex !== -1) {
      flags[token.slice(2, eqIndex)] = token.slice(eqIndex + 1);
      continue;
    }
    const key = token.slice(2);
    const next = args[i + 1];
    if (next === undefined || next.startsWith("--")) {
      flags[key] = true;
    } else {
      flags[key] = next;
      i += 1;
    }
  }
  return { flags, positional };
}

function usage() {
  return [
    "Usage: repo-security-gates <command> [options]",
    "",
    "Commands:",
    "  github-governance   Audit .github/workflows/*.yml and optional governance JSON",
    "    --workflows-dir <dir>   Workflow directory (default: .github/workflows)",
    "    --config <file>         JSON config with workflow exceptions",
    "    --policy <file>         Optional governance policy JSON",
    "    --state <file>          Optional governance state snapshot JSON",
    "    --checked-at <date>     ISO date YYYY-MM-DD (default: today UTC)",
    "",
    "  dependency-floors   Enforce lockfile CVE floors & forbidden packages",
    "    --policy <file>         Dependency floor policy JSON (required)",
    "    --lockfile <file>       package-lock.json or pnpm-lock.yaml (required)",
    "    --lockfile-type <type>  auto | npm | pnpm (default: auto)",
    "    --package-json <file>   Optional package.json (checked for legacy pnpm overrides)",
    "    --workspace-yaml <file> Optional pnpm-workspace.yaml",
    "    --today <date>          ISO date YYYY-MM-DD (default: today UTC)",
    "",
    "  provider-baseline   Audit provider security inventory JSON against policy",
    "    --policy <file>         Provider policy JSON (required)",
    "    --inventory <file>      Provider inventory JSON (required)",
    "    --today <date>          ISO date YYYY-MM-DD (default: today UTC)",
    "",
    "  extension-archive   Verify Chrome MV3 extension directory or .zip archive",
    "    --target <path>         Extension directory or .zip file (or first positional arg)",
    "    --expected-id <id>      Optional pinned 32-char extension ID",
    "    --config <file>         Optional JSON policy (allowedPermissions, etc.)",
    "    --min-chrome <ver>      Optional minimum_chrome_version floor",
    "    --allow-sourcemaps      Allow .map files in archive",
    "    --allow-broad-hosts     Allow <all_urls> / wildcard host_permissions",
  ].join("\n");
}

function todayUtc() {
  return new Date().toISOString().slice(0, 10);
}

async function runGithubGovernance(flags) {
  const workflowsDir = typeof flags["workflows-dir"] === "string" ? flags["workflows-dir"] : ".github/workflows";
  const options = {};
  if (typeof flags.config === "string") {
    const config = JSON.parse(await readFile(flags.config, "utf8"));
    Object.assign(options, config);
  }
  const workflowResult = await auditWorkflowDirectory(workflowsDir, options);
  const errors = [...workflowResult.errors];

  let governanceChecked = false;
  if (typeof flags.policy === "string" || typeof flags.state === "string") {
    if (typeof flags.policy !== "string" || typeof flags.state !== "string") {
      throw new Error("Both --policy and --state are required for governance JSON checks");
    }
    const [policyText, stateText] = await Promise.all([
      readFile(flags.policy, "utf8"),
      readFile(flags.state, "utf8"),
    ]);
    const policy = parseGovernancePolicy(policyText);
    const state = JSON.parse(stateText);
    const checkedAt = typeof flags["checked-at"] === "string" ? flags["checked-at"] : todayUtc();
    const govResult = auditGovernanceState({ policy, state, checkedAt });
    errors.push(...govResult.errors);
    governanceChecked = true;
  }

  return {
    gate: "github-governance",
    ok: errors.length === 0,
    workflowCount: workflowResult.workflowCount,
    governanceChecked,
    errorCount: errors.length,
    errors,
  };
}

async function runDependencyFloors(flags) {
  if (typeof flags.policy !== "string" || typeof flags.lockfile !== "string") {
    throw new Error("dependency-floors requires --policy and --lockfile");
  }
  const result = await verifyDependencyFloorsFiles({
    policyPath: flags.policy,
    lockfilePath: flags.lockfile,
    lockfileType: typeof flags["lockfile-type"] === "string" ? flags["lockfile-type"] : "auto",
    packageJsonPath: typeof flags["package-json"] === "string" ? flags["package-json"] : undefined,
    workspaceYamlPath: typeof flags["workspace-yaml"] === "string" ? flags["workspace-yaml"] : undefined,
    today: typeof flags.today === "string" ? flags.today : todayUtc(),
  });
  return { gate: "dependency-floors", ...result };
}

async function runProviderBaseline(flags) {
  if (typeof flags.policy !== "string" || typeof flags.inventory !== "string") {
    throw new Error("provider-baseline requires --policy and --inventory");
  }
  const result = await auditProviderBaselineFiles({
    policyPath: flags.policy,
    inventoryPath: flags.inventory,
    today: typeof flags.today === "string" ? flags.today : todayUtc(),
  });
  return { gate: "provider-baseline", ...result };
}

async function runExtensionArchive(flags, positional) {
  const target = typeof flags.target === "string" ? flags.target : positional[0];
  if (!target) {
    throw new Error("extension-archive requires --target <path> or a positional path");
  }
  const options = {};
  if (typeof flags.config === "string") {
    Object.assign(options, JSON.parse(await readFile(flags.config, "utf8")));
  }
  if (typeof flags["expected-id"] === "string") {
    options.expectedId = flags["expected-id"];
  }
  if (typeof flags["min-chrome"] === "string") {
    options.minChromeVersion = flags["min-chrome"];
  }
  if (flags["allow-sourcemaps"] === true) {
    options.allowSourceMaps = true;
  }
  if (flags["allow-broad-hosts"] === true) {
    options.allowBroadHostPermissions = true;
  }
  const result = verifyExtensionArchive(target, options);
  return { gate: "extension-archive", ...result };
}

export async function main(argv = process.argv.slice(2)) {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h") {
    process.stdout.write(`${usage()}\n`);
    return command ? 0 : 1;
  }

  const { flags, positional } = parseFlags(rest);
  let output;
  if (command === "github-governance") {
    output = await runGithubGovernance(flags);
  } else if (command === "dependency-floors") {
    output = await runDependencyFloors(flags);
  } else if (command === "provider-baseline") {
    output = await runProviderBaseline(flags);
  } else if (command === "extension-archive") {
    output = await runExtensionArchive(flags, positional);
  } else {
    throw new Error(`Unknown command "${command}"\n\n${usage()}`);
  }

  process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
  return output.ok ? 0 : 1;
}

function isDirectEntry() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    return realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectEntry()) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error) => {
      process.stderr.write(`error: ${error.message}\n`);
      process.exitCode = 1;
    });
}
