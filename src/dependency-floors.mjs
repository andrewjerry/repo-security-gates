import { readFile } from "node:fs/promises";

import { parseYaml } from "./yaml.mjs";

const VERSION_RE =
  /^(?<major>0|[1-9]\d*)\.(?<minor>0|[1-9]\d*)\.(?<patch>0|[1-9]\d*)(?<suffix>[-+].*)?$/u;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/u;
const DAY_MS = 86_400_000;

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
}

function parseVersion(value, context) {
  const match = VERSION_RE.exec(value);
  if (!match?.groups || match.groups.suffix) {
    throw new Error(`${context} must be a stable major.minor.patch version (got "${value}")`);
  }
  return [Number(match.groups.major), Number(match.groups.minor), Number(match.groups.patch)];
}

function isBelow(version, minimum) {
  for (let i = 0; i < version.length; i += 1) {
    if (version[i] !== minimum[i]) return version[i] < minimum[i];
  }
  return false;
}

function isAtOrBelow(version, maximum) {
  return !isBelow(maximum, version);
}

function parseDate(value, context) {
  if (typeof value !== "string" || !ISO_DATE_RE.test(value)) {
    throw new Error(`${context} must be an ISO date (YYYY-MM-DD)`);
  }
  const parsed = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(parsed.valueOf()) || parsed.toISOString().slice(0, 10) !== value) {
    throw new Error(`${context} must be an ISO date (YYYY-MM-DD)`);
  }
  return value;
}

export function extractPnpmLockfileVersions(lockfileText, packageName) {
  const resolution = new RegExp(
    `^  ['"]?${escapeRegExp(packageName)}@(?<version>[^:'"\\s(]+)(?:\\([^\\n]*\\))?['"]?:$`,
    "gmu",
  );
  return [...new Set([...lockfileText.matchAll(resolution)].map((match) => match.groups.version))];
}

export function extractNpmLockfileVersions(lockfileText, packageName) {
  let lock;
  try {
    lock = JSON.parse(lockfileText);
  } catch {
    throw new Error("package-lock.json must be valid JSON");
  }
  const versions = new Set();
  if (lock.packages && typeof lock.packages === "object") {
    const suffix = `node_modules/${packageName}`;
    for (const [key, entry] of Object.entries(lock.packages)) {
      if ((key === suffix || key.endsWith(`/${suffix}`)) && typeof entry?.version === "string") {
        versions.add(entry.version);
      }
    }
  }
  if (versions.size === 0 && lock.dependencies && typeof lock.dependencies === "object") {
    const visit = (deps) => {
      for (const [name, entry] of Object.entries(deps)) {
        if (name === packageName && typeof entry?.version === "string") {
          versions.add(entry.version);
        }
        if (entry?.dependencies && typeof entry.dependencies === "object") {
          visit(entry.dependencies);
        }
      }
    };
    visit(lock.dependencies);
  }
  return [...versions];
}

export function parseDependencyPolicy(policyText) {
  let policy;
  try {
    policy = JSON.parse(policyText);
  } catch {
    throw new Error("dependency security floors policy must be valid JSON");
  }
  if (
    policy?.schemaVersion !== 1 ||
    !Array.isArray(policy.floors) ||
    !Array.isArray(policy.forbiddenPackages) ||
    !Array.isArray(policy.exceptions)
  ) {
    throw new Error(
      "dependency security floors policy must use schemaVersion 1 plus floors, forbiddenPackages, and exceptions arrays",
    );
  }

  const maxReviewAgeDays =
    Number.isSafeInteger(policy.maxReviewAgeDays) && policy.maxReviewAgeDays > 0
      ? policy.maxReviewAgeDays
      : 31;

  const seenPackages = new Set();
  const seenSelectors = new Set();

  for (const floor of policy.floors) {
    if (
      !floor ||
      typeof floor.package !== "string" ||
      typeof floor.advisory !== "string" ||
      typeof floor.reviewedAt !== "string" ||
      !Array.isArray(floor.tracks) ||
      floor.tracks.length === 0
    ) {
      throw new Error(
        "every dependency security floor needs package, advisory, reviewedAt, and at least one track",
      );
    }
    if (seenPackages.has(floor.package)) {
      throw new Error(`dependency security floor duplicates ${floor.package}`);
    }
    seenPackages.add(floor.package);
    parseDate(floor.reviewedAt, `${floor.package} reviewedAt`);

    const majors = new Set();
    for (const track of floor.tracks) {
      if (
        !track ||
        typeof track.selector !== "string" ||
        !Number.isSafeInteger(track.major) ||
        track.major < 0 ||
        typeof track.minimumVersion !== "string"
      ) {
        throw new Error(
          `${floor.package} tracks need selector, non-negative integer major, and minimumVersion`,
        );
      }
      if (track.selector !== floor.package && !track.selector.startsWith(`${floor.package}@`)) {
        throw new Error(
          `${floor.package} track selector ${track.selector} must select that package`,
        );
      }
      if (seenSelectors.has(track.selector)) {
        throw new Error(`dependency security track selector duplicates ${track.selector}`);
      }
      seenSelectors.add(track.selector);
      if (majors.has(track.major)) {
        throw new Error(`${floor.package} tracks overlap major ${track.major}`);
      }
      majors.add(track.major);
      const minimum = parseVersion(
        track.minimumVersion,
        `${floor.package} ${track.selector} minimumVersion`,
      );
      if (minimum[0] !== track.major) {
        throw new Error(
          `${floor.package} ${track.selector} minimumVersion must use major ${track.major}`,
        );
      }
    }
  }

  for (const forbidden of policy.forbiddenPackages) {
    if (
      !forbidden ||
      typeof forbidden.package !== "string" ||
      !Array.isArray(forbidden.advisories) ||
      forbidden.advisories.length === 0 ||
      !forbidden.advisories.every((adv) => typeof adv === "string" && adv.length > 0) ||
      typeof forbidden.reviewedAt !== "string" ||
      typeof forbidden.reason !== "string" ||
      forbidden.reason.length === 0
    ) {
      throw new Error(
        "every forbidden dependency needs package, advisories, reviewedAt, and reason",
      );
    }
    if (seenPackages.has(forbidden.package)) {
      throw new Error(`dependency security policy duplicates ${forbidden.package}`);
    }
    seenPackages.add(forbidden.package);
    parseDate(forbidden.reviewedAt, `${forbidden.package} reviewedAt`);
  }

  for (const exception of policy.exceptions) {
    if (
      !exception ||
      typeof exception.package !== "string" ||
      typeof exception.fixedVersion !== "string" ||
      typeof exception.affectedMaximumVersion !== "string" ||
      typeof exception.advisory !== "string" ||
      typeof exception.owner !== "string" ||
      typeof exception.reviewedAt !== "string" ||
      typeof exception.expiresAt !== "string" ||
      !Array.isArray(exception.compensatingControls) ||
      exception.compensatingControls.length === 0 ||
      !exception.compensatingControls.every((ctrl) => typeof ctrl === "string" && ctrl.length > 0)
    ) {
      throw new Error(
        "every dependency security exception needs package, fixedVersion, affectedMaximumVersion, advisory, owner, reviewedAt, expiresAt, and compensatingControls",
      );
    }
    if (seenPackages.has(exception.package)) {
      throw new Error(`dependency security policy cannot both floor and except ${exception.package}`);
    }
    seenPackages.add(exception.package);
    const fixed = parseVersion(exception.fixedVersion, `${exception.package} fixedVersion`);
    const affectedMax = parseVersion(
      exception.affectedMaximumVersion,
      `${exception.package} affectedMaximumVersion`,
    );
    if (!isBelow(affectedMax, fixed)) {
      throw new Error(`${exception.package} affectedMaximumVersion must be below fixedVersion`);
    }
    const reviewedAt = parseDate(exception.reviewedAt, `${exception.package} reviewedAt`);
    const expiresAt = parseDate(exception.expiresAt, `${exception.package} expiresAt`);
    if (expiresAt <= reviewedAt) {
      throw new Error(`${exception.package} exception expiresAt must be after reviewedAt`);
    }
  }

  return { ...policy, maxReviewAgeDays };
}

export function verifyDependencyFloors({
  policyText,
  lockfileText,
  lockfileType = "auto",
  packageJsonText,
  workspaceYamlText,
  today = new Date().toISOString().slice(0, 10),
}) {
  parseDate(today, "today");
  const policy = parseDependencyPolicy(policyText);
  const resolvedType =
    lockfileType === "auto"
      ? lockfileText.trimStart().startsWith("{")
        ? "npm"
        : "pnpm"
      : lockfileType;

  if (resolvedType !== "npm" && resolvedType !== "pnpm") {
    throw new Error(`Unsupported lockfileType "${resolvedType}" (expected "npm" or "pnpm")`);
  }

  const getVersions =
    resolvedType === "npm"
      ? (pkg) => extractNpmLockfileVersions(lockfileText, pkg)
      : (pkg) => extractPnpmLockfileVersions(lockfileText, pkg);

  let overrides = null;
  if (resolvedType === "pnpm") {
    if (packageJsonText !== undefined) {
      let manifest;
      try {
        manifest = JSON.parse(packageJsonText);
      } catch {
        throw new Error("package.json must be valid JSON");
      }
      if (manifest?.pnpm !== undefined) {
        throw new Error("pnpm configuration must live in pnpm-workspace.yaml, not package.json");
      }
    }
    if (workspaceYamlText !== undefined) {
      let workspace;
      try {
        workspace = parseYaml(workspaceYamlText);
      } catch (error) {
        throw new Error(`pnpm-workspace.yaml must be valid YAML: ${error.message}`);
      }
      if (!workspace || typeof workspace !== "object" || Array.isArray(workspace)) {
        throw new Error("pnpm-workspace.yaml must be a configuration mapping");
      }
      overrides = workspace.overrides ?? {};
    }
  }

  const errors = [];
  const todayMs = Date.parse(`${today}T00:00:00Z`);

  for (const floor of policy.floors) {
    if (floor.reviewedAt > today) {
      errors.push(`${floor.package} floor reviewedAt cannot be in the future`);
    } else if (todayMs - Date.parse(`${floor.reviewedAt}T00:00:00Z`) > policy.maxReviewAgeDays * DAY_MS) {
      errors.push(`${floor.package} floor review is stale; refresh advisory evidence`);
    }

    const versions = getVersions(floor.package);
    if (versions.length === 0) {
      errors.push(`${floor.package} has no ${resolvedType} lockfile resolution`);
      continue;
    }

    if (overrides !== null) {
      for (const track of floor.tracks) {
        if (overrides[track.selector] !== track.minimumVersion) {
          errors.push(
            `${floor.package} must have workspace pnpm override ${track.selector} -> ${track.minimumVersion}`,
          );
        }
      }
    }

    const bySelector = new Map(floor.tracks.map((track) => [track.selector, []]));
    for (const version of versions) {
      const parsed = parseVersion(version, `${floor.package} lockfile version`);
      const matches = floor.tracks.filter((track) => track.major === parsed[0]);
      if (matches.length === 0) {
        errors.push(
          `${floor.package}@${version} is not covered by a declared dependency security track`,
        );
        continue;
      }
      const [track] = matches;
      bySelector.get(track.selector).push(version);
      const minimum = parseVersion(
        track.minimumVersion,
        `${floor.package} ${track.selector} minimumVersion`,
      );
      if (isBelow(parsed, minimum)) {
        errors.push(
          `${floor.package}@${version} is below ${track.selector} floor ${track.minimumVersion} (${floor.advisory})`,
        );
      }
    }

    for (const track of floor.tracks) {
      if (bySelector.get(track.selector).length === 0) {
        errors.push(
          `${floor.package} track ${track.selector} has no ${resolvedType} lockfile resolution for major ${track.major}`,
        );
      }
    }
  }

  for (const forbidden of policy.forbiddenPackages) {
    if (forbidden.reviewedAt > today) {
      errors.push(`${forbidden.package} forbidden-package review cannot be in the future`);
    } else if (todayMs - Date.parse(`${forbidden.reviewedAt}T00:00:00Z`) > policy.maxReviewAgeDays * DAY_MS) {
      errors.push(`${forbidden.package} forbidden-package review is stale; refresh advisory evidence`);
    }
    const versions = getVersions(forbidden.package);
    if (versions.length > 0) {
      errors.push(
        `${forbidden.package} is forbidden by ${forbidden.advisories.join(", ")} but resolves ${versions.join(", ")}`,
      );
    }
  }

  for (const exception of policy.exceptions) {
    if (exception.expiresAt < today) {
      errors.push(
        `${exception.package} exception expired on ${exception.expiresAt}; remove it and apply ${exception.fixedVersion}`,
      );
    }
    const versions = getVersions(exception.package);
    if (versions.length === 0) {
      errors.push(`${exception.package} has no ${resolvedType} lockfile resolution`);
      continue;
    }
    const fixed = parseVersion(exception.fixedVersion, `${exception.package} fixedVersion`);
    const affectedMax = parseVersion(
      exception.affectedMaximumVersion,
      `${exception.package} affectedMaximumVersion`,
    );
    const affectedVersions = versions.filter((ver) =>
      isAtOrBelow(parseVersion(ver, `${exception.package} lockfile version`), affectedMax),
    );
    if (affectedVersions.length === 0) {
      errors.push(
        `${exception.package} no longer resolves within its affected range; remove its exception and add a floor if needed`,
      );
      continue;
    }
    if (affectedVersions.some((ver) => !isBelow(parseVersion(ver, `${exception.package} lockfile version`), fixed))) {
      errors.push(
        `${exception.package} affected resolution now resolves ${exception.fixedVersion} or later; remove its exception`,
      );
    }
  }

  return {
    ok: errors.length === 0,
    lockfileType: resolvedType,
    errorCount: errors.length,
    errors,
  };
}

export async function verifyDependencyFloorsFiles({
  policyPath,
  lockfilePath,
  lockfileType = "auto",
  packageJsonPath,
  workspaceYamlPath,
  today,
}) {
  const [policyText, lockfileText, packageJsonText, workspaceYamlText] = await Promise.all([
    readFile(policyPath, "utf8"),
    readFile(lockfilePath, "utf8"),
    packageJsonPath ? readFile(packageJsonPath, "utf8") : Promise.resolve(undefined),
    workspaceYamlPath ? readFile(workspaceYamlPath, "utf8") : Promise.resolve(undefined),
  ]);
  return verifyDependencyFloors({
    policyText,
    lockfileText,
    lockfileType,
    packageJsonText,
    workspaceYamlText,
    today,
  });
}
