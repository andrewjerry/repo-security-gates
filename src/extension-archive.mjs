import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { posix, relative, resolve, sep } from "node:path";

const TEXT_FILE_EXT_RE = /\.(?:js|mjs|cjs|json|html|css|txt|svg)$/iu;
const VERSION_RE = /^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,3}$/u;
const BROAD_HOST_RE = /^(?:<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*|https?:\/\/\*\.\*\/.*)$/iu;
const DISALLOWED_DOTFILE_RE = /(?:^|\/)(?:\.env(?:\..*)?|\.git(?:ignore|attributes)?|\.DS_Store|\.npmrc|\.pypirc|\.dev\.vars|\.sesskey)$/iu;
const SOURCEMAP_RE = /\.map$/iu;
const REMOTE_SCRIPT_RE = /<script[^>]+src\s*=\s*["']https?:\/\//iu;
const CSP_UNSAFE_RE = /\b(?:unsafe-eval|unsafe-inline)\b/iu;

const DEFAULT_FORBIDDEN_PATTERNS = [
  { label: "PEM private key", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/u },
  { label: "secret API key prefix", pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{8,}/u },
  { label: "JWK private key field", pattern: /"d"\s*:\s*"[A-Za-z0-9_-]{20,}"/u },
  { label: "AWS access key ID", pattern: /\bAKIA[0-9A-Z]{16}\b/u },
];

export function deriveExtensionIdFromPublicKey(base64Key) {
  const der = Buffer.from(base64Key, "base64");
  const digest = createHash("sha256").update(der).digest();
  let id = "";
  for (let i = 0; i < 16; i += 1) {
    const byte = digest[i];
    id += String.fromCharCode(97 + (byte >> 4)) + String.fromCharCode(97 + (byte & 0x0f));
  }
  return id;
}

function canonicalizeJson(value) {
  if (Array.isArray(value)) return value.map(canonicalizeJson);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = canonicalizeJson(value[key]);
    }
    return out;
  }
  return value;
}

export function canonicalizeManifestPermissions(manifest) {
  return {
    permissions: [...(manifest?.permissions ?? [])].sort(),
    optional_host_permissions: [...(manifest?.optional_host_permissions ?? [])].sort(),
    host_permissions: [...(manifest?.host_permissions ?? [])].sort(),
    externally_connectable_matches: [...(manifest?.externally_connectable?.matches ?? [])].sort(),
  };
}

export function computeManifestPermissionsHash(manifest) {
  return createHash("sha256")
    .update(JSON.stringify(canonicalizeManifestPermissions(manifest)))
    .digest("hex");
}

function listDirFiles(rootDir) {
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const fullPath = resolve(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        files.push(relative(rootDir, fullPath).split(sep).join(posix.sep));
      }
    }
  };
  walk(rootDir);
  return files.sort();
}

function createArchiveReader(targetPath) {
  const resolved = resolve(targetPath);
  const stats = statSync(resolved);
  if (stats.isDirectory()) {
    const entries = listDirFiles(resolved);
    return {
      type: "directory",
      path: resolved,
      entries,
      readText: (entry) => readFileSync(resolve(resolved, entry), "utf8"),
      readBuffer: (entry) => readFileSync(resolve(resolved, entry)),
      sha256: null,
    };
  }

  const sha256 = createHash("sha256").update(readFileSync(resolved)).digest("hex");
  const stdout = execFileSync("unzip", ["-Z1", resolved], { encoding: "utf8" });
  const entries = stdout
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.endsWith("/"))
    .sort();

  return {
    type: "zip",
    path: resolved,
    entries,
    readText: (entry) =>
      execFileSync("unzip", ["-p", resolved, entry], {
        encoding: "utf8",
        maxBuffer: 16 * 1024 * 1024,
      }),
    readBuffer: (entry) =>
      execFileSync("unzip", ["-p", resolved, entry], {
        maxBuffer: 32 * 1024 * 1024,
      }),
    sha256,
  };
}

function hasPathTraversal(entry) {
  const normalized = posix.normalize(entry);
  return (
    entry.startsWith("/") ||
    entry.includes("\\") ||
    normalized === ".." ||
    normalized.startsWith("../")
  );
}

function extractCspValues(csp) {
  if (typeof csp === "string") return [csp];
  if (csp && typeof csp === "object") {
    return Object.values(csp).filter((value) => typeof value === "string");
  }
  return [];
}

export function verifyExtensionArchive(targetPath, options = {}) {
  const {
    expectedId = null,
    allowedPermissions = null,
    allowedHostPermissions = null,
    allowBroadHostPermissions = false,
    allowSourceMaps = false,
    minChromeVersion = null,
    forbiddenPatterns = [],
    requireUseDynamicUrl = true,
  } = options;

  const reader = createArchiveReader(targetPath);
  const errors = [];

  for (const entry of reader.entries) {
    if (hasPathTraversal(entry)) {
      errors.push(`Archive contains unsafe path entry: ${entry}`);
    }
    if (DISALLOWED_DOTFILE_RE.test(entry)) {
      errors.push(`Disallowed dotfile present in archive: ${entry}`);
    }
    if (!allowSourceMaps && SOURCEMAP_RE.test(entry)) {
      errors.push(`Source map present in archive: ${entry}`);
    }
  }

  if (!reader.entries.includes("manifest.json")) {
    return {
      ok: false,
      type: reader.type,
      path: reader.path,
      sha256: reader.sha256,
      entryCount: reader.entries.length,
      errors: [...errors, "Archive is missing manifest.json"],
    };
  }

  let manifest;
  try {
    manifest = JSON.parse(reader.readText("manifest.json"));
  } catch {
    return {
      ok: false,
      type: reader.type,
      path: reader.path,
      sha256: reader.sha256,
      entryCount: reader.entries.length,
      errors: [...errors, "manifest.json must be valid JSON"],
    };
  }

  if (manifest.manifest_version !== 3) {
    errors.push(`manifest_version must be 3 (got ${String(manifest.manifest_version)})`);
  }

  if (typeof manifest.version !== "string" || !VERSION_RE.test(manifest.version)) {
    errors.push(`Invalid extension version: ${String(manifest.version)}`);
  }

  if (minChromeVersion !== null && manifest.minimum_chrome_version !== undefined) {
    const actual = Number.parseInt(String(manifest.minimum_chrome_version), 10);
    const minimum = Number.parseInt(String(minChromeVersion), 10);
    if (Number.isNaN(actual) || actual < minimum) {
      errors.push(
        `minimum_chrome_version must be >= ${minChromeVersion} (got ${String(manifest.minimum_chrome_version)})`,
      );
    }
  } else if (minChromeVersion !== null && manifest.minimum_chrome_version === undefined) {
    errors.push(`minimum_chrome_version is required (>= ${minChromeVersion})`);
  }

  let extensionId = null;
  if (manifest.key !== undefined) {
    if (typeof manifest.key !== "string" || !/^[A-Za-z0-9+/]+=*$/u.test(manifest.key)) {
      errors.push("manifest.key must be a single-line base64 public key");
    } else {
      extensionId = deriveExtensionIdFromPublicKey(manifest.key);
      if (expectedId && extensionId !== expectedId) {
        errors.push(`Derived extension ID ${extensionId} does not match expected ${expectedId}`);
      }
    }
  } else if (expectedId) {
    errors.push(`manifest.key is required to verify expected extension ID ${expectedId}`);
  }

  if (allowedPermissions !== null) {
    const allowedSet = new Set(allowedPermissions);
    for (const perm of manifest.permissions ?? []) {
      if (!allowedSet.has(perm)) {
        errors.push(`Disallowed permission in manifest.permissions: ${perm}`);
      }
    }
  }

  const hostPerms = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];
  if (!allowBroadHostPermissions) {
    for (const pattern of hostPerms) {
      if (BROAD_HOST_RE.test(String(pattern))) {
        errors.push(`Overly broad host_permissions pattern disallowed: ${pattern}`);
      }
    }
  }
  if (allowedHostPermissions !== null) {
    const allowedHosts = new Set(allowedHostPermissions);
    for (const pattern of hostPerms) {
      if (!allowedHosts.has(pattern)) {
        errors.push(`Disallowed host_permissions pattern: ${pattern}`);
      }
    }
  }

  for (const csp of extractCspValues(manifest.content_security_policy)) {
    if (CSP_UNSAFE_RE.test(csp)) {
      errors.push(`Disallowed CSP directive (unsafe-eval/unsafe-inline) in content_security_policy: ${csp}`);
    }
    if (/https?:\/\//iu.test(csp)) {
      errors.push(`Remote origin disallowed in content_security_policy: ${csp}`);
    }
  }

  const war = manifest.web_accessible_resources;
  if (Array.isArray(war)) {
    for (const block of war) {
      if (requireUseDynamicUrl && block?.use_dynamic_url !== true) {
        errors.push("web_accessible_resources entries must set use_dynamic_url: true");
      }
      if (Array.isArray(block?.resources) && block.resources.some((r) => String(r).includes("*"))) {
        errors.push("web_accessible_resources must not contain wildcard (*) patterns");
      }
    }
  }

  const compiledCustomPatterns = forbiddenPatterns.map((entry) => ({
    label: entry.label ?? "forbidden pattern",
    pattern: entry.pattern instanceof RegExp ? entry.pattern : new RegExp(entry.pattern, entry.flags ?? "u"),
  }));
  const allPatterns = [...DEFAULT_FORBIDDEN_PATTERNS, ...compiledCustomPatterns];

  for (const entry of reader.entries) {
    if (hasPathTraversal(entry) || !TEXT_FILE_EXT_RE.test(entry)) continue;
    const content = reader.readText(entry);
    if (entry.endsWith(".html") && REMOTE_SCRIPT_RE.test(content)) {
      errors.push(`Remote-hosted script tag found in ${entry}`);
    }
    if (/\.(?:js|mjs|cjs)$/iu.test(entry) && /\beval\s*\(|new\s+Function\s*\(/u.test(content)) {
      errors.push(`Dynamic code execution (eval/new Function) found in ${entry}`);
    }
    for (const { label, pattern } of allPatterns) {
      if (pattern.test(content)) {
        errors.push(`Forbidden ${label} found in ${entry}`);
      }
    }
  }

  const fingerprintHash = createHash("sha256");
  for (const entry of reader.entries) {
    if (hasPathTraversal(entry)) continue;
    fingerprintHash.update(`${entry}\0`);
    if (entry === "manifest.json") {
      const normalized = { ...manifest, version: "__NORMALIZED__" };
      fingerprintHash.update(Buffer.from(JSON.stringify(canonicalizeJson(normalized)), "utf8"));
    } else {
      fingerprintHash.update(reader.readBuffer(entry));
    }
    fingerprintHash.update("\0");
  }

  return {
    ok: errors.length === 0,
    type: reader.type,
    path: reader.path,
    sha256: reader.sha256,
    contentFingerprint: fingerprintHash.digest("hex"),
    permissionsHash: computeManifestPermissionsHash(manifest),
    version: manifest.version ?? null,
    extensionId,
    entryCount: reader.entries.length,
    errorCount: errors.length,
    errors,
  };
}
