import { readFile } from "node:fs/promises";

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/u;
const DAY_MS = 86_400_000;

const DEFAULT_SECRET_PATTERNS = [
  { label: "bearer token", pattern: /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/iu },
  { label: "secret key prefix", pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{8,}/u },
  { label: "PEM private key", pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/u },
  { label: "database URL with credentials", pattern: /postgres(?:ql)?:\/\/[^/\s:@]+:[^/\s@]+@/iu },
  { label: "AWS access key ID", pattern: /\bAKIA[0-9A-Z]{16}\b/u },
  { label: "GitHub token", pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/u },
];

const DEFAULT_PROHIBITED_KEYS = [
  "secret",
  "tokenValue",
  "password",
  "privateKey",
  "apiKey",
  "recoveryCode",
  "factorValue",
];

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseJson(text, label) {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${label} must be valid JSON`);
  }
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

function scanForSecrets(value, path, { secretPatterns, prohibitedKeys }, errors) {
  if (typeof value === "string") {
    for (const { label, pattern } of secretPatterns) {
      if (pattern.test(value)) {
        errors.push(`${path} contains a plaintext ${label}`);
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => scanForSecrets(item, `${path}[${idx}]`, { secretPatterns, prohibitedKeys }, errors));
    return;
  }
  if (isObject(value)) {
    for (const [key, child] of Object.entries(value)) {
      if (prohibitedKeys.has(key)) {
        errors.push(`${path}.${key} uses a prohibited secret-bearing key`);
      }
      scanForSecrets(child, `${path}.${key}`, { secretPatterns, prohibitedKeys }, errors);
    }
  }
}

export function parseProviderPolicy(policyText) {
  const policy = parseJson(policyText, "provider security policy");
  if (!isObject(policy) || policy.schemaVersion !== 1) {
    throw new Error("provider security policy must use schemaVersion 1");
  }
  if (typeof policy.requireHttps !== "boolean") {
    throw new Error("policy.requireHttps must be boolean");
  }
  if (!Number.isSafeInteger(policy.maxTimeoutMs) || policy.maxTimeoutMs <= 0) {
    throw new Error("policy.maxTimeoutMs must be a positive integer");
  }
  if (
    !Array.isArray(policy.allowedAuthSchemes) ||
    policy.allowedAuthSchemes.length === 0 ||
    !policy.allowedAuthSchemes.every((scheme) => typeof scheme === "string" && scheme.length > 0)
  ) {
    throw new Error("policy.allowedAuthSchemes must be a non-empty string array");
  }
  const maxReviewAgeDays =
    Number.isSafeInteger(policy.maxReviewAgeDays) && policy.maxReviewAgeDays > 0
      ? policy.maxReviewAgeDays
      : 92;
  const prohibitedCredentialNames = Array.isArray(policy.prohibitedCredentialNames)
    ? policy.prohibitedCredentialNames
    : [];
  const prohibitedEvidenceKeys = new Set([
    ...DEFAULT_PROHIBITED_KEYS,
    ...(Array.isArray(policy.prohibitedEvidenceKeys) ? policy.prohibitedEvidenceKeys : []),
  ]);
  const allowedHosts = Array.isArray(policy.allowedHosts) ? new Set(policy.allowedHosts) : null;
  const requireMfa = policy.requireMfa === true;

  return {
    schemaVersion: 1,
    requireHttps: policy.requireHttps,
    maxTimeoutMs: policy.maxTimeoutMs,
    allowedAuthSchemes: new Set(policy.allowedAuthSchemes),
    maxReviewAgeDays,
    prohibitedCredentialNames: new Set(prohibitedCredentialNames),
    prohibitedEvidenceKeys,
    allowedHosts,
    requireMfa,
  };
}

export function auditProviderBaseline({
  policyText,
  inventoryText,
  today = new Date().toISOString().slice(0, 10),
}) {
  const checkedDate = parseDate(today, "today");
  const policy = parseProviderPolicy(policyText);
  const inventory = parseJson(inventoryText, "provider security inventory");
  if (!isObject(inventory) || !Array.isArray(inventory.providers)) {
    throw new Error("provider security inventory must contain a providers array");
  }

  const errors = [];
  const seenNames = new Set();

  scanForSecrets(
    inventory,
    "inventory",
    { secretPatterns: DEFAULT_SECRET_PATTERNS, prohibitedKeys: policy.prohibitedEvidenceKeys },
    errors,
  );

  for (let i = 0; i < inventory.providers.length; i += 1) {
    const provider = inventory.providers[i];
    const label = isObject(provider) && typeof provider.name === "string"
      ? `provider "${provider.name}"`
      : `providers[${i}]`;

    if (!isObject(provider)) {
      errors.push(`${label} must be an object`);
      continue;
    }
    if (typeof provider.name !== "string" || provider.name.length === 0) {
      errors.push(`${label} must declare a non-empty name`);
    } else if (seenNames.has(provider.name)) {
      errors.push(`${label} is duplicated`);
    } else {
      seenNames.add(provider.name);
    }

    if (typeof provider.endpoint !== "string" || provider.endpoint.length === 0) {
      errors.push(`${label} must declare a non-empty endpoint URL`);
    } else {
      let parsedUrl;
      try {
        parsedUrl = new URL(provider.endpoint);
      } catch {
        errors.push(`${label} has an invalid endpoint URL "${provider.endpoint}"`);
      }
      if (parsedUrl) {
        if (policy.requireHttps && parsedUrl.protocol !== "https:") {
          errors.push(`${label} endpoint must use HTTPS (got ${parsedUrl.protocol})`);
        }
        if (parsedUrl.username || parsedUrl.password) {
          errors.push(`${label} endpoint must not embed credentials in the URL`);
        }
        if (policy.allowedHosts && !policy.allowedHosts.has(parsedUrl.hostname)) {
          errors.push(`${label} endpoint host "${parsedUrl.hostname}" is not in allowedHosts`);
        }
      }
    }

    if (!Number.isSafeInteger(provider.timeoutMs) || provider.timeoutMs <= 0) {
      errors.push(`${label} must declare a positive integer timeoutMs`);
    } else if (provider.timeoutMs > policy.maxTimeoutMs) {
      errors.push(
        `${label} timeoutMs (${provider.timeoutMs}) exceeds policy ceiling (${policy.maxTimeoutMs})`,
      );
    }

    if (typeof provider.authScheme !== "string" || !policy.allowedAuthSchemes.has(provider.authScheme)) {
      errors.push(
        `${label} authScheme "${String(provider.authScheme)}" is not allowed by policy`,
      );
    }

    if (typeof provider.credentialName === "string") {
      if (policy.prohibitedCredentialNames.has(provider.credentialName)) {
        errors.push(`${label} references prohibited credential "${provider.credentialName}"`);
      }
    }

    if (policy.requireMfa && provider.mfaEnforced !== true) {
      errors.push(`${label} must have mfaEnforced: true`);
    }

    if (provider.reviewedAt !== undefined) {
      const reviewedDate = parseDate(provider.reviewedAt, `${label}.reviewedAt`);
      if (reviewedDate > checkedDate) {
        errors.push(`${label} reviewedAt cannot be in the future`);
      } else if (checkedDate - reviewedDate > policy.maxReviewAgeDays * DAY_MS) {
        errors.push(`${label} review is stale (> ${policy.maxReviewAgeDays} days)`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    providerCount: inventory.providers.length,
    errorCount: errors.length,
    errors,
  };
}

export async function auditProviderBaselineFiles({ policyPath, inventoryPath, today }) {
  const [policyText, inventoryText] = await Promise.all([
    readFile(policyPath, "utf8"),
    readFile(inventoryPath, "utf8"),
  ]);
  return auditProviderBaseline({ policyText, inventoryText, today });
}
