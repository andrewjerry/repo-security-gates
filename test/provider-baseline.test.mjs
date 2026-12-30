import assert from "node:assert/strict";
import test from "node:test";

import { auditProviderBaseline } from "../src/provider-baseline.mjs";

const policyText = JSON.stringify({
  schemaVersion: 1,
  requireHttps: true,
  maxTimeoutMs: 10000,
  allowedAuthSchemes: ["bearer-env", "oidc"],
  allowedHosts: ["api.example.com", "auth.example.com"],
  prohibitedCredentialNames: ["GLOBAL_API_KEY"],
  requireMfa: true,
  maxReviewAgeDays: 92,
});

test("accepts compliant provider security inventory", () => {
  const inventoryText = JSON.stringify({
    providers: [
      {
        name: "billing",
        endpoint: "https://api.example.com/v1",
        timeoutMs: 5000,
        authScheme: "oidc",
        credentialName: "BILLING_OIDC_ROLE",
        mfaEnforced: true,
        reviewedAt: "2026-12-01",
      },
    ],
  });
  const result = auditProviderBaseline({ policyText, inventoryText, today: "2026-12-15" });
  assert.equal(result.ok, true);
  assert.equal(result.providerCount, 1);
  assert.deepEqual(result.errors, []);
});

test("rejects insecure http:// provider endpoint", () => {
  const inventoryText = JSON.stringify({
    providers: [
      {
        name: "insecure-api",
        endpoint: "http://api.example.com/v1",
        timeoutMs: 5000,
        authScheme: "oidc",
        mfaEnforced: true,
        reviewedAt: "2026-12-01",
      },
    ],
  });
  const result = auditProviderBaseline({ policyText, inventoryText, today: "2026-12-15" });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => /endpoint must use HTTPS/u.test(e)));
});

test("rejects timeout ceiling breach, disallowed auth scheme, unapproved host, and missing MFA", () => {
  const inventoryText = JSON.stringify({
    providers: [
      {
        name: "drifted",
        endpoint: "https://unapproved.example.org/v1",
        timeoutMs: 30000,
        authScheme: "basic-static",
        credentialName: "GLOBAL_API_KEY",
        mfaEnforced: false,
        reviewedAt: "2026-08-01",
      },
    ],
  });
  const result = auditProviderBaseline({ policyText, inventoryText, today: "2026-12-15" });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => /allowedHosts/u.test(e)));
  assert.ok(result.errors.some((e) => /timeoutMs/u.test(e)));
  assert.ok(result.errors.some((e) => /authScheme/u.test(e)));
  assert.ok(result.errors.some((e) => /prohibited credential/u.test(e)));
  assert.ok(result.errors.some((e) => /mfaEnforced/u.test(e)));
  assert.ok(result.errors.some((e) => /review is stale/u.test(e)));
});

test("rejects plaintext secret literals and prohibited secret-bearing keys", () => {
  const syntheticSk = ["sk", "live", "1234567890abcdef"].join("_");
  const syntheticBearer = ["Bearer", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"].join(" ");
  const inventoryText = JSON.stringify({
    providers: [
      {
        name: "leaky",
        endpoint: "https://api.example.com/v1",
        timeoutMs: 5000,
        authScheme: "oidc",
        mfaEnforced: true,
        note: `do not store ${syntheticSk} or ${syntheticBearer}`,
        apiKey: "placeholder-not-allowed",
      },
    ],
  });
  const result = auditProviderBaseline({ policyText, inventoryText, today: "2026-12-15" });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => /plaintext secret key prefix/u.test(e)));
  assert.ok(result.errors.some((e) => /plaintext bearer token/u.test(e)));
  assert.ok(result.errors.some((e) => /prohibited secret-bearing key/u.test(e)));
});
