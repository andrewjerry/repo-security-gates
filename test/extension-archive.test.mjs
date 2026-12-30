import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  computeManifestPermissionsHash,
  deriveExtensionIdFromPublicKey,
  verifyExtensionArchive,
} from "../src/extension-archive.mjs";

const SYNTHETIC_PUB_KEY = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "der" },
  privateKeyEncoding: { type: "pkcs8", format: "der" },
}).publicKey.toString("base64");
const SYNTHETIC_EXT_ID = deriveExtensionIdFromPublicKey(SYNTHETIC_PUB_KEY);

function baseManifest(overrides = {}) {
  return {
    manifest_version: 3,
    name: "Example Guard",
    version: "0.1.0",
    minimum_chrome_version: "130",
    key: SYNTHETIC_PUB_KEY,
    permissions: ["storage", "activeTab"],
    host_permissions: ["https://api.example.com/*"],
    content_security_policy: {
      extension_pages: "script-src 'self'; object-src 'self'",
    },
    web_accessible_resources: [
      {
        resources: ["icons/icon.svg"],
        matches: ["https://app.example.com/*"],
        use_dynamic_url: true,
      },
    ],
    ...overrides,
  };
}

function createExtDir(base, name, manifestOverrides = {}, extraFiles = {}) {
  const dir = join(base, name);
  mkdirSync(join(dir, "icons"), { recursive: true });
  writeFileSync(join(dir, "manifest.json"), JSON.stringify(baseManifest(manifestOverrides)));
  writeFileSync(join(dir, "background.js"), "console.log('ready');");
  writeFileSync(join(dir, "popup.html"), "<!doctype html><html><body>ok</body></html>");
  writeFileSync(join(dir, "icons/icon.svg"), "<svg></svg>");
  for (const [rel, content] of Object.entries(extraFiles)) {
    const target = join(dir, rel);
    mkdirSync(join(target, ".."), { recursive: true });
    writeFileSync(target, content);
  }
  return dir;
}

test("passes on valid MV3 extension directory and zip archive", () => {
  const work = mkdtempSync(join(tmpdir(), "rsg-ext-ok-"));
  try {
    const dir = createExtDir(work, "ext");
    const dirResult = verifyExtensionArchive(dir, {
      expectedId: SYNTHETIC_EXT_ID,
      allowedPermissions: ["storage", "activeTab"],
      allowedHostPermissions: ["https://api.example.com/*"],
      minChromeVersion: "130",
    });
    assert.equal(dirResult.ok, true);
    assert.equal(dirResult.extensionId, SYNTHETIC_EXT_ID);
    assert.equal(dirResult.type, "directory");

    const zipPath = join(work, "ext.zip");
    execFileSync("zip", ["-rq", zipPath, "."], { cwd: dir });
    const zipResult = verifyExtensionArchive(zipPath, {
      expectedId: SYNTHETIC_EXT_ID,
      minChromeVersion: "130",
    });
    assert.equal(zipResult.ok, true);
    assert.equal(zipResult.type, "zip");
    assert.equal(zipResult.contentFingerprint, dirResult.contentFingerprint);
    assert.equal(zipResult.permissionsHash, computeManifestPermissionsHash(baseManifest()));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("catches unsafe-eval, <all_urls>, remote script, .env, and sourcemap in archive", () => {
  const work = mkdtempSync(join(tmpdir(), "rsg-ext-bad-"));
  try {
    const syntheticKey = ["sk", "live", "abcdef0123456789"].join("_");
    const dir = createExtDir(
      work,
      "bad",
      {
        host_permissions: ["<all_urls>"],
        content_security_policy: {
          extension_pages: "script-src 'self' 'unsafe-eval'; object-src 'self'",
        },
        web_accessible_resources: [
          {
            resources: ["icons/*"],
            matches: ["https://app.example.com/*"],
            use_dynamic_url: false,
          },
        ],
      },
      {
        ".env": "TOKEN=placeholder",
        "background.js.map": "{}",
        "popup.html": '<script src="https://cdn.example.com/app.js"></script>',
        "background.js": `const x = "${syntheticKey}";`,
      },
    );
    const result = verifyExtensionArchive(dir, { expectedId: SYNTHETIC_EXT_ID });
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => /Overly broad host_permissions/u.test(e)));
    assert.ok(result.errors.some((e) => /unsafe-eval/u.test(e)));
    assert.ok(result.errors.some((e) => /Disallowed dotfile/u.test(e)));
    assert.ok(result.errors.some((e) => /Source map/u.test(e)));
    assert.ok(result.errors.some((e) => /Remote-hosted script/u.test(e)));
    assert.ok(result.errors.some((e) => /secret API key prefix/u.test(e)));
    assert.ok(result.errors.some((e) => /use_dynamic_url/u.test(e)));
    assert.ok(result.errors.some((e) => /wildcard/u.test(e)));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("rejects manifest_version 2 and mismatched extension ID", () => {
  const work = mkdtempSync(join(tmpdir(), "rsg-ext-mv2-"));
  try {
    const dir = createExtDir(work, "mv2", { manifest_version: 2 });
    const result = verifyExtensionArchive(dir, { expectedId: "a".repeat(32) });
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => /manifest_version must be 3/u.test(e)));
    assert.ok(result.errors.some((e) => /does not match expected/u.test(e)));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
