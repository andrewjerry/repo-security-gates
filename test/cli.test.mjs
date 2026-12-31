import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const CLI = resolve(import.meta.dirname, "../src/cli.mjs");

test("CLI github-governance dogfoods this repository's own workflows", () => {
  const stdout = execFileSync(
    process.execPath,
    [
      CLI,
      "github-governance",
      "--workflows-dir",
      ".github/workflows",
      "--config",
      ".github/governance-exceptions.json",
    ],
    {
      cwd: resolve(import.meta.dirname, ".."),
      encoding: "utf8",
    },
  );
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.gate, "github-governance");
  assert.equal(parsed.ok, true);
  assert.ok(parsed.workflowCount >= 2);
  assert.deepEqual(parsed.errors, []);
});

test("CLI prints usage on --help", () => {
  const stdout = execFileSync(process.execPath, [CLI, "--help"], { encoding: "utf8" });
  assert.match(stdout, /github-governance/u);
  assert.match(stdout, /dependency-floors/u);
  assert.match(stdout, /provider-baseline/u);
  assert.match(stdout, /extension-archive/u);
});

test("CLI runs when invoked through a symlinked bin path", () => {
  const root = mkdtempSync(join(tmpdir(), "rsg-cli-link-"));
  const linkPath = join(root, "repo-security-gates");
  try {
    symlinkSync(CLI, linkPath);
    const stdout = execFileSync(process.execPath, [linkPath, "--help"], { encoding: "utf8" });
    assert.match(stdout, /Usage: repo-security-gates/u);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
