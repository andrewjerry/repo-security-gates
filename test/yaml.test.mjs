import assert from "node:assert/strict";
import test from "node:test";

import { parseYaml } from "../src/yaml.mjs";

test("parses nested mappings, sequences, flow collections, booleans, and comments", () => {
  const doc = parseYaml(`
name: CI
on:
  push:
    branches: [main] # trailing comment
permissions: { contents: read }
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Run
        run: |
          echo "hello"
          echo "world"
`);
  assert.equal(doc.name, "CI");
  assert.deepEqual(doc.on.push.branches, ["main"]);
  assert.deepEqual(doc.permissions, Object.assign(Object.create(null), { contents: "read" }));
  assert.equal(doc.jobs.verify.steps.length, 2);
  assert.equal(
    doc.jobs.verify.steps[0].uses,
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
  );
  assert.equal(doc.jobs.verify.steps[1].run, 'echo "hello"\necho "world"\n');
});

test("rejects duplicate mapping keys", () => {
  assert.throws(
    () =>
      parseYaml(`
overrides:
  foo: "1.0.0"
overrides:
  foo: "2.0.0"
`),
    /Duplicate YAML mapping key: overrides/u,
  );
});

test("rejects duplicate flow mapping keys", () => {
  assert.throws(
    () => parseYaml(`permissions: { contents: read, contents: write }`),
    /Duplicate YAML mapping key: contents/u,
  );
});

test("rejects tab indentation and malformed flow collections", () => {
  assert.throws(() => parseYaml("a:\n\tb: 1\n"), /tab indentation/u);
  assert.throws(() => parseYaml("overrides: ["), /Unterminated YAML flow sequence/u);
});

test("preserves quoted strings containing colons and hashes", () => {
  const doc = parseYaml(`
url: "https://example.com/a#b"
expr: 'github.actor == ''dependabot[bot]'''
`);
  assert.equal(doc.url, "https://example.com/a#b");
  assert.equal(doc.expr, "github.actor == 'dependabot[bot]'");
});

test("rejects trailing content after document end marker", () => {
  const single = parseYaml("permissions:\n  contents: read\n...\n# trailing comment\n\n");
  assert.deepEqual(
    single.permissions,
    Object.assign(Object.create(null), { contents: "read" }),
  );

  assert.throws(
    () => parseYaml("permissions:\n  contents: read\n...\n---\npermissions: write-all\n"),
    /Multi-document YAML is not supported/u,
  );
  assert.throws(
    () => parseYaml("permissions:\n  contents: read\n...\nextra: true\n"),
    /Multi-document YAML is not supported/u,
  );
});
