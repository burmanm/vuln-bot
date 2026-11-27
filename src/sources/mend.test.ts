import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";
import type { Finding, UsableScan } from "../core/schemas.ts";
import { readMend, relativeTo } from "./mend.ts";

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "fixtures");
const SIDE_CAR = "/home/runner/work/cassandra-sidecar/cassandra-sidecar";
const SHA = "a".repeat(40);

function usable(path: string, root: string): UsableScan {
  const scan = readMend(path, root, SHA);
  assert.ok(scan.usable, scan.usable ? "" : scan.reason);
  return scan;
}
const byId = (scan: UsableScan, id: string): Finding => {
  const f = scan.findings.find((x) => x.id === id);
  assert.ok(f, `finding ${id}`);
  return f;
};

describe("the sample report (mend-small.json)", () => {
  const scan = usable(join(FIXTURES, "mend-small.json"), SIDE_CAR);

  test("one finding per ID, sorted, with the tree count and digest", () => {
    assert.deepEqual(scan.findings.map((f) => f.id), ["CVE-2026-102554", "CVE-2026-110257", "CVE-2026-110879", "CVE-2026-97873"]);
    assert.equal(scan.trees, 3);
    assert.equal(scan.sha, SHA);
    assert.equal(scan.reportDigest, createHash("sha256").update(readFileSync(join(FIXTURES, "mend-small.json"))).digest("hex"));
  });

  test("an ID merged across trees: one library, every dependency file, relative to the checkout", () => {
    const guava = byId(scan, "CVE-2026-102554");
    assert.equal(guava.severity, "high");
    assert.equal(guava.score, 7.5);
    assert.deepEqual(guava.libraries, [{ file: "guava-33.4.8-jre.jar", sha1: guava.libraries[0]!.sha1, dependencyFiles: ["client/build.gradle", "server/build.gradle"] }]);
    assert.deepEqual(guava.fix, {
      available: true,
      text: "com.google.guava:guava:33.7.2, https://github.com/google/guava.git - v33.7.2",
      url: "https://github.com/google/guava/commit/b931fe9d6d5cf00bc55714ad3308d086f71850fe",
    });
  });

  test("jackson's mixed fix text is kept whole, sorted", () => {
    const jackson = byId(scan, "CVE-2026-110879");
    assert.equal(jackson.severity, "critical");
    const tokens = jackson.fix.text.split(", ");
    assert.equal(tokens.length, 10);
    assert.deepEqual(tokens, [...tokens].sort());
    assert.ok(tokens.includes("com.fasterxml.jackson.core:jackson-databind:2.22.4"));
    assert.ok(tokens.includes("tools.jackson.core:jackson-databind:3.2.4"));
  });

  test("an empty topFix means no fix; medium severities are kept for the planner to filter", () => {
    const bcprov = byId(scan, "CVE-2026-97873");
    assert.equal(bcprov.severity, "medium");
    assert.deepEqual(bcprov.fix, { available: false, text: "", url: "" });
    assert.equal(byId(scan, "CVE-2026-110257").severity, "medium");
    assert.equal(byId(scan, "CVE-2026-110257").fix.available, true);
  });
});

describe("the synthetic report (mend-synthetic.json)", () => {
  const scan = usable(join(FIXTURES, "mend-synthetic.json"), "/work/repo");

  test("IDs are canonical (upper case)", () => {
    assert.deepEqual(scan.findings.map((f) => f.id), ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]);
  });

  test("an empty fix and a REPLACE_PACKAGE fix are not available", () => {
    assert.equal(byId(scan, "CVE-2099-0001").fix.available, false);
    assert.deepEqual(byId(scan, "CVE-2099-0002").fix, { available: false, text: "", url: "" });
  });

  test("the highest severity and score win; vulnerabilityScoring is not read", () => {
    const f = byId(scan, "CVE-2099-0003");
    assert.equal(f.severity, "high");
    assert.equal(f.score, 7.1);
    assert.equal(f.description, "Higher entry.");
  });

  test("the same versions in a different order give the same fix text; the url follows the sorted order", () => {
    const f = byId(scan, "CVE-2099-0003");
    assert.equal(f.fix.text, "org.example:lib:1.5, org.example:lib:2.0");
    assert.equal(f.fix.url, "https://example.test/fix-a");
  });

  test("libraries deduplicated by file and sha1; paths outside the checkout kept as they are", () => {
    const f = byId(scan, "CVE-2099-0003");
    assert.deepEqual(
      f.libraries.map((l) => [l.file, l.dependencyFiles]),
      [
        ["lib-1.0.jar", ["app/build.gradle", "other/build.gradle"]],
        ["lib-1.1.jar", ["/elsewhere/build.gradle"]],
      ],
    );
  });

  test("the fix text does not depend on the order of nodes", () => {
    const data = JSON.parse(readFileSync(join(FIXTURES, "mend-synthetic.json"), "utf8")) as unknown[];
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-mend-"));
    const reversed = join(dir, "reversed.json");
    writeFileSync(reversed, JSON.stringify([...data].reverse()));
    assert.deepEqual(usable(reversed, "/work/repo").findings, scan.findings);
  });
});

describe("unusable reports", () => {
  test("missing, empty, not JSON, not a list", () => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-mend-"));
    const object = join(dir, "object.json");
    writeFileSync(object, "{}");
    for (const [path, reason] of [
      [join(dir, "missing.json"), /cannot be read: ENOENT/],
      [join(FIXTURES, "mend-empty.json"), /non-empty list/],
      [join(FIXTURES, "mend-not-json.txt"), /does not parse/],
      [object, /non-empty list/],
    ] as const) {
      const scan = readMend(path, "/", SHA);
      assert.equal(scan.usable, false, path);
      assert.match(scan.usable ? "" : scan.reason, reason);
    }
  });

  test("a malformed vulnerability entry makes the whole report unusable", () => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-mend-"));
    for (const [name, data, reason] of [
      ["no-name", [{ name: "x", vulnerabilities: [{ severity: "high" }] }], /no name/],
      ["severity", [{ name: "x", vulnerabilities: [{ name: "CVE-1", severity: "urgent" }] }], /unknown severity/],
      ["children", [{ name: "x", children: {} }], /not a list/],
      ["node", [42], /not an object/],
    ] as const) {
      const path = join(dir, `${name}.json`);
      writeFileSync(path, JSON.stringify(data));
      const scan = readMend(path, "/", SHA);
      assert.match(scan.usable ? "" : scan.reason, reason, name);
    }
  });
});

test("relativeTo cuts the checkout root and its slash only", () => {
  assert.equal(relativeTo("/w/repo/a/build.gradle", "/w/repo"), "a/build.gradle");
  assert.equal(relativeTo("/w/repo/a/build.gradle", "/w/repo/"), "a/build.gradle");
  assert.equal(relativeTo("/w/repository/build.gradle", "/w/repo"), "/w/repository/build.gradle");
});
