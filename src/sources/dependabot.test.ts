import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type Finding, Plan } from "../core/schemas.ts";
import { Value } from "typebox/value";
import { alert } from "../testing/dependabot.ts";
import { mergeFindings, readAlerts } from "./dependabot.ts";

function read(...alerts: unknown[]): Finding[] {
  const r = readAlerts(alerts);
  assert.ok(r.usable, JSON.stringify(r));
  return r.findings;
}
const mend = (over: Partial<Finding> = {}): Finding => ({
  id: "CVE-2026-1",
  severity: "medium",
  score: 5,
  url: "https://mend.test/1",
  description: "Mend's text",
  published: "2026-12-01",
  libraries: [{ file: "semver-7.8.5.tgz", sha1: "1".repeat(40), dependencyFiles: ["ui/package.json"] }],
  fix: { available: false, text: "", url: "" },
  ...over,
});

describe("reading alerts", () => {
  test("alerts of one ID are one finding, whatever their order", () => {
    const a = alert({ number: 1, version: "7.8.5", patched: "7.8.6", severity: "medium", score: 6.2 });
    const b = alert({ number: 2, version: "6.3.1", patched: "6.3.2" });
    const [f, ...rest] = read(a, b);
    assert.equal(rest.length, 0);
    assert.equal(f!.severity, "high");
    assert.equal(f!.score, 7.5);
    assert.deepEqual(f!.fix, { available: true, text: "semver 6.3.2, semver 7.8.6", url: "" });
    assert.deepEqual(f!.libraries.map((l) => l.file), ["semver 6.3.1", "semver 7.8.5"]);
    assert.deepEqual(f!.dependabot, { alerts: ["https://github.test/o/r/security/dependabot/1", "https://github.test/o/r/security/dependabot/2"], alone: true });
    assert.deepEqual(read(b, a), [f]);
  });

  test("the GHSA ID stands in for a missing CVE; a range is not a version", () => {
    const [f] = read(alert({ cve: null, version: "^7.0.0" }));
    assert.equal(f!.id, "GHSA-AAAA-BBBB-CCCC");
    assert.equal(f!.url, "https://github.com/advisories/GHSA-aaaa-bbbb-cccc");
    assert.deepEqual(f!.libraries.map((l) => l.file), ["semver"]);
  });

  test("no fix unless every alert of the ID has a patched version", () => {
    assert.equal(read(alert(), alert({ number: 2, version: "6.3.1", patched: null }))[0]!.fix.available, false);
  });

  test("S-4: an action under .github/ is manual, with the version named", () => {
    const [f] = read(alert({ pkg: "a/b", version: "= 5.2.0", patched: "6.0.0", manifest: ".github/workflows/x.yaml" }));
    assert.deepEqual(f!.fix, { available: false, text: "a/b 6.0.0", url: "", manual: true });
    assert.equal(f!.libraries[0]!.file, "a/b 5.2.0");
    assert.equal(read(alert({ patched: null, manifest: ".github/workflows/x.yaml" }))[0]!.fix.manual, undefined, "nothing to do by hand yet");
  });

  test("a malformed alert makes the scan unusable", () => {
    for (const [bad, why] of [
      [null, /no usable CVE or GHSA/],
      [alert({ cve: null, ghsa: "" }), /no usable CVE or GHSA/],
      [alert({ cve: "CVE-1 x" }), /no usable CVE or GHSA/],
      [alert({ severity: "urgent" }), /unknown severity/],
      [alert({ pkg: "" }), /names no package/],
    ] as const) {
      const r = readAlerts([alert(), bad]);
      assert.ok(!r.usable);
      assert.match(r.reason, why);
    }
  });

  test("findings fit plan.json's schema", () => {
    const findings = mergeFindings([mend()], read(alert(), alert({ number: 3, cve: "CVE-2026-9", manifest: ".github/workflows/x.yaml" })));
    assert.ok(Value.Check(Plan, { run: "1-1", mode: "full", scanSha: "a".repeat(40), tracker: "issues", fix: { ids: [], findings }, issueNumbers: {}, retryLabelSeen: [] }));
  });
});

describe("merging with Mend", () => {
  test("an ID both report: Mend's text, the highest severity, both fixes, each library once", () => {
    const [f, ...rest] = mergeFindings([mend({ fix: { available: true, text: "semver - 7.8.6", url: "https://fix.test" } })], read(alert(), alert({ number: 2, version: "6.3.1", patched: "6.3.2" })));
    assert.equal(rest.length, 0);
    assert.equal(f!.description, "Mend's text");
    assert.equal(f!.severity, "high");
    assert.equal(f!.fix.text, "semver - 7.8.6, semver 6.3.2, semver 7.8.6");
    assert.deepEqual(f!.libraries.map((l) => [l.file, l.dependencyFiles]), [
      ["semver-7.8.5.tgz", ["ui/package-lock.json", "ui/package.json"]],
      ["semver 6.3.1", ["ui/package-lock.json"]],
    ]);
    assert.equal(f!.dependabot?.alone, false);
  });

  test("the same library under Mend's and Dependabot's names", () => {
    for (const [file, pkg, version] of [
      ["github.com/gin-gonic/gin-v1.10.1", "github.com/gin-gonic/gin", "1.10.1"],
      ["guava-33.4.8-jre.jar", "com.google.guava:guava", "33.4.8-jre"],
      ["core-7.1.0.tgz", "@babel/core", "7.1.0"],
    ] as const) {
      const [f] = mergeFindings([mend({ libraries: [{ file, sha1: "", dependencyFiles: [] }] })], read(alert({ pkg, version })));
      assert.deepEqual(f!.libraries.map((l) => l.file), [file]);
    }
  });

  test("Dependabot's version makes an ID fixable that Mend has no fix for", () => {
    assert.equal(mergeFindings([mend()], read(alert()))[0]!.fix.available, true);
  });

  test("a part only a person may change keeps the whole ID from the agent", () => {
    const [f] = mergeFindings([mend({ fix: { available: true, text: "x", url: "" } })], read(alert({ manifest: ".github/workflows/x.yaml" })));
    assert.equal(f!.fix.available, false);
    assert.equal(f!.fix.manual, true);
  });

  test("the inputs are not changed, and IDs of one source pass through", () => {
    const m = mend();
    const copy = structuredClone(m);
    const out = mergeFindings([m, mend({ id: "CVE-2026-0" })], read(alert(), alert({ number: 2, cve: "CVE-2026-5" })));
    assert.deepEqual(m, copy);
    assert.deepEqual(out.map((f) => f.id), ["CVE-2026-0", "CVE-2026-1", "CVE-2026-5"]);
  });
});
