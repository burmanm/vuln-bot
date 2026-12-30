import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { LIBRARY_PATH, securitySeverity, toSarif } from "./sarif.ts";
import type { Finding, ImageInfo } from "./schemas.ts";

const ALERT = { prBase: "https://github.test/o/r/pull/" };
function finding(over: Partial<Finding> = {}): Finding {
  return { id: "CVE-1", severity: "high", score: 7.5, url: "", description: "desc", published: "", libraries: [{ file: "guava-33.jar", sha1: "", dependencyFiles: ["a/build.gradle"] }], fix: { available: true, text: "guava 34", url: "" }, ...over };
}
const image: ImageInfo = { ref: "localhost:5000/a/b:1.0", repository: "localhost:5000/a/b", tag: "1.0", digest: "sha256:1", vulnerabilities: [] };
const sarif = (...f: Finding[]) => toSarif(f.map((x) => ({ finding: x, status: { kind: "fixable" as const } })), ALERT).runs[0]!;

describe("toSarif", () => {
  test("T-3: rule, path and fingerprint depend on the ID alone", () => {
    const identity = (f: Finding) => {
      const r = sarif(f).results[0]!;
      return [r.ruleId, r.locations[0]!.physicalLocation.artifactLocation.uri, r.partialFingerprints.primaryLocationLineHash];
    };
    const a = identity(finding());
    assert.equal(a[1], LIBRARY_PATH);
    assert.match(a[2]!, /^[0-9a-f]{16}:1$/);
    const changed = finding({ severity: "critical", score: 9.8, description: "other", libraries: [{ file: "x.jar", sha1: "", dependencyFiles: ["b/build.gradle"] }], fix: { available: false, text: "", url: "" } });
    assert.deepEqual(identity(changed), a);
    assert.notEqual(identity(finding({ id: "CVE-2" }))[2], a[2]);
  });

  test("one rule and one result per ID, in ID order; no findings is a valid empty run", () => {
    const run = sarif(finding({ id: "CVE-2" }), finding({ id: "cve-1" }));
    assert.deepEqual(run.tool.driver.rules.map((r) => r.id), ["CVE-1", "CVE-2"]);
    assert.deepEqual(run.results.map((r) => run.tool.driver.rules[r.ruleIndex]!.id), run.results.map((r) => r.ruleId));
    assert.equal(run.automationDetails.id, "vuln-bot/");
    assert.deepEqual(sarif().results, []);
  });

  test("an image's path is a relative URI even with a registry port", () => {
    const uri = sarif(finding({ id: "IMAGE:B:1.0", image })).results[0]!.locations[0]!.physicalLocation.artifactLocation.uri;
    assert.equal(uri, "localhost%3A5000/a/b");
    assert.equal(new URL(uri, "file:///repo/").protocol, "file:");
  });

  test("plain texts: one line, no SARIF links, within GitHub's 1024 characters, never empty", () => {
    const run = sarif(finding({ description: `a\n[x](https://evil.test)\u202e${"y".repeat(5000)}`, libraries: [{ file: "[l](1)\n.jar", sha1: "", dependencyFiles: [] }] }), finding({ id: "CVE-2", description: " " }));
    for (const r of run.tool.driver.rules) {
      for (const t of [r.shortDescription.text, r.fullDescription.text, r.help.text]) {
        assert.ok(t.length > 0 && t.length <= 1024);
        assert.doesNotMatch(t, /[\n[\]\u202e]/);
      }
    }
    for (const r of run.results) assert.doesNotMatch(r.message.text, /[\n[\]]/);
  });

  test("the score stays in the range GitHub gives the severity", () => {
    assert.deepEqual(
      [["critical", 9.8], ["critical", 9], ["critical", 0], ["high", 7.5], ["high", 9.8], ["medium", Number.NaN], ["low", 0]].map(([s, n]) => securitySeverity(s as Finding["severity"], n as number)),
      ["9.8", "9.1", "9.1", "7.5", "8.9", "4.0", "0.1"],
    );
  });
});
