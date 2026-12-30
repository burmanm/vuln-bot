import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { assertInertWithTables, assertNoCommandLines, ATTACKS, liveRefs, REFERENCE_ATTACKS } from "./markdown-testing.ts";
import { decodeIssueMarker, decodePrMarker, issueTitle } from "./markers.ts";
import { alertHelp, issueBody, jobSummary, prBody, stateComment, statusBlock, updatedIssueBody } from "./render.ts";
import type { Finding, FixResultEntry, IssueMarker, PrMarker } from "./schemas.ts";

const MARKER: IssueMarker = { v: 1, id: "CVE-1" };
const PR_MARKER: PrMarker = { v: 1, ids: ["CVE-1", "CVE-2"], scanSha: "c".repeat(40), run: "5-1" };
const ALERT = { prBase: "https://github.test/o/r/pull/" };
/** The one live link of a PR body with alerts; its sink takes out exactly this text. */
const ALERT_URL = "https://github.test/o/r/security/code-scanning/4";
const RUN_URL = "https://github.test/o/r/actions/runs/5";

function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: "CVE-1",
    severity: "high",
    score: 7.5,
    url: "https://mend.test/CVE-1",
    description: "desc",
    published: "2026-10-09",
    libraries: [{ file: "guava-33.4.8-jre.jar", sha1: "1".repeat(40), dependencyFiles: ["server/build.gradle"] }],
    fix: { available: true, text: "com.google.guava:guava:33.7.2", url: "https://fix.test" },
    ...over,
  };
}
const result = (over: Partial<FixResultEntry> = {}): FixResultEntry => ({ id: "CVE-1", status: "fixed", from: "33.4.8-jre", to: "33.7.2-jre", files: ["gradle.properties"], note: "Bumped guava.", ...over });

/** Every place where text from Mend or the agent reaches a body vuln-bot posts. */
const SINKS: Record<string, { render: (s: string) => string; marker: "issue" | "pr" | "none" }> = {
  "issue body, description": { render: (s) => issueBody(finding({ description: s }), MARKER, { kind: "fixable" }), marker: "issue" },
  "issue body, library file": { render: (s) => issueBody(finding({ libraries: [{ file: s, sha1: "", dependencyFiles: [] }] }), MARKER, { kind: "no-fix" }), marker: "issue" },
  "issue body, Mend url": { render: (s) => issueBody(finding({ url: s }), MARKER, { kind: "fixable" }), marker: "issue" },
  "issue body, fix text and url": { render: (s) => issueBody(finding({ fix: { available: true, text: s, url: s } }), MARKER, { kind: "fixable" }), marker: "issue" },
  "issue body, Dependabot alert links": { render: (s) => issueBody(finding({ url: s, dependabot: { alerts: [s, s], alone: true } }), MARKER, { kind: "fixable" }), marker: "issue" },
  "issue body, id": { render: (s) => issueBody(finding({ id: s }), MARKER, { kind: "fixable" }), marker: "issue" },
  "updated issue body": { render: (s) => updatedIssueBody("Kept.\n", finding({ description: s, fix: { available: true, text: s, url: "" } }), MARKER, { kind: "fixable" }), marker: "issue" },
  "attempt comment, note": { render: (s) => stateComment({ kind: "attempt", outcome: "not-fixed", note: s }, undefined), marker: "none" },
  "PR body, note": { render: (s) => prBody([result({ note: s })], [finding()], { "CVE-1": 12 }, PR_MARKER), marker: "pr" },
  "PR body, note of a not-fixed ID": { render: (s) => prBody([result(), result({ id: "CVE-2", status: "not-fixed", note: s })], [finding()], { "CVE-1": 12, "CVE-2": 13 }, PR_MARKER), marker: "pr" },
  "PR body, from and to": { render: (s) => prBody([result({ from: s, to: s })], [finding()], { "CVE-1": 12 }, PR_MARKER), marker: "pr" },
  "PR body, library": { render: (s) => prBody([result()], [finding({ libraries: [{ file: s, sha1: "", dependencyFiles: [] }] })], { "CVE-1": 12 }, PR_MARKER), marker: "pr" },
  "alert help, description, library and fix": { render: (s) => alertHelp(finding({ description: s, url: s, libraries: [{ file: s, sha1: "", dependencyFiles: [] }], fix: { available: true, text: s, url: s } }), { kind: "fixable" }, ALERT), marker: "none" },
  "alert help, the agent's note": { render: (s) => alertHelp(finding(), { kind: "attempt", outcome: "not-fixed", retrying: false, note: s }, ALERT), marker: "none" },
  "PR body with alerts, note": { render: (s) => prBody([result({ note: s })], [finding()], {}, PR_MARKER, { "CVE-1": ALERT_URL }).replace(`[alert](${ALERT_URL})`, "alert"), marker: "pr" },
  "job summary, cells": { render: (s) => jobSummary({ title: "t", rows: [{ id: s, severity: s, action: s, outcome: s, reason: s }] }), marker: "none" },
  "job summary, message": { render: (s) => jobSummary({ title: "t", message: s, rows: [] }), marker: "none" },
};

function markerOf(body: string, kind: "issue" | "pr" | "none"): unknown {
  return kind === "issue" ? decodeIssueMarker(body) : kind === "pr" ? decodePrMarker(body) : undefined;
}

describe("text from Mend or the agent is inert wherever it is posted (H-51)", () => {
  for (const [sink, { render, marker }] of Object.entries(SINKS)) {
    test(sink, async (t) => {
      const plain = render("plain");
      const expectedMarker = markerOf(plain, marker);
      const expectedRefs = liveRefs(plain);
      for (const [name, attack] of Object.entries({ ...ATTACKS, ...REFERENCE_ATTACKS })) {
        await t.test(name, () => {
          const body = render(attack);
          assertInertWithTables(body);
          assertNoCommandLines(body);
          assert.deepEqual(markerOf(body, marker), expectedMarker, "the bot's own marker, and only that");
          assert.equal(body.split("\n").filter((l) => /^\s*<!--\s*vuln-bot:(?:issue|pr)/.test(l)).length, marker === "none" ? 0 : 1, "no forged marker line");
          assert.deepEqual(liveRefs(body), expectedRefs, "no issue reference or closing keyword from the text");
        });
      }
    });
  }
});

describe("the PR body", () => {
  test("Fixes lines only for fixed IDs with an issue, the table, the marker last", () => {
    const body = prBody(
      [result(), result({ id: "CVE-2", status: "not-fixed", from: "", to: "", note: "No release fixes it." }), result({ id: "CVE-3" })],
      [finding(), finding({ id: "CVE-2" }), finding({ id: "CVE-3", severity: "critical" })],
      { "CVE-1": 12, "CVE-2": 13 },
      PR_MARKER,
    );
    const lines = body.split("\n");
    assert.deepEqual(lines.filter((l) => l.startsWith("Fixes ")), ["Fixes #12"]);
    assert.ok(lines.includes("| CVE-1 | high | guava-33.4.8-jre.jar | 33.4.8-jre | 33.7.2-jre | #12 |"));
    assert.ok(lines.includes("| CVE-3 | critical | guava-33.4.8-jre.jar | 33.4.8-jre | 33.7.2-jre |  |"));
    assert.ok(!lines.some((l) => l.startsWith("| CVE-2 ")), "only fixed IDs in the table");
    assert.ok(lines.some((l) => l.startsWith("- CVE-2 (not-fixed): No release fixes it.")));
    assert.deepEqual(decodePrMarker(body), PR_MARKER);
  });

  test("a | in a table cell cannot split the cell", () => {
    const body = prBody([result({ from: "a|b", to: "`c|d`" })], [finding()], { "CVE-1": 12 }, PR_MARKER);
    const row = body.split("\n").find((l) => l.startsWith("| CVE-1 "))!;
    assert.equal(row.split("|").length, 8, row);
    assert.match(row, /a&#124;b/);
  });

  test("bob's #7 does not link or close an issue", () => {
    const body = prBody([result({ note: "Also fixes #7 and closes GH-8." })], [finding()], { "CVE-1": 12 }, PR_MARKER);
    assert.deepEqual(liveRefs(body), ["#12", "#12"]);
  });
});

describe("issues", () => {
  test("the title format", () => {
    assert.equal(issueTitle(finding()), "[vuln-bot] CVE-1 (high) in guava-33.4.8-jre.jar");
  });

  test("the body: description, status block with libraries and fix, the marker last", () => {
    const body = issueBody(finding(), MARKER, { kind: "fixable" });
    assert.match(body, /<!-- vuln-bot:status -->\n### Status/);
    assert.match(body, /\| Library \|\n\| --- \|\n\| guava-33\.4\.8-jre\.jar \|/);
    // Mend's dependency files change between scans of one commit, so they stay out of the issue.
    assert.doesNotMatch(body, /server\/build\.gradle/);
    assert.match(body, /\*\*Fix:\*\* `com\.google\.guava:guava:33\.7\.2`/);
    assert.deepEqual(decodeIssueMarker(body), MARKER);
  });

  test("who reports it: Mend, Dependabot or both", () => {
    const alert = "https://github.test/o/r/security/dependabot/1";
    const alone = issueBody(finding({ url: "https://github.com/advisories/GHSA-1", dependabot: { alerts: [alert], alone: true } }), MARKER, { kind: "fixable" });
    assert.match(alone, /^Dependabot reports \*\*/);
    assert.match(alone, /\*\*Advisory:\*\* .*\n- \*\*Dependabot:\*\* `https/);
    assert.doesNotMatch(alone, /Mend/);
    const both = issueBody(finding({ dependabot: { alerts: Array.from({ length: 7 }, () => alert), alone: false } }), MARKER, { kind: "fixable" });
    assert.match(both, /^Mend and Dependabot report \*\*/);
    assert.match(both, /\*\*Mend:\*\*[\s\S]*\*\*Dependabot:\*\*.* and 2 more/);
    assert.match(prBody([result()], [finding({ dependabot: { alerts: [], alone: true } })], {}, PR_MARKER), /vulnerabilities that Dependabot reports/);
  });

  test("each status", () => {
    const f = finding();
    assert.match(statusBlock(f, { kind: "no-fix" }), /No fix is available yet/);
    assert.match(statusBlock(f, { kind: "pr-open", pr: 41 }), /PR #41 is open/);
    assert.match(statusBlock(f, { kind: "attempt", outcome: "declined", pr: 41, retrying: false }), /Last attempt \(PR #41\): declined.*vuln-bot\/retry-update/);
    assert.match(statusBlock(f, { kind: "attempt", outcome: "not-fixed", retrying: true }), /will try again/);
  });

  test("comments link the run only when it is an https URL", () => {
    assert.match(stateComment({ kind: "opened", sha: "a".repeat(40) }, RUN_URL), /\(\[run\]\(https:\/\/github\.test\/o\/r\/actions\/runs\/5\)\)/);
    assert.doesNotMatch(stateComment({ kind: "opened", sha: "a".repeat(40) }, "javascript:x"), /\]\(/);
    assert.match(stateComment({ kind: "closed-below-threshold", severity: "medium" }, undefined), /`medium`/);
  });
});

test("the job summary is a table, with PR lists", () => {
  const s = jobSummary({ title: "vuln-bot plan", rows: [{ id: "CVE-1", severity: "high", issue: 3, action: "open-issue", outcome: "done", reason: "new" }], conflicting: [41], obsolete: [42] });
  assert.match(s, /^\| ID \| Severity \| Issue \| Action \| Outcome \| Reason \|$/m);
  assert.match(s, /^\| CVE-1 \| high \| #3 \| open-issue \| done \| new \|$/m);
  assert.match(s, /conflict with the default branch.*: #41/);
  assert.match(s, /no longer reported.*: #42/);
});

test("alert text: PRs as links, the retry run instead of the label, no issue references (T-1, T-8)", () => {
  const open = alertHelp(finding(), { kind: "pr-open", pr: 9 }, ALERT);
  assert.match(open, /\[PR 9\]\(https:\/\/github\.test\/o\/r\/pull\/9\) is open/);
  const blocked = alertHelp(finding(), { kind: "attempt", outcome: "declined", pr: 9, retrying: false }, ALERT);
  assert.match(blocked, /`ids` and `retry` on/);
  assert.doesNotMatch(blocked, /retry-update|#9/);
  assert.match(alertHelp(finding(), { kind: "dismissed" }, ALERT), /Reopen the alert/);
});

test("a PR body with alerts links them and closes nothing", () => {
  const body = prBody([result()], [finding()], { "CVE-1": 12 }, PR_MARKER, { "CVE-1": "https://github.test/o/r/security/code-scanning/4" });
  assert.match(body, /\| Alert \|/);
  assert.match(body, /\[alert\]\(https:\/\/github\.test\/o\/r\/security\/code-scanning\/4\)/);
  assert.doesNotMatch(body, /Fixes|#12/);
  assert.match(jobSummary({ title: "t", tracker: "alerts", rows: [{ id: "CVE-1", severity: "high", issue: 4, action: "alert", outcome: "uploaded", reason: "" }] }), /\| Alert \|[\s\S]*\| high \| 4 \|/);
});
