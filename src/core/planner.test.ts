import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { decodeIssueMarker, encodeIssueMarker, fixTextKey, issueTitle } from "./markers.ts";
import { type Action, type BotIssue, type BotPr, plan, type PlanConfig, type PlanResult } from "./planner.ts";
import { issueBody, type IssueStatus, RETRY_LABEL } from "./render.ts";
import type { Finding, IssueMarker, LastAttempt, Severity, UsableScan } from "./schemas.ts";

const SHA = "d".repeat(40);
const RUN = { id: "777-1", url: "https://github.test/o/r/actions/runs/777", at: "2026-11-27T02:23:00.000Z" };
const FULL: PlanConfig = { severity: "high", mode: "full" };

function finding(id: string, severity: Severity = "high", fixText = "g:a:2.0"): Finding {
  return {
    id,
    severity,
    score: 7.5,
    url: `https://mend.test/${id}`,
    description: "desc",
    published: "2026-10-09",
    libraries: [{ file: "a-1.0.jar", sha1: "1".repeat(40), dependencyFiles: ["build.gradle"] }],
    fix: fixText === "" ? { available: false, text: "", url: "" } : { available: true, text: fixText, url: "https://fix.test" },
  };
}
const scanOf = (...findings: Finding[]): UsableScan => ({ usable: true, sha: SHA, reportDigest: "0".repeat(64), trees: 1, findings });

let nextNumber = 10;
function issue(id: string, o: { state?: "OPEN" | "CLOSED"; last?: Partial<LastAttempt>; pr?: Partial<BotPr>; labels?: string[]; f?: Finding; body?: string; noMarker?: boolean } = {}): BotIssue {
  const f = o.f ?? finding(id);
  const marker: IssueMarker = { v: 1, id, ...(o.last ? { lastAttempt: { outcome: "pr-opened", fixText: fixTextKey(f.fix.text), run: "1-1", at: "t", ...o.last } as LastAttempt } : {}) };
  const last = marker.lastAttempt;
  // The status block as the planner writes it for this state, so an unchanged issue needs no update.
  const status: IssueStatus =
    o.pr?.state === "OPEN" || (o.pr !== undefined && o.pr.state === undefined)
      ? { kind: "pr-open", pr: o.pr.number ?? 41 }
      : last !== undefined && last.outcome !== "pr-opened"
        ? { kind: "attempt", outcome: last.outcome, ...(last.pr !== undefined ? { pr: last.pr } : {}), retrying: (o.labels ?? []).includes(RETRY_LABEL) }
        : { kind: "fixable" };
  const body = o.body ?? issueBody(f, marker, status);
  return {
    number: nextNumber++,
    state: o.state ?? "OPEN",
    title: issueTitle(f),
    body,
    labels: ["vuln-bot", ...(o.labels ?? [])],
    createdAt: "2026-11-01T00:00:00Z",
    ...(o.noMarker ? {} : { marker }),
    ...(o.pr ? { latestPr: { number: 41, state: "OPEN", merged: false, mergeable: "MERGEABLE", headRef: "vuln-bot/abc-1", ...o.pr } as BotPr } : {}),
  };
}

function run(findings: Finding[], issues: BotIssue[], config: PlanConfig = FULL): PlanResult {
  return plan({ scan: scanOf(...findings), issues, config, run: RUN });
}
const kinds = (r: PlanResult) => r.actions.filter((a) => a.kind !== "ensure-labels").map((a) => `${a.kind}:${a.id}`);
function only<K extends Action["kind"]>(r: PlanResult, kind: K): Extract<Action, { kind: K }> {
  const found = r.actions.filter((a): a is Extract<Action, { kind: K }> => a.kind === kind);
  assert.equal(found.length, 1, `one ${kind} in ${JSON.stringify(kinds(r))}`);
  return found[0]!;
}

describe("the rules table", () => {
  test("labels are ensured first", () => {
    const r = run([], []);
    assert.deepEqual(r.actions, [{ kind: "ensure-labels", labels: ["vuln-bot", RETRY_LABEL], reason: "the labels the plan stage uses" }]);
  });

  test("in scan, no bot issue: open it, and it is fix work", () => {
    const r = run([finding("CVE-1")], []);
    const open = only(r, "open-issue");
    assert.equal(open.title, "[vuln-bot] CVE-1 (high) in a-1.0.jar");
    assert.deepEqual(decodeIssueMarker(open.body), { v: 1, id: "CVE-1" });
    assert.match(open.comment, /Opened: this vulnerability is reported at `dddddddddddd`/);
    assert.deepEqual(r.fix.ids, ["CVE-1"]);
    assert.deepEqual(r.issueNumbers, {});
  });

  test("in scan, issue closed, latest PR merged: reopen linking the PR, record not-fixed-after-merge once", () => {
    const i = issue("CVE-1", { state: "CLOSED", last: { outcome: "pr-opened", pr: 41 }, pr: { state: "MERGED", merged: true } });
    const r = run([finding("CVE-1")], [i]);
    assert.deepEqual(kinds(r), ["reopen-issue:CVE-1", "record-attempt:CVE-1"]);
    assert.match(only(r, "reopen-issue").comment, /after PR #41 was merged/);
    const rec = only(r, "record-attempt");
    assert.equal(rec.outcome, "not-fixed-after-merge");
    assert.equal(rec.comment, undefined, "the reopen comment says it");
    assert.deepEqual(decodeIssueMarker(rec.body)?.lastAttempt, { outcome: "not-fixed-after-merge", fixText: "g:a:2.0", pr: 41, run: RUN.id, at: RUN.at });
    assert.deepEqual(r.fix.ids, [], "blocked until the fix text changes or the label is added");

    const again = issue("CVE-1", { state: "OPEN", last: { outcome: "not-fixed-after-merge", pr: 41 }, pr: { state: "MERGED", merged: true } });
    assert.deepEqual(kinds(run([finding("CVE-1")], [again])), [], "already recorded");
  });

  test("in scan, issue closed, any other case: reopen", () => {
    const r = run([finding("CVE-1")], [issue("CVE-1", { state: "CLOSED" })]);
    assert.deepEqual(kinds(r), ["reopen-issue:CVE-1"]);
    assert.match(only(r, "reopen-issue").comment, /this vulnerability is reported again/);
    assert.deepEqual(r.fix.ids, ["CVE-1"]);
  });

  test("reopening an issue a person closed, with a changed severity: the title and body are rewritten too", () => {
    const i = issue("CVE-1", { state: "CLOSED" });
    const r = run([finding("CVE-1", "critical")], [i]);
    const re = only(r, "reopen-issue");
    assert.equal(re.title, "[vuln-bot] CVE-1 (critical) in a-1.0.jar");
    assert.match(re.body ?? "", /\*\*Severity:\*\* critical/);
  });

  test("in scan, issue open: nothing when unchanged; the status block and title rewritten when they change", () => {
    const f = finding("CVE-1");
    const i = issue("CVE-1", { f });
    assert.deepEqual(kinds(run([f], [i])), []);

    const r = run([finding("CVE-1", "critical", "g:a:3.0")], [i]);
    const up = only(r, "update-issue");
    assert.equal(up.title, "[vuln-bot] CVE-1 (critical) in a-1.0.jar");
    assert.match(up.body ?? "", /g:a:3\.0/);
  });

  test("in scan, issue open: nothing when only Mend's dependency files changed", () => {
    // Mend attributes a library to different build files from one scan of the same commit to the next.
    const f = finding("CVE-1");
    const i = issue("CVE-1", { f });
    const moved = { ...f, libraries: [{ ...f.libraries[0]!, dependencyFiles: ["server/build.gradle", "test-common/build.gradle"] }] };
    assert.deepEqual(kinds(run([moved], [i])), []);
  });

  test("text outside the status block is never changed", () => {
    const f = finding("CVE-1");
    const base = issueBody(f, { v: 1, id: "CVE-1" }, { kind: "fixable" });
    const edited = `A note a person added.\n\n${base}`;
    const r = run([finding("CVE-1", "critical")], [issue("CVE-1", { f, body: edited })]);
    assert.ok(only(r, "update-issue").body!.startsWith("A note a person added.\n\nMend reports"));
  });

  test("an issue without a readable marker is matched by its title, and the marker is written back", () => {
    const f = finding("CVE-1");
    const i = issue("CVE-1", { f, noMarker: true, body: "Written by hand." });
    const r = run([f], [i]);
    const up = only(r, "update-issue");
    assert.deepEqual(decodeIssueMarker(up.body), { v: 1, id: "CVE-1" });
    assert.ok(up.body!.startsWith("Written by hand."));
    assert.equal(up.reason, "marker restored from the title");
  });

  test("not in scan, issue open: close it; an open PR is listed as obsolete", () => {
    const r = run([], [issue("CVE-1", { pr: { state: "OPEN" } })]);
    assert.deepEqual(kinds(r), ["close-issue:CVE-1", "note-pr:CVE-1"]);
    assert.match(only(r, "close-issue").comment, /this vulnerability is no longer reported at `dddddddddddd`/);
    assert.equal(only(r, "note-pr").note, "obsolete");
    assert.deepEqual(r.fix.ids, []);
  });

  test("not in scan, issue closed: nothing", () => {
    assert.deepEqual(kinds(run([], [issue("CVE-1", { state: "CLOSED" })])), []);
  });

  test("in scan below the threshold, issue open: close on the severity drop", () => {
    const r = run([finding("CVE-1", "medium")], [issue("CVE-1")]);
    const close = only(r, "close-issue");
    assert.match(close.comment, /severity is now `medium`/);
    assert.match(close.reason, /below the threshold high/);
  });

  test("threshold filtering: below the threshold opens nothing; a lower threshold opens it", () => {
    assert.deepEqual(kinds(run([finding("CVE-1", "medium")], [])), []);
    assert.deepEqual(kinds(run([finding("CVE-1", "medium")], [], { ...FULL, severity: "medium" })), ["open-issue:CVE-1"]);
    assert.deepEqual(kinds(run([finding("CVE-1", "critical")], [])), ["open-issue:CVE-1"]);
  });

  test("latest PR closed without merge after pr-opened: declined is recorded once, and the PR is not opened again", () => {
    const i = issue("CVE-1", { last: { outcome: "pr-opened", pr: 41 }, pr: { state: "CLOSED" } });
    const r = run([finding("CVE-1")], [i]);
    const rec = only(r, "record-attempt");
    assert.equal(rec.outcome, "declined");
    assert.match(rec.comment ?? "", /`declined`/);
    assert.equal(decodeIssueMarker(rec.body)?.lastAttempt?.pr, 41);
    assert.deepEqual(r.fix.ids, []);

    const recorded = issue("CVE-1", { last: { outcome: "declined", pr: 41 }, pr: { state: "CLOSED" } });
    const again = run([finding("CVE-1")], [recorded]);
    assert.deepEqual(kinds(again), []);
    assert.deepEqual(again.fix.ids, []);
  });

  test("a closed PR is not recorded against an attempt for another PR", () => {
    const i = issue("CVE-1", { last: { outcome: "pr-opened", pr: 40 }, pr: { number: 41, state: "CLOSED" } });
    assert.deepEqual(kinds(run([finding("CVE-1")], [i])), []);
  });

  test("latest PR open: CONFLICTING and UNKNOWN are listed, and an open PR blocks fix work", () => {
    const conflicting = run([finding("CVE-1")], [issue("CVE-1", { last: { pr: 41 }, pr: { mergeable: "CONFLICTING" } })]);
    assert.equal(only(conflicting, "note-pr").note, "conflicting");
    assert.deepEqual(conflicting.fix.ids, []);
    assert.equal(conflicting.fixReasons["CVE-1"], "PR #41 is open");
    const unknown = run([finding("CVE-1")], [issue("CVE-1", { last: { pr: 41 }, pr: { mergeable: "UNKNOWN" } })]);
    assert.equal(only(unknown, "note-pr").note, "merge-state-unknown");
  });
});

describe("fix work", () => {
  test("no fix available: an issue, no fix work", () => {
    const r = run([finding("CVE-1", "high", "")], []);
    assert.deepEqual(kinds(r), ["open-issue:CVE-1"]);
    assert.match(only(r, "open-issue").body, /No fix is available yet/);
    assert.deepEqual(r.fix.ids, []);
    assert.equal(r.fixReasons["CVE-1"], "no fix available");
  });

  test("a recorded attempt blocks; a changed fix text unblocks", () => {
    const blocked = issue("CVE-1", { last: { outcome: "not-fixed" } });
    assert.deepEqual(run([finding("CVE-1")], [blocked]).fix.ids, []);
    const r = run([finding("CVE-1", "high", "g:a:2.1")], [blocked]);
    assert.deepEqual(r.fix.ids, ["CVE-1"]);
    assert.match(r.fixReasons["CVE-1"]!, /fix text changed/);
  });

  test("the retry label unblocks and is listed in retryLabelSeen", () => {
    const i = issue("CVE-1", { last: { outcome: "timed-out" }, labels: [RETRY_LABEL] });
    const r = run([finding("CVE-1")], [i]);
    assert.deepEqual(r.fix.ids, ["CVE-1"]);
    assert.deepEqual(r.retryLabelSeen, ["CVE-1"]);
    assert.deepEqual(r.issueNumbers, { "CVE-1": i.number });
  });

  test("every blocking outcome blocks", () => {
    for (const outcome of ["not-fixed", "timed-out", "refused", "declined", "not-fixed-after-merge"] as const) {
      assert.deepEqual(run([finding("CVE-1")], [issue("CVE-1", { last: { outcome } })]).fix.ids, [], outcome);
    }
  });

  test("fix work carries the findings in ID order", () => {
    const r = run([finding("CVE-2"), finding("CVE-1")], []);
    assert.deepEqual(r.fix.ids, ["CVE-1", "CVE-2"]);
    assert.deepEqual(r.fix.findings.map((f) => f.id), ["CVE-1", "CVE-2"]);
  });
});

describe("modes and the ID list", () => {
  test("issues mode: the same issue actions, no fix work", () => {
    const full = run([finding("CVE-1")], []);
    const issues = run([finding("CVE-1")], [], { ...FULL, mode: "issues" });
    assert.deepEqual(kinds(issues), kinds(full));
    assert.deepEqual(issues.fix, { ids: [], findings: [] });
  });

  test("dry-run: the plan is the same, fix work kept (the stages skip the writes)", () => {
    const dry = run([finding("CVE-1")], [], { ...FULL, mode: "dry-run" });
    assert.deepEqual(kinds(dry), ["open-issue:CVE-1"]);
    assert.deepEqual(dry.fix.ids, ["CVE-1"]);
  });

  test("onlyIds leaves other issues alone: not updated, not closed, not opened", () => {
    const other = issue("CVE-9");
    const r = run([finding("CVE-1"), finding("CVE-2", "critical")], [other, issue("CVE-2")], { ...FULL, onlyIds: ["cve-1"] });
    assert.deepEqual(kinds(r), ["open-issue:CVE-1"]);
    assert.deepEqual(r.fix.ids, ["CVE-1"]);
  });
});

test("duplicate issues for one ID: the open one is used", () => {
  const closed = issue("CVE-1", { state: "CLOSED" });
  const open = issue("CVE-1");
  const r = run([finding("CVE-1")], [closed, open]);
  assert.deepEqual(kinds(r), []);
  assert.deepEqual(r.issueNumbers, { "CVE-1": open.number });
});

test("a merged PR on an open issue is recorded without a reopen", () => {
  const i = issue("CVE-1", { last: { outcome: "pr-opened", pr: 41 }, pr: { state: "MERGED", merged: true } });
  const r = run([finding("CVE-1")], [i]);
  assert.deepEqual(kinds(r), ["record-attempt:CVE-1"]);
  assert.match(only(r, "record-attempt").comment ?? "", /not-fixed-after-merge/);
  assert.ok(encodeIssueMarker(decodeIssueMarker(only(r, "record-attempt").body)!));
});

describe("settings of the issues", () => {
  const image = (severity: Severity): Finding => ({ ...finding("IMAGE:A:1", severity), libraries: [], image: { ref: "r/a:1", repository: "r/a", tag: "1", digest: "", vulnerabilities: [] } });

  test("S-1: images have their own threshold, in both directions", () => {
    const medium: PlanConfig = { severity: "medium", imageSeverity: "high", mode: "full" };
    assert.deepEqual(kinds(run([finding("CVE-1", "medium"), image("medium")], [], medium)), ["open-issue:CVE-1"]);
    assert.deepEqual(kinds(run([finding("CVE-1", "medium"), image("medium")], [], { severity: "high", imageSeverity: "medium", mode: "full" })), ["open-issue:IMAGE:A:1"]);
    assert.deepEqual(kinds(run([image("medium")], [], { severity: "medium", mode: "full" })), ["open-issue:IMAGE:A:1"], "without one, the same threshold");
    const r = run([image("medium")], [issue("IMAGE:A:1", { f: image("high") })], medium);
    assert.match(only(r, "close-issue").reason, /below the threshold high/);
  });

  test("S-2: the configured labels are created and go on new issues only", () => {
    const r = run([finding("CVE-1"), finding("CVE-2")], [issue("CVE-2")], { ...FULL, issueLabels: ["cve"] });
    assert.deepEqual(only(r, "ensure-labels").labels, ["vuln-bot", "cve", RETRY_LABEL]);
    assert.deepEqual(only(r, "open-issue").labels, ["vuln-bot", "cve"]);
    assert.deepEqual(kinds(r), ["open-issue:CVE-1"], "an existing issue is not relabelled");
  });

  test("S-4: a fix only a person may make is an issue, never fix work", () => {
    const f: Finding = { ...finding("CVE-1"), fix: { available: false, text: "a/b 6.0.0", url: "", manual: true } };
    const r = run([f], []);
    assert.deepEqual(r.fix.ids, []);
    assert.match(r.fixReasons["CVE-1"]!, /\.github/);
    assert.match(only(r, "open-issue").body, /\*\*Fix:\*\* `a\/b 6\.0\.0`[\s\S]*No PR will come/);
  });
});
