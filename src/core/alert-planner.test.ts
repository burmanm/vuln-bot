import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { type AlertPlanInput, planAlerts, type TrackedPr } from "./alert-planner.ts";
import type { Attempt, Finding } from "./schemas.ts";

function finding(id = "CVE-1", over: Partial<Finding> = {}): Finding {
  return { id, severity: "high", score: 7.5, url: "", description: "", published: "", libraries: [], fix: { available: true, text: "a 2", url: "" }, ...over };
}
const pr = (over: Partial<TrackedPr> = {}): TrackedPr => ({ number: 5, state: "OPEN", merged: false, mergeable: "MERGEABLE", headRef: "vuln-bot/x-1", ids: ["CVE-1"], run: "100-1", ...over });
const attempt = (over: Partial<Attempt> = {}): Attempt => ({ outcome: "not-fixed", fixText: "a 2", run: "100-1", at: "t", ...over });
const plan = (o: Partial<Omit<AlertPlanInput, "scan" | "config">> & { findings?: Finding[]; config?: Partial<AlertPlanInput["config"]> } = {}) =>
  planAlerts({
    scan: { usable: true, sha: "a".repeat(40), reportDigest: "", trees: 1, findings: o.findings ?? [finding()] },
    prs: o.prs ?? [],
    attempts: o.attempts ?? {},
    dismissed: o.dismissed ?? new Set(),
    config: { severity: "high", mode: "full", ...o.config },
  });

describe("planAlerts", () => {
  test("thresholds: below is not tracked, and images have their own (S-1)", () => {
    const findings = [finding("CVE-1", { severity: "medium" }), finding("CVE-2"), finding("IMAGE:A:1", { severity: "high" })];
    assert.deepEqual(plan({ findings, config: { imageSeverity: "critical" } }).tracked.map((t) => t.finding.id), ["CVE-2"]);
  });

  test("no fix, and issues mode: tracked, no fix work", () => {
    assert.deepEqual(plan({ findings: [finding("CVE-1", { fix: { available: false, text: "", url: "" } })] }).fix.ids, []);
    const p = plan({ config: { mode: "issues" } });
    assert.equal(p.tracked.length, 1);
    assert.deepEqual(p.fix.ids, []);
  });

  test("an attempt blocks until the fix text changes (U-11)", () => {
    assert.deepEqual(plan({ attempts: { "CVE-1": attempt({ note: "why" }) } }).fix.ids, []);
    assert.deepEqual(plan({ attempts: { "CVE-1": attempt({ note: "why" }) } }).tracked[0]!.status, { kind: "attempt", outcome: "not-fixed", note: "why", retrying: false });
    assert.deepEqual(plan({ attempts: { "CVE-1": attempt({ fixText: "a 1" }) } }).fix.ids, ["CVE-1"]);
  });

  test("a retry run covers only the IDs it names, and not a dismissed or covered one", () => {
    const two = { findings: [finding(), finding("CVE-2")], attempts: { "CVE-1": attempt(), "CVE-2": attempt() } };
    const config = { onlyIds: ["cve-1"], retry: true };
    assert.deepEqual(plan({ ...two, config }).fix.ids, ["CVE-1"]);
    assert.deepEqual(plan({ ...two, config, dismissed: new Set(["CVE-1"]) }).fix.ids, []);
    assert.deepEqual(plan({ ...two, config, prs: [pr()] }).fix.ids, []);
  });

  test("a closed PR: declined, or not fixed after the merge, with the fix text of its attempt", () => {
    const opened = attempt({ outcome: "pr-opened", pr: 5 });
    const closed = plan({ prs: [pr({ state: "CLOSED" })], attempts: { "CVE-1": opened } });
    assert.deepEqual([closed.fix.ids, closed.tracked[0]!.status], [[], { kind: "attempt", outcome: "declined", pr: 5, retrying: false }]);
    const merged = plan({ prs: [pr({ state: "MERGED", merged: true })], attempts: { "CVE-1": { ...opened, fixText: "a 1" } } });
    assert.deepEqual([merged.fix.ids, merged.tracked[0]!.status], [["CVE-1"], { kind: "attempt", outcome: "not-fixed-after-merge", pr: 5, retrying: true }]);
  });

  test("a closed PR whose attempt was not recorded still blocks its ID", () => {
    assert.deepEqual(plan({ prs: [pr({ state: "CLOSED" })] }).fix.ids, []);
    // An older attempt, for an older fix text, does not undo that.
    assert.deepEqual(plan({ prs: [pr({ state: "CLOSED" })], attempts: { "CVE-1": attempt({ fixText: "a 1", run: "99-1" }) } }).fix.ids, []);
  });

  test("a later attempt counts over an older closed PR; run IDs compare as numbers", () => {
    const p = plan({ prs: [pr({ state: "CLOSED", run: "99-1" })], attempts: { "CVE-1": attempt({ outcome: "refused", run: "100-1" }) } });
    assert.equal((p.tracked[0]!.status as { outcome: string }).outcome, "refused");
  });

  test("a PR whose marker is gone is still known by its recorded number", () => {
    assert.deepEqual(plan({ prs: [pr({ ids: [], run: "" })], attempts: { "CVE-1": attempt({ outcome: "pr-opened", pr: 5, fixText: "a 1" }) } }).fix.ids, []);
  });

  test("notes: conflicting, unknown, and obsolete open PRs; an ID its Dependabot alert tracks is still reported", () => {
    const p = plan({
      findings: [finding(), finding("CVE-2", { dependabot: { alerts: [], alone: false } })],
      prs: [pr({ mergeable: "CONFLICTING" }), pr({ number: 6, ids: ["CVE-9"] }), pr({ number: 7, ids: ["CVE-2"], mergeable: "UNKNOWN" }), pr({ number: 8, ids: ["CVE-9"], state: "CLOSED" })],
    });
    assert.deepEqual(p.notes, [{ pr: 7, note: "merge-state-unknown" }, { pr: 6, note: "obsolete" }, { pr: 5, note: "conflicting" }]);
    assert.deepEqual(p.trackedByDependabot.map((f) => f.id), ["CVE-2"]);
  });

  test("V-5: an ID with a Dependabot alert is fix work, and is not uploaded", () => {
    const p = plan({ findings: [finding("CVE-1", { dependabot: { alerts: [], alone: true } }), finding("CVE-2")] });
    assert.deepEqual(p.fix.ids, ["CVE-1", "CVE-2"]);
    assert.deepEqual(p.tracked.map((t) => t.finding.id), ["CVE-2"]);
    assert.deepEqual(plan({ findings: [finding("CVE-1", { dependabot: { alerts: [], alone: true } })], attempts: { "CVE-1": attempt() } }).fix.ids, [], "attempts block it as they do any other ID");
  });

  test("V-3: below the threshold, only an ID that Dependabot's PR fixes is fix work", () => {
    const update = { prs: [9], from: "1", to: "2", files: ["package-lock.json"] };
    const low = (id: string, over: object) => finding(id, { severity: "low", dependabot: { alerts: [], alone: true, ...over } });
    assert.deepEqual(plan({ findings: [low("CVE-1", { update }), low("CVE-2", {})] }).fix.ids, ["CVE-1"]);
  });
});
