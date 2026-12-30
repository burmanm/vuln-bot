import assert from "node:assert/strict";
import { test } from "node:test";
import { type CiJob, type CiRun, failedJobs, logExcerpt, nameMatches, unfinished, watchedRuns } from "./ci.ts";

const run = (o: Partial<CiRun> = {}): CiRun => ({ id: 1, workflowId: 7, workflow: "CI", event: "pull_request", status: "completed", ...o });
const job = (name: string, conclusion: string | null = "success", o: Partial<CiJob> = {}): CiJob => ({ id: 1, name, status: conclusion === null ? "in_progress" : "completed", conclusion, steps: [], ...o });

test("job names: exact, with * for anything", () => {
  assert.ok(nameMatches("Build UI image *", "Build UI image linux/amd64"));
  assert.ok(nameMatches("Run unit/integration tests", "Run unit/integration tests"));
  assert.ok(!nameMatches("Run unit", "Run unit/integration tests"));
  assert.ok(!nameMatches("a.c", "abc"));
  assert.ok(nameMatches("e2e (*)", "e2e (a, b)"));
});

test("only watched workflows count, and of each the newest run for the PR", () => {
  const runs = [run({ id: 1 }), run({ id: 3 }), run({ id: 4, event: "push" }), run({ id: 5, workflow: "Mend" })];
  assert.deepEqual(watchedRuns({ CI: ["*"], Missing: ["*"] }, runs).map((r) => r.id), [3]);
});

test("a watched job that is still running, or not listed yet, is waited for; others are not", () => {
  const going = run({ status: "in_progress" });
  assert.deepEqual(unfinished(["ui", "go *"], going, [job("ui"), job("go 1"), job("e2e", null)]), []);
  assert.deepEqual(unfinished(["ui", "go *"], going, [job("ui", null), job("go 1"), job("go 2", null)]), ["CI: ui", "CI: go 2"]);
  assert.deepEqual(unfinished(["ui", "later"], going, [job("ui")]), ["CI: later"]);
  assert.deepEqual(unfinished(["ui", "never"], run(), [job("ui")]), []);
});

test("C-2: failures of watched jobs only, without those in set-up steps", () => {
  const at = (name: string) => ({ steps: [{ name: "Check out", conclusion: "success" }, { name, conclusion: "failure" }] });
  const jobs = [job("ui", "failure", at("npm run build")), job("login", "failure", at("Run docker/login-action@af1e73f")), job("start", "failure", at("Set up job")), job("e2e", "failure"), job("lost", "failure"), job("stopped", "cancelled")];
  const r = failedJobs(["ui", "login", "start", "lost", "stopped"], run(), jobs);
  assert.deepEqual(r.failed.map((f) => [f.job.name, f.step?.name]), [["ui", "npm run build"], ["lost", undefined]]);
  assert.deepEqual(r.setup.map((f) => f.job.name), ["login", "start"]);
});

const at = (s: number, text: string) => `2026-12-30T12:00:${String(s).padStart(2, "0")}.1234567Z ${text}`;

test("the excerpt: the failed step up to the last marked error, without timestamps, colours and clean-up", () => {
  const log = `\uFEFF${[at(1, "earlier step"), at(5, "##[group]Run npm run build"), "a line without a time", at(6, "\x1b[31mModule not found\x1b[0m"), at(6, "##[endgroup]"), at(7, "##[error]Process completed with exit code 1."), at(8, "Post job cleanup.")].join("\r\n")}\r\n`;
  assert.equal(logExcerpt(log, 1000, "2026-12-30T12:00:05Z"), "Run npm run build\na line without a time\nModule not found\nError: Process completed with exit code 1.");
  assert.match(logExcerpt(log, 1000), /^earlier step/);
  assert.equal(logExcerpt("", 100), "");
});

test("a long excerpt keeps the first errors and the end, within the limit", () => {
  const lines = Array.from({ length: 3000 }, (_, i) => at(5, i === 40 ? "--- FAIL: TestX" : `ok line ${i}`));
  const x = logExcerpt([...lines, at(9, "##[error]exit code 1")].join("\n"), 2000);
  assert.ok(x.length <= 2000, String(x.length));
  assert.match(x, /^\[…\]\nok line 37\nok line 38\nok line 39\n--- FAIL: TestX\nok line 41[\s\S]*\[…\]\nok line \d+[\s\S]*Error: exit code 1$/);
});
