/** A bot PR whose CI failed, through the plan, fix and publish stages, with the GitHub fake and the scripted agent (C-1 to C-6). */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { parseOptions } from "../config.ts";
import { ciMarker, decodeIssueMarker, decodePrMarker, isCiComment, issueTitle } from "../core/markers.ts";
import { issueBody, prBody } from "../core/render.ts";
import type { Finding, FixResultEntry, Plan } from "../core/schemas.ts";
import { FakeGitHub, type FakePull } from "../github/fake.ts";
import { cloneAt, makeRepo, TEST_GIT, writeFiles } from "../testing/git-repo.ts";
import { runCorrectStage } from "./correct.ts";
import { runFixStage } from "./fix.ts";
import { git } from "./patch.ts";
import { runCiPlanStage } from "./plan-ci.ts";

const FAKE = join(dirname(fileURLToPath(import.meta.url)), "..", "agent", "acp", "fake-agent.ts");
const BRANCH = "vuln-bot/0123456789ab-100";
const BOT = "vuln-bot-app[bot]";
const PROPS = "gradle.properties";
const props = (guava: string, jackson: string) => `guava=${guava}\njackson=${jackson}\n`;
const finding = (id: string, file: string): Finding => ({ id, severity: "high", score: 7.5, url: "", description: "", published: "", libraries: [{ file, sha1: "", dependencyFiles: ["build.gradle"] }], fix: { available: true, text: `${id}-fix`, url: "" } });
const FINDINGS = [finding("CVE-1", "guava-1.jar"), finding("CVE-2", "jackson-1.jar")];
const entry = (id: string, status: "fixed" | "not-fixed" = "fixed", note = `note for ${id}`): FixResultEntry => ({ id, status, from: "1", to: status === "fixed" ? "2" : "1", files: status === "fixed" ? [PROPS] : [], note });
const answer = (...results: FixResultEntry[]) => `\`\`\`json\n${JSON.stringify({ results })}\n\`\`\``;
const LOG = ["2026-12-30T12:00:01.0000000Z Set up", "2026-12-30T12:00:05.0000000Z ##[group]Run npm run build", "2026-12-30T12:00:06.0000000Z Module not found: ghs_appTokenValue01", "2026-12-30T12:00:07.0000000Z ##[error]Process completed with exit code 1.", "2026-12-30T12:00:08.0000000Z Post job cleanup."].join("\n");

function world(o: { settings?: Record<string, unknown>; agent?: Record<string, string>; mode?: string; tracker?: "alerts" | "issues"; retry?: boolean } = {}) {
  const origin = makeRepo({ "build.gradle": "plugins {}\n", [PROPS]: props("1", "1") });
  const base = origin.sha;
  writeFiles(origin.dir, { [PROPS]: props("2", "2") });
  git(origin.dir, [...TEST_GIT, "commit", "-q", "-am", "the updates"]);
  const head = git(origin.dir, ["rev-parse", "HEAD"]).stdout.trim();
  git(origin.dir, ["branch", BRANCH, head]);
  const bare = mkdtempSync(join(tmpdir(), "vuln-bot-bare-"));
  git(bare, [...TEST_GIT, "clone", "-q", "--bare", origin.dir, "."]);

  const gh = new FakeGitHub({ repo: "o/r" });
  const tracker = o.tracker ?? "alerts";
  const issues = tracker === "issues" ? FINDINGS.map((f) => gh.addIssue({ title: issueTitle(f), body: issueBody(f, { v: 1, id: f.id }, { kind: "fixable" }) }).number) : [];
  const issueNumbers = Object.fromEntries(issues.map((n, i) => [FINDINGS[i]!.id, n]));
  const source: Plan = { run: "100-1", mode: "full", scanSha: base, tracker, fix: { ids: ["CVE-1", "CVE-2"], findings: FINDINGS }, issueNumbers, alertNumbers: { "CVE-1": 71, "CVE-2": 72 }, retryLabelSeen: [] };
  const body = prBody([entry("CVE-1"), entry("CVE-2")], FINDINGS, {}, { v: 1, ids: ["CVE-1", "CVE-2"], scanSha: base, run: "100-1" }, {});
  const pull: FakePull = gh.addPull({ head: BRANCH, headSha: head, body, title: "chore(deps): Fix CVE-1, CVE-2", commits: [{ author: BOT, verified: true, message: "m", sha: head, parents: [base] }] });
  const steps = [{ name: "npm run build", conclusion: "failure", started_at: "2026-12-30T12:00:05Z" }];
  gh.runs = [
    { id: 100, name: "vuln-bot", workflowId: 1, headSha: base, branch: "main", event: "schedule", path: ".github/workflows/vuln-bot.yml", artifacts: { "vuln-bot-plan": { files: { "plan.json": JSON.stringify(source) } }, "vuln-bot-fix": { files: { "session.json": "{}", "result.json": JSON.stringify({ results: [entry("CVE-1"), entry("CVE-2")] }) } } } },
    { id: 400, name: "CI", workflowId: 2, headSha: base, branch: "main", event: "push", jobs: [{ id: 41, name: "Build UI", conclusion: "success" }] },
    { id: 500, name: "CI", workflowId: 2, headSha: head, branch: BRANCH, jobs: [{ id: 51, name: "Build UI", conclusion: "failure", steps, log: LOG }, { id: 52, name: "e2e", conclusion: "failure", log: "e2e log" }] },
    { id: 501, name: "Mend", workflowId: 3, headSha: head, branch: BRANCH, jobs: [{ id: 53, name: "scan", conclusion: "failure", log: "mend log" }] },
  ];

  const work = mkdtempSync(join(tmpdir(), "vuln-bot-correct-"));
  writeFiles(join(work, "agent"), {
    "acp.json": JSON.stringify({ agents: { fake: { command: "node", args: [FAKE, "fix"] } } }),
    "settings.json": JSON.stringify({ vulnBot: { fixer: "fake", ci: { CI: ["Build *"] }, ...o.settings } }),
  });
  const err: string[] = [];
  const env = (extra: Record<string, string> = {}): NodeJS.ProcessEnv => ({ PATH: process.env.PATH ?? "", GITHUB_API_URL: gh.origin, GITHUB_RUN_ID: "600", GITHUB_WORKFLOW_REF: "o/r/.github/workflows/vuln-bot.yml@refs/heads/main", GITHUB_OUTPUT: join(work, "out"), GITHUB_STEP_SUMMARY: join(work, "summary.md"), ...extra });
  const ctx = (e: NodeJS.ProcessEnv) => ({ env: e, io: { stdout: () => {}, stderr: (t: string) => void err.push(t) }, fetch: gh.fetch });
  const common = ["--mode", o.mode ?? "full", "--repo", "o/r", "--runs-dir", join(work, "runs"), "--agent-dir", join(work, "agent"), "--plan", join(work, "plan.json"), "--run-url", "https://github.test/o/r/actions/runs/600", "--retry", String(o.retry ?? false)];
  const outputs = () => Object.fromEntries(readFileSync(join(work, "out"), "utf8").trim().split("\n").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
  const plan = async (pr = BRANCH) => {
    writeFileSync(join(work, "out"), "");
    assert.equal(await runCiPlanStage(parseOptions([...common, "--pr", pr], {}), ctx(env({ VULN_BOT_TOKEN: "ghs_appTokenValue01" }))), 0);
    return outputs();
  };
  const fix = async () => {
    const checkout = cloneAt(bare, head);
    const agent = { FAKE_ACP_LOG: join(work, "agent.log"), FAKE_WRITE: `${PROPS}=${props("2", "1").replace(/\n/g, "\\n")}`, FAKE_FINAL_TEXT: answer(entry("CVE-1"), entry("CVE-2", "not-fixed", "breaks the UI")), ...o.agent };
    assert.equal(await runFixStage(parseOptions([...common, "--ids", "CVE-1", "--checkout", checkout, "--fix-dir", join(work, "fix")], {}), ctx(env(agent))), 0, err.join(""));
  };
  const publish = async () => {
    const checkout = cloneAt(bare, head);
    return runCorrectStage(parseOptions([...common, "--pr", String(pull.number), "--sha", head, "--ids", "CVE-1,CVE-2", "--checkout", checkout, "--fix-dir", join(work, "fix")], {}), ctx(env({ VULN_BOT_TOKEN: "ghs_app", VULN_BOT_APP_SLUG: "vuln-bot-app" })));
  };
  const record = (job: string) => JSON.parse(readFileSync(join(work, "runs", "600-1", `${job}.json`), "utf8"));
  const branch = () => git(bare, [`--git-dir=${bare}`, "rev-parse", BRANCH]).stdout.trim();
  const file = () => git(bare, [`--git-dir=${bare}`, "show", `${BRANCH}:${PROPS}`]).stdout;
  return { gh, issueNumbers, pull, base, head, bare, work, err, plan, fix, publish, record, branch, file, planFile: () => JSON.parse(readFileSync(join(work, "plan.json"), "utf8")) as Plan };
}
type World = ReturnType<typeof world>;

describe("the plan for a bot PR's failed CI", () => {
  test("the watched job's failure, its log and the findings of the run that opened the PR", async () => {
    const w = world();
    assert.deepEqual(await w.plan(), { mode: "full", ids: "CVE-1,CVE-2", sha: w.head, pr: String(w.pull.number), "has-fix-work": "true" });
    const p = w.planFile();
    assert.equal(p.scanSha, w.head);
    assert.deepEqual(p.ci!.failures, [{ workflow: "CI", job: "Build UI", step: "npm run build", log: "Run npm run build\nModule not found: [redacted]\nError: Process completed with exit code 1." }]);
    assert.deepEqual([p.ci!.pr, p.ci!.baseSha, p.ci!.results.length, p.alertNumbers], [w.pull.number, w.base, 2, { "CVE-1": 71, "CVE-2": 72 }]);
    assert.deepEqual(w.gh.writes(), []);
    assert.doesNotMatch(readFileSync(join(w.work, "summary.md"), "utf8"), /Nothing to do/);
  });

  const job = (w: World) => w.gh.runs.find((r) => r.id === 500)!.jobs![0]!;
  const nothing: Array<[string, RegExp, (w: World) => void]> = [
    ["a watched job is still running", /not done yet: CI: Build UI/, (w) => (Object.assign(job(w), { status: "in_progress", conclusion: null }), (w.gh.runs[2]!.status = "in_progress"))],
    ["only jobs that are not watched failed", /no watched job failed/, (w) => (job(w).conclusion = "success")],
    ["it also fails on the default branch", /Build UI \(it also fails on the default branch\)/, (w) => (w.gh.runs[1]!.jobs![0]!.conclusion = "failure")],
    ["it failed in a set-up step", /set-up step "Run docker\/login-action@1"/, (w) => (job(w).steps![0]!.name = "Run docker/login-action@1")],
    ["a person has pushed to the PR", /has a commit from someone else/, (w) => w.pull.commits!.push({ author: "someone", verified: true, message: "m", sha: "f".repeat(40), parents: [w.head] })],
    ["it has a correction already", /already been corrected once/, (w) => w.pull.commits!.push({ author: BOT, verified: true, message: "m", sha: "f".repeat(40), parents: [w.head] })],
    ["a correction was tried", /already been through a correction/, (w) => (w.pull.comments = [{ author: BOT, body: `x\n\n${ciMarker("1-1")}\n` }])],
    ["the PR is from a fork", /no open PR|not vuln-bot's/, (w) => (w.pull.fork = "x/r")],
    ["a person opened the PR", /not vuln-bot's/, (w) => (w.pull.author = "someone")],
    ["the PR is closed", /no open PR/, (w) => (w.pull.state = "closed")],
    ["the branch was rebased", /no longer on the commit/, (w) => (w.pull.commits![0]!.parents = ["e".repeat(40)])],
    ["the marker names a run of another workflow", /is not a run of/, (w) => (w.gh.runs[0]!.path = ".github/workflows/other.yml")],
    ["the marker names a run on another branch", /is not a run of/, (w) => (w.gh.runs[0]!.branch = "x")],
    ["the plan has expired", /is gone/, (w) => (w.gh.runs[0]!.artifacts!["vuln-bot-plan"]!.expired = true)],
  ];
  for (const [name, reason, change] of nothing) {
    test(`nothing to do: ${name}`, async () => {
      const w = world();
      change(w);
      assert.equal((await w.plan())["has-fix-work"], "false");
      assert.match(w.record("plan-ci").message, reason);
    });
  }

  test("a comment by a person does not stop it, and --retry allows a second round", async () => {
    const w = world();
    w.pull.comments = [{ author: "someone", body: ciMarker("1-1") }];
    assert.equal((await w.plan())["has-fix-work"], "true");
    const again = world({ retry: true });
    again.pull.comments = [{ author: BOT, body: ciMarker("1-1") }];
    assert.equal((await again.plan(String(again.pull.number)))["has-fix-work"], "true");
  });

  test("without vulnBot.ci GitHub is not even read", async () => {
    const w = world({ settings: { ci: {} } });
    assert.equal((await w.plan())["has-fix-work"], "false");
    assert.equal(w.gh.requests.length, 0);
  });
});

describe("the correction", { timeout: 60_000 }, () => {
  test("one update is undone: a second commit, and the ID leaves the PR", async () => {
    const w = world();
    await w.plan();
    await w.fix();
    const prompt = w.record("fix").prompt as string;
    assert.match(prompt, /### CI: Build UI, in the step "npm run build"/);
    assert.match(prompt, new RegExp(`git diff ${w.base} HEAD`));
    assert.equal(await w.publish(), 0, w.err.join(""));

    assert.equal(w.file(), props("2", "1"));
    const log = git(w.bare, [`--git-dir=${w.bare}`, "log", "--format=%an|%P|%B", "-1", BRANCH]).stdout;
    assert.match(log, new RegExp(`^${BOT.replace(/[[\]]/g, "\\$&")}\\|${w.head}\\|chore\\(deps\\): Correct the change after failed CI\n\nUndone: CVE-2`));
    assert.equal(w.pull.title, "chore(deps): Fix CVE-1");
    assert.deepEqual(decodePrMarker(w.pull.body), { v: 1, ids: ["CVE-1"], scanSha: w.base, run: "100-1" });
    assert.match(w.pull.body, /CVE-2 \(not-fixed\): breaks the UI/);
    const attempts = JSON.parse(w.gh.files.get("vuln-bot-state:attempts.json")!).attempts;
    assert.deepEqual(Object.keys(attempts), ["CVE-2"]);
    assert.deepEqual([attempts["CVE-2"].outcome, attempts["CVE-2"].note, attempts["CVE-2"].fixText], ["not-fixed", "breaks the UI", "CVE-2-fix"]);
    const [comment] = w.pull.comments!;
    assert.match(comment!.body, /CI failed on this PR \(CI: Build UI\)[\s\S]*undoes the updates below[\s\S]*CVE-2 \(not-fixed\): breaks the UI/);
    assert.ok(isCiComment(comment!.body));
    // The comment alone stops the next round.
    assert.equal((await w.plan())["has-fix-work"], "false");
  });

  test("with issues, the attempt goes on the issue, and the PR no longer closes it", async () => {
    const w = world({ tracker: "issues" });
    await w.plan();
    await w.fix();
    assert.equal(await w.publish(), 0, w.err.join(""));
    const [one, two] = [w.issueNumbers["CVE-1"]!, w.issueNumbers["CVE-2"]!];
    assert.equal(decodeIssueMarker(w.gh.issue(two).body)?.lastAttempt?.outcome, "not-fixed");
    assert.equal(decodeIssueMarker(w.gh.issue(one).body)?.lastAttempt, undefined);
    assert.match(w.pull.body, new RegExp(`^Fixes #${one}$`, "m"));
    assert.doesNotMatch(w.pull.body, new RegExp(`Fixes #${two}`));
  });

  test("the change is corrected and every update stays: the PR's text is left alone", async () => {
    const w = world({ agent: { FAKE_WRITE: "build.gradle=plugins { x }\\n", FAKE_FINAL_TEXT: answer(entry("CVE-1"), entry("CVE-2")) } });
    const before = w.pull.body;
    await w.plan();
    await w.fix();
    assert.equal(await w.publish(), 0, w.err.join(""));
    assert.notEqual(w.branch(), w.head);
    assert.equal(w.pull.body, before);
    assert.equal(w.gh.files.size, 0);
    assert.match(w.pull.comments![0]!.body, /pushed a commit that corrects the change/);
  });

  const unpushed: Array<[string, Record<string, string>, RegExp]> = [
    ["the change is not to blame", { FAKE_WRITE: `${PROPS}=${props("2", "2").replace(/\n/g, "\\n")}`, FAKE_FINAL_TEXT: answer(entry("CVE-1", "fixed", "a download failed"), entry("CVE-2")) }, /no correction to push\.[\s\S]*a download failed/],
    ["no update can be kept", { FAKE_WRITE: `${PROPS}=${props("1", "1").replace(/\n/g, "\\n")}`, FAKE_FINAL_TEXT: answer(entry("CVE-1", "not-fixed"), entry("CVE-2", "not-fixed")) }, /none of the updates can be kept/],
    ["the patch touches .github", { FAKE_WRITE: ".github/workflows/x.yml=on: push\\n", FAKE_FINAL_TEXT: answer(entry("CVE-1"), entry("CVE-2")) }, /under \.github/],
    ["the answer names another ID", { FAKE_FINAL_TEXT: answer(entry("CVE-1"), entry("CVE-9")) }, /CVE-9 was not requested/],
  ];
  for (const [name, agent, reason] of unpushed) {
    test(`nothing is pushed, and the PR says why: ${name}`, async () => {
      const w = world({ agent });
      await w.plan();
      await w.fix();
      assert.equal(await w.publish(), 0, w.err.join(""));
      assert.equal(w.branch(), w.head);
      assert.equal(w.pull.title, "chore(deps): Fix CVE-1, CVE-2");
      assert.equal(w.gh.files.size, 0);
      assert.match(w.pull.comments![0]!.body, /Nothing was pushed/);
      assert.match(w.pull.comments![0]!.body, reason);
    });
  }

  test("the fix job left nothing: the PR says so", async () => {
    const w = world();
    await w.plan();
    assert.equal(await w.publish(), 0);
    assert.match(w.pull.comments![0]!.body, /stopped or timed out/);
  });

  test("the checks cover the whole PR, against the commit it was made on", async () => {
    const check = { name: "Build", run: `if grep -q jackson=2 ${PROPS}; then echo no such module; exit 1; fi` };
    // The agent claims that nothing is wrong; the check fails on the PR and not before it.
    const w = world({ settings: { checks: [check] }, agent: { FAKE_WRITE: `${PROPS}=${props("2", "2").replace(/\n/g, "\\n")}`, FAKE_FINAL_TEXT: answer(entry("CVE-1"), entry("CVE-2")), FAKE_WRITE_2: `${PROPS}=${props("2", "1").replace(/\n/g, "\\n")}`, FAKE_CORRECTED_TEXT: answer(entry("CVE-1"), entry("CVE-2", "not-fixed", "undone")) } });
    await w.plan();
    await w.fix();
    assert.deepEqual(w.record("fix").checks.map((c: { on: string; ok: boolean }) => [c.on, c.ok]), [["the change", false], ["the scanned commit", true], ["the change", true]]);
    assert.equal(await w.publish(), 0, w.err.join(""));
    assert.equal(w.file(), props("2", "1"));
  });

  test("someone pushed while the agent worked: nothing is written", async () => {
    const w = world();
    await w.plan();
    await w.fix();
    w.pull.commits!.push({ author: "someone", verified: true, message: "m", sha: "f".repeat(40), parents: [w.head] });
    w.pull.headSha = "f".repeat(40);
    assert.equal(await w.publish(), 0);
    assert.deepEqual(w.gh.writes(), []);
    assert.equal(w.branch(), w.head);
  });

  test("the push is refused when the branch has moved, not forced", async () => {
    const w = world();
    await w.plan();
    await w.fix();
    const other = cloneAt(w.bare, w.head);
    writeFiles(other, { "x.txt": "x\n" });
    git(other, ["add", "-A"]);
    git(other, [...TEST_GIT, "commit", "-q", "-m", "x"]);
    git(other, ["push", "-q", "origin", `HEAD:refs/heads/${BRANCH}`]);
    const moved = w.branch();
    assert.equal(await w.publish(), 1);
    assert.equal(w.branch(), moved);
    assert.deepEqual(w.gh.writes(), []);
  });

  test("dry-run writes nothing, and shows the comment in the summary", async () => {
    const w = world({ mode: "dry-run" });
    await w.plan();
    await w.fix();
    assert.equal(await w.publish(), 0);
    assert.deepEqual(w.gh.writes(), []);
    assert.equal(w.branch(), w.head);
    const summary = readFileSync(join(w.work, "summary.md"), "utf8");
    assert.match(summary, /undoes the updates below/);
    assert.doesNotMatch(summary, /Nothing to do|vuln-bot:ci/);
  });
});
