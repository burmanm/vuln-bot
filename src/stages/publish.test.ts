import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import { parseOptions } from "../config.ts";
import { branchName, decodeIssueMarker, decodePrMarker, encodePrMarker, issueTitle } from "../core/markers.ts";
import { issueBody, prBody, RETRY_LABEL } from "../core/render.ts";
import type { Finding, FixResult, Plan, Session } from "../core/schemas.ts";
import { FakeGitHub } from "../github/fake.ts";
import { cloneAt, makeRepo, TEST_GIT, writeFiles } from "../testing/git-repo.ts";
import { FIX_FILES } from "./fix-files.ts";
import { makePatch, git } from "./patch.ts";
import { decideOutcomes, prSubject, runPublishStage } from "./publish.ts";

const RUN_ID = "4321";
const BASE_FILES = { "build.gradle": "plugins {}\n", "gradle.properties": "guavaVersion=33.4.8-jre\njacksonVersion=2.22.3\n", ".github/workflows/ci.yml": "on: push\n" };

function finding(id: string, file: string): Finding {
  return { id, severity: "high", score: 7.5, url: `https://mend.test/${id}`, description: "d", published: "", libraries: [{ file, sha1: "", dependencyFiles: ["build.gradle"] }], fix: { available: true, text: `${id}-fix`, url: "" } };
}
const F1 = finding("CVE-1", "guava-33.4.8-jre.jar");
const F2 = finding("CVE-2", "jackson-databind-2.22.3.jar");
const entry = (id: string, status: "fixed" | "not-fixed", note = `note for ${id}`) => ({ id, status, from: "1", to: status === "fixed" ? "2" : "", files: status === "fixed" ? ["gradle.properties"] : [], note });
const FINISHED: Session = { started: true, treeChanged: true, endedBy: "finished", stopReason: "end_turn", wallMs: 1000, toolCalls: 3 };

interface Setup {
  session?: Session | "none";
  result?: FixResult | string;
  change?: (dir: string) => void;
  mode?: "full" | "dry-run" | "issues";
  ids?: string[];
  retryLabelSeen?: string[];
  issueNumbersOverride?: (n: Record<string, number>) => Record<string, number>;
  agentSettings?: unknown;
  tracker?: "issues" | "alerts";
  findings?: Finding[];
}

function setup(o: Setup = {}) {
  const origin = makeRepo(BASE_FILES, "vuln-bot-origin-");
  const bare = mkdtempSync(join(tmpdir(), "vuln-bot-bare-"));
  git(bare, [...TEST_GIT, "clone", "-q", "--bare", origin.dir, "."]);
  const sha = origin.sha;
  const checkout = cloneAt(bare, sha);

  // The agent's change, as the fix stage would have made it.
  const agentTree = cloneAt(bare, sha);
  (o.change ?? ((d) => writeFiles(d, { "gradle.properties": "guavaVersion=33.7.2-jre\njacksonVersion=2.22.4\n" })))(agentTree);
  const { patch } = makePatch(agentTree, sha);

  const gh = new FakeGitHub({ repo: "o/r" });
  gh.labels.set("vuln-bot", "d73a4a");
  const issue1 = gh.addIssue({ title: issueTitle(F1), body: `Kept text.\n\n${issueBody(F1, { v: 1, id: "CVE-1" }, { kind: "fixable" })}`, labels: ["vuln-bot", RETRY_LABEL] });
  const issue2 = gh.addIssue({ title: issueTitle(F2), body: issueBody(F2, { v: 1, id: "CVE-2" }, { kind: "fixable" }), labels: ["vuln-bot", RETRY_LABEL] });
  // Branches the fake knows are the bare repository's.
  gh.onRequest = () => {
    for (const ref of git(bare, [`--git-dir=${bare}`, "for-each-ref", "--format=%(refname:strip=2)", "refs/heads/"]).stdout.trim().split("\n")) if (ref !== "") gh.branches.add(ref);
  };

  const work = mkdtempSync(join(tmpdir(), "vuln-bot-publish-"));
  const ids = o.ids ?? ["CVE-1", "CVE-2"];
  const numbers = { "CVE-1": issue1.number, "CVE-2": issue2.number };
  const plan: Plan = {
    run: `${RUN_ID}-1`,
    mode: "full",
    scanSha: sha,
    tracker: o.tracker ?? "issues",
    ...(o.tracker === "alerts" ? { alertNumbers: Object.fromEntries([["CVE-1", 71], ["CVE-2", 72]].filter(([id]) => !o.findings?.some((f) => f.id === id && f.dependabot !== undefined))) } : {}),
    fix: { ids, findings: (o.findings ?? [F1, F2]).filter((f) => ids.includes(f.id)) },
    issueNumbers: o.tracker === "alerts" ? {} : o.issueNumbersOverride ? o.issueNumbersOverride(numbers) : numbers,
    retryLabelSeen: o.retryLabelSeen ?? ["CVE-1"],
  };
  writeFileSync(join(work, "plan.json"), JSON.stringify(plan));
  const fixDir = join(work, "fix");
  if (o.session !== "none") {
    mkdirSync(fixDir);
    writeFileSync(join(fixDir, FIX_FILES.session), JSON.stringify(o.session ?? FINISHED));
    writeFileSync(join(fixDir, FIX_FILES.patch), patch);
    const result = o.result ?? { results: [entry("CVE-1", "fixed"), entry("CVE-2", "not-fixed", "No release fixes it; see #7 and @someone.")] };
    if (result !== "") writeFileSync(join(fixDir, FIX_FILES.result), typeof result === "string" ? result : JSON.stringify(result));
  }
  let agentDir: string | undefined;
  if (o.agentSettings !== undefined) {
    agentDir = join(work, "agent");
    writeFiles(agentDir, { "settings.json": JSON.stringify(o.agentSettings) });
  }
  const env: NodeJS.ProcessEnv = {
    VULN_BOT_TOKEN: "ghs_app",
    GITHUB_API_URL: gh.origin,
    GITHUB_RUN_ID: RUN_ID,
    GITHUB_RUN_ATTEMPT: "1",
    VULN_BOT_APP_SLUG: "vuln-bot-app",
    GITHUB_STEP_SUMMARY: join(work, "summary.md"),
  };
  const args = ["--mode", o.mode ?? "full", "--ids", ids.join(","), "--sha", sha, "--repo", "o/r", "--checkout", checkout, "--plan", join(work, "plan.json"), "--fix-dir", fixDir, "--runs-dir", join(work, "runs"), "--run-url", "https://github.test/o/r/actions/runs/4321", ...(agentDir ? ["--agent-dir", agentDir] : [])];
  const err: string[] = [];
  const run = () => runPublishStage(parseOptions(args, {}), { env, io: { stdout: () => {}, stderr: (t) => void err.push(t) }, fetch: gh.fetch, now: () => Date.UTC(2026, 10, 27, 3) });
  const record = () => JSON.parse(readFileSync(join(work, "runs", `${RUN_ID}-1`, "publish.json"), "utf8"));
  const summary = () => readFileSync(env.GITHUB_STEP_SUMMARY!, "utf8");
  return { gh, bare, sha, checkout, work, fixDir, run, record, summary, err, issue1, issue2, env };
}

const marker = (gh: FakeGitHub, n: number) => decodeIssueMarker(gh.issue(n).body);

describe("the outcome table", () => {
  const ids = ["CVE-1", "CVE-2"];
  const ok = () => ({ ok: true as const });
  const outcomes = (fix: Parameters<typeof decideOutcomes>[1], check: Parameters<typeof decideOutcomes>[2] = ok) => decideOutcomes(ids, fix, check).map((x) => `${x.id}:${x.outcome}`);
  const fix = (session: Partial<Session>, result?: FixResult, patch = "diff") => ({ session: { ...FINISHED, ...session }, ...(result ? { result } : {}), patch });
  const both = { results: [entry("CVE-1", "fixed"), entry("CVE-2", "fixed")] };

  test("no fix artifact at all: timed-out", () => assert.deepEqual(outcomes(undefined), ["CVE-1:timed-out", "CVE-2:timed-out"]));
  test("not started, or a config error: none", () => {
    assert.deepEqual(outcomes(fix({ started: false, endedBy: "cancelled" })), ["CVE-1:none", "CVE-2:none"]);
    assert.deepEqual(outcomes(fix({ endedBy: "error", errorKind: "config" })), ["CVE-1:none", "CVE-2:none"]);
  });
  test("a provider or agent error without a tree change: none; with one: timed-out", () => {
    assert.deepEqual(outcomes(fix({ endedBy: "error", errorKind: "provider", treeChanged: false })), ["CVE-1:none", "CVE-2:none"]);
    assert.deepEqual(outcomes(fix({ endedBy: "error", errorKind: "agent", treeChanged: false })), ["CVE-1:none", "CVE-2:none"]);
    assert.deepEqual(outcomes(fix({ endedBy: "error", errorKind: "agent", treeChanged: true })), ["CVE-1:timed-out", "CVE-2:timed-out"]);
  });
  test("cancelled, terminated, killed: timed-out", () => {
    for (const endedBy of ["cancelled", "terminated", "killed"] as const) assert.deepEqual(outcomes(fix({ endedBy }, both)), ["CVE-1:timed-out", "CVE-2:timed-out"]);
  });
  test("finished without a valid result: not-fixed, no result", () => {
    const x = decideOutcomes(ids, { ...fix({}), resultError: "bad" }, ok);
    assert.deepEqual(x.map((y) => [y.outcome, y.reason]), [["not-fixed", "no result (bad)"], ["not-fixed", "no result (bad)"]]);
  });
  test("finished with a valid result: each ID's status; a missing ID is not-fixed, no status", () => {
    const x = decideOutcomes(ids, fix({}, { results: [entry("CVE-1", "fixed")] }), ok);
    assert.deepEqual(x.map((y) => [y.id, y.outcome, y.reason]), [["CVE-1", "pr-opened", "fixed"], ["CVE-2", "not-fixed", "no status"]]);
  });
  test("each check refusing: claims, empty patch, the patch checks", () => {
    assert.deepEqual(outcomes(fix({}, { results: [entry("CVE-9", "fixed")] })), ["CVE-1:refused", "CVE-2:refused"]);
    assert.deepEqual(outcomes(fix({}, both, " \n")), ["CVE-1:refused", "CVE-2:refused"]);
    for (const check of ["size", "gitlink", ".github", "apply"]) {
      const x = decideOutcomes(ids, fix({}, both), () => ({ ok: false, check, reason: "r" }));
      assert.deepEqual(x.map((y) => [y.outcome, y.reason]), [["refused", `check ${check}: r`], ["refused", `check ${check}: r`]]);
    }
  });
  test("no fixed ID: the patch is not needed", () => {
    assert.deepEqual(outcomes(fix({}, { results: [entry("CVE-1", "not-fixed"), entry("CVE-2", "not-fixed")] }, ""), () => ({ ok: false, check: "x", reason: "y" })), ["CVE-1:not-fixed", "CVE-2:not-fixed"]);
  });
});

describe("the publish stage", { timeout: 60_000 }, () => {
  test("full: commit, push, PR with Fixes, labels, attempts recorded, retry label removed only where the plan saw it", async () => {
    const s = setup({ agentSettings: { vulnBot: { reviewers: ["alice"] } } });
    assert.equal(await s.run(), 0, s.err.join(""));
    const branch = branchName(["CVE-1"], RUN_ID);
    assert.equal(s.gh.pulls.length, 1);
    const pr = s.gh.pulls[0]!;
    assert.equal(pr.head, branch);
    assert.equal(pr.base, "main");
    assert.equal(pr.title, "chore(deps): Fix CVE-1");
    assert.deepEqual(pr.body.split("\n").filter((l) => l.startsWith("Fixes ")), [`Fixes #${s.issue1.number}`]);
    assert.deepEqual(decodePrMarker(pr.body), { v: 1, ids: ["CVE-1"], scanSha: s.sha, run: `${RUN_ID}-1` });
    assert.ok(!/#7\b/.test(pr.body.replace(/#​7/g, "")), "the agent's #7 is broken");
    assert.deepEqual(pr.labels, ["vuln-bot", "dependencies", "security"]);
    assert.deepEqual(pr.reviewers, ["alice"]);

    // The commit on the branch: identity, subject, content.
    const log = git(s.bare, [`--git-dir=${s.bare}`, "log", "-1", "--format=%an <%ae>|%cn <%ce>|%s", branch]).stdout.trim();
    assert.equal(log, "vuln-bot-app[bot] <4242+vuln-bot-app[bot]@users.noreply.github.com>|vuln-bot-app[bot] <4242+vuln-bot-app[bot]@users.noreply.github.com>|chore(deps): Fix CVE-1");
    assert.match(git(s.bare, [`--git-dir=${s.bare}`, "show", `${branch}:gradle.properties`]).stdout, /33\.7\.2/);

    assert.deepEqual(marker(s.gh, s.issue1.number)?.lastAttempt, { outcome: "pr-opened", fixText: "CVE-1-fix", pr: pr.number, run: `${RUN_ID}-1`, at: "2026-11-27T03:00:00.000Z" });
    assert.deepEqual(marker(s.gh, s.issue2.number)?.lastAttempt, { outcome: "not-fixed", fixText: "CVE-2-fix", run: `${RUN_ID}-1`, at: "2026-11-27T03:00:00.000Z" });
    assert.match(s.gh.issue(s.issue1.number).comments.at(-1)!, new RegExp(`PR #${pr.number} was opened`));
    assert.match(s.gh.issue(s.issue2.number).comments.at(-1)!, /`not-fixed`[\s\S]*No release fixes it/);
    assert.ok(s.gh.issue(s.issue1.number).body.startsWith("Kept text."), "text outside the block is kept");
    assert.match(s.gh.issue(s.issue1.number).body, new RegExp(`PR #${pr.number} is open`));
    assert.deepEqual(s.gh.issue(s.issue1.number).labels, ["vuln-bot"]);
    assert.deepEqual(s.gh.issue(s.issue2.number).labels, ["vuln-bot", RETRY_LABEL], "not in retryLabelSeen");
    assert.match(s.summary(), /\| CVE-1 \| high \| #\d+ \| recorded pr-opened \(PR #​?\d+\) \| pr-opened \| fixed \|/);
  });

  test("dry-run writes nothing, not even outcomes, and renders the PR body into the summary", async () => {
    const s = setup({ mode: "dry-run" });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.gh.writes(), []);
    assert.equal(git(s.bare, [`--git-dir=${s.bare}`, "for-each-ref", "refs/heads/vuln-bot/"]).stdout, "");
    assert.match(s.summary(), /would record pr-opened/);
    assert.match(s.summary(), /The PR body vuln-bot would open/);
    assert.match(s.record().prBody, /Fixes #\d+/);
  });

  test("a missing fix directory: timed-out recorded for every ID, no PR", async () => {
    const s = setup({ session: "none" });
    assert.equal(await s.run(), 0);
    assert.equal(s.gh.pulls.length, 0);
    assert.equal(marker(s.gh, s.issue1.number)?.lastAttempt?.outcome, "timed-out");
    assert.equal(marker(s.gh, s.issue2.number)?.lastAttempt?.outcome, "timed-out");
  });

  test("an outcome of none records nothing and keeps the retry label", async () => {
    const s = setup({ session: { ...FINISHED, started: false, endedBy: "error", errorKind: "config", treeChanged: false } });
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.gh.writes(), []);
    assert.equal(marker(s.gh, s.issue1.number)?.lastAttempt, undefined);
    assert.ok(s.gh.issue(s.issue1.number).labels.includes(RETRY_LABEL));
  });

  test("a refused patch (.github/) records refused with the check, and opens no PR", async () => {
    const s = setup({ change: (d) => writeFiles(d, { "gradle.properties": "x=1\n", ".github/workflows/ci.yml": "on: pull_request_target\n" }) });
    assert.equal(await s.run(), 0);
    assert.equal(s.gh.pulls.length, 0);
    assert.equal(marker(s.gh, s.issue1.number)?.lastAttempt?.outcome, "refused");
    assert.match(s.gh.issue(s.issue1.number).comments.at(-1)!, /check \.github/);
    assert.deepEqual(s.gh.issue(s.issue1.number).labels, ["vuln-bot"], "an attempt was recorded, so the label goes");
  });

  test("adopting an open PR that names the same fixed IDs", async () => {
    const s = setup();
    const open = s.gh.addPull({ head: "vuln-bot/older-1", body: `Fixes #${s.issue1.number}\n${encodePrMarker({ v: 1, ids: ["CVE-1"], scanSha: s.sha, run: "1-1" })}` });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(s.gh.pulls.length, 1, "no new PR");
    assert.equal(marker(s.gh, s.issue1.number)?.lastAttempt?.pr, open.number);
    assert.equal(s.record().adoptedPr, open.number);
  });

  test("force-pushing only this run's own branch when it exists without a PR", async () => {
    const s = setup();
    const branch = branchName(["CVE-1"], RUN_ID);
    git(s.bare, [`--git-dir=${s.bare}`, "branch", branch, s.sha]);
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(s.gh.pulls.length, 1);
    assert.match(git(s.bare, [`--git-dir=${s.bare}`, "show", `${branch}:gradle.properties`]).stdout, /33\.7\.2/);
  });

  test("a rejected push records refused with the reason, and fails the job", async () => {
    const s = setup();
    git(s.checkout, ["remote", "set-url", "origin", join(s.work, "no-such-remote")]);
    assert.equal(await s.run(), 1);
    assert.equal(s.gh.pulls.length, 0);
    assert.equal(marker(s.gh, s.issue1.number)?.lastAttempt?.outcome, "refused");
    assert.match(s.gh.issue(s.issue1.number).comments.at(-1)!, /push rejected/);
  });

  test("the issue body is re-read just before writing it", async () => {
    const s = setup();
    const before = s.gh.onRequest!;
    s.gh.onRequest = (r) => {
      before(r);
      if (r.method === "GET" && r.path === `/repos/o/r/issues/${s.issue1.number}`) {
        const issue = s.gh.issue(s.issue1.number);
        if (!issue.body.startsWith("Edited")) issue.body = `Edited by a person.\n\n${issue.body}`;
      }
    };
    assert.equal(await s.run(), 0);
    assert.ok(s.gh.issue(s.issue1.number).body.startsWith("Edited by a person."));
    assert.equal(marker(s.gh, s.issue1.number)?.lastAttempt?.outcome, "pr-opened");
  });

  test("an issue number in plan.json that is not that ID's bot issue gets no Fixes line", async () => {
    const victim = { n: 0 };
    const s = setup({
      issueNumbersOverride: (n) => {
        victim.n = n["CVE-2"]!;
        return { ...n, "CVE-1": n["CVE-2"]! };
      },
    });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.gh.pulls[0]!.body.split("\n").filter((l) => l.startsWith("Fixes ")), []);
    assert.equal(marker(s.gh, victim.n)?.lastAttempt?.outcome, "not-fixed", "CVE-2's own record only");
    assert.deepEqual(s.record().droppedIssueNumbers, ["CVE-1"]);
  });

  test("a missing App slug in full mode fails before any write to the branch", async () => {
    const s = setup();
    delete s.env.VULN_BOT_APP_SLUG;
    assert.equal(await s.run(), 1);
    assert.equal(s.gh.pulls.length, 0);
    assert.equal(marker(s.gh, s.issue1.number)?.lastAttempt, undefined, "nothing recorded: tried again next run");
    assert.match(s.summary(), /VULN_BOT_APP_SLUG/);
  });

  test("issues mode publishes nothing", async () => {
    const s = setup({ mode: "issues" });
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.gh.requests, []);
  });
});

describe("Dependabot's changes", () => {
  const taken: Finding = { ...F1, severity: "low", dependabot: { alerts: ["https://elsewhere.test/x/security/dependabot/8"], alone: true, update: { prs: [42], from: "7.8.5", to: "7.8.6", files: ["ui/package-lock.json"] } } };
  const done = (to = "7.8.6") => ({ ...entry("CVE-1", "fixed"), to });
  const outcomes = (session: Partial<Session>, results: FixResult["results"]) =>
    decideOutcomes(["CVE-1", "CVE-2"], { session: { ...FINISHED, ...session }, result: { results }, patch: "diff" }, () => ({ ok: true }), [taken, F2]).map((x) => x.outcome);

  test("V-1: it counts when the agent's session failed on another ID", () => assert.deepEqual(outcomes({ endedBy: "cancelled" }, [done()]), ["pr-opened", "timed-out"]));
  test("W-5: another version is the agent's work, so it counts only when the session finished", () => {
    assert.deepEqual(outcomes({}, [done("7.8.7"), entry("CVE-2", "fixed")]), ["pr-opened", "pr-opened"]);
    assert.deepEqual(outcomes({ endedBy: "cancelled" }, [done("7.8.7")]), ["timed-out", "timed-out"]);
  });

  test("the PR body names Dependabot's PRs, and links the alert on this repository", async () => {
    const s = setup({ tracker: "alerts", mode: "dry-run", findings: [taken, F2], result: { results: [done(), entry("CVE-2", "fixed")] } });
    assert.equal(await s.run(), 0, s.err.join(""));
    const body = s.record().prBody as string;
    assert.match(body, /changes from #42, which Dependabot can close/);
    assert.match(body, /\[alert\]\(https:\/\/github\.com\/o\/r\/security\/dependabot\/8\)/);
    assert.match(body, /### Notes\n/);
    assert.doesNotMatch(body, /elsewhere/);
  });
});

describe("image updates", () => {
  const ID = "IMAGE:GRAFANA:12.4.14";
  const image = (edit: "plain" | "agent"): Finding => ({
    ...F1,
    id: ID,
    libraries: [],
    image: { ref: "g:12.4.14", repository: "docker.io/grafana/grafana", tag: "12.4.14", digest: "sha256:1", component: "grafana", vulnerabilities: [], target: { from: "12.4.14", to: "12.4.17", level: "patch", via: "tag", edit, tags: [], digest: "sha256:2", clears: ["CVE-9"], remaining: 3 } },
  });
  const done = (to = "12.4.17") => ({ ...entry(ID, "fixed"), to });
  const outcomes = (session: Partial<Session>, results: FixResult["results"], edit: "plain" | "agent" = "plain") =>
    decideOutcomes(["CVE-1", ID], { session: { ...FINISHED, ...session }, result: { results }, patch: "diff" }, () => ({ ok: true }), [F1, image(edit)]).map((x) => x.outcome);

  test("plain code's update counts when the agent's session failed; the other IDs follow the table", () => {
    assert.deepEqual(outcomes({ endedBy: "cancelled" }, [done()]), ["timed-out", "pr-opened"]);
    assert.deepEqual(outcomes({ endedBy: "error", errorKind: "provider", treeChanged: false }, [done()]), ["none", "pr-opened"]);
  });
  test("an update that needed the agent does not", () => assert.deepEqual(outcomes({ endedBy: "error", errorKind: "agent" }, [done()], "agent"), ["timed-out", "timed-out"]));
  test("no agent needed: the result decides", () => {
    assert.deepEqual(decideOutcomes([ID], { session: { started: false, agent: false, treeChanged: true, endedBy: "finished", wallMs: 0, toolCalls: 0 }, result: { results: [done()] }, patch: "diff" }, () => ({ ok: true }), [image("plain")]).map((x) => x.outcome), ["pr-opened"]);
  });
  test("another version than the plan chose: everything is refused", () => assert.deepEqual(outcomes({}, [entry("CVE-1", "fixed"), done("13.0.0")]), ["refused", "refused"]));

  test("the PR body names the update and the scanned digest", () => {
    const body = prBody([done()], [image("plain")], { [ID]: 7 }, { v: 1, ids: [ID], scanSha: "a".repeat(40), run: "1-1" });
    assert.match(body, /### Image updates/);
    assert.match(body, /\| grafana \| .*12.4.17.* \| {2}\| 1 \| 3 \| .*2 \|/);
    assert.match(body, /^Fixes #7$/m);
    assert.match(body, /### Notes\n/);
  });
  test("a long PR title is cut below GitHub's limit", () => {
    const ids = Array.from({ length: 20 }, (_, i) => `IMAGE:SOME-IMAGE-${i}:1.2.3`);
    assert.ok(prSubject("chore(deps):", ids).length <= 200);
    assert.match(prSubject("chore(deps):", ids), / and \d+ more$/);
    assert.equal(prSubject("x:", ["B", "A"]), "x: Fix A, B");
  });
});

describe("publish with the alerts tracker (T-6, T-7)", () => {
  const attempts = (gh: FakeGitHub) => JSON.parse(gh.files.get("vuln-bot-state:attempts.json") ?? "null");

  test("opens the PR with alert links, records every attempt in one new branch, and touches no issue", async () => {
    const s = setup({ tracker: "alerts" });
    const before = s.gh.issues.map((i) => ({ ...i, comments: [...i.comments], labels: [...i.labels] }));
    assert.equal(await s.run(), 0, s.err.join(""));
    const pull = s.gh.pulls[0]!;
    assert.match(pull.body, /\[alert\]\(https:\/\/github\.com\/o\/r\/security\/code-scanning\/71\)/);
    assert.doesNotMatch(pull.body, /Fixes #/);
    assert.deepEqual(decodePrMarker(pull.body)?.ids, ["CVE-1"]);
    const file = attempts(s.gh);
    assert.deepEqual(file.attempts["CVE-1"], { outcome: "pr-opened", fixText: "CVE-1-fix", pr: pull.number, run: "4321-1", at: "2026-11-27T03:00:00.000Z" });
    assert.equal(file.attempts["CVE-2"].outcome, "not-fixed");
    assert.match(file.attempts["CVE-2"].note, /No release fixes it/);
    assert.deepEqual(s.gh.issues, before);
    assert.ok(!s.gh.requests.some((r) => r.path === "/graphql"));
    assert.match(s.summary(), /\| CVE-1 \| high \| 71 \| recorded pr-opened \(PR #\u200b?\d+\)/);
  });

  test("keeps the attempts of other IDs", async () => {
    const s = setup({ tracker: "alerts" });
    const other = { outcome: "refused", fixText: "x", run: "1-1", at: "t", note: "n" };
    s.gh.branches.add("vuln-bot-state");
    s.gh.files.set("vuln-bot-state:attempts.json", JSON.stringify({ v: 1, attempts: { "CVE-0": other } }));
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(Object.keys(attempts(s.gh).attempts), ["CVE-0", "CVE-1", "CVE-2"]);
    assert.deepEqual(attempts(s.gh).attempts["CVE-0"], other);
  });

  test("an open bot PR for the same IDs is adopted, whatever its author did to the title", async () => {
    const s = setup({ tracker: "alerts" });
    const pull = s.gh.addPull({ head: "vuln-bot/abc-1", body: `x\n${encodePrMarker({ v: 1, ids: ["CVE-1"], scanSha: s.sha, run: "1-1" })}` });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(s.gh.pulls.length, 1);
    assert.equal(attempts(s.gh).attempts["CVE-1"].pr, pull.number);
  });

  test("an attempt that cannot be written fails the job, and the PR stays", async () => {
    const s = setup({ tracker: "alerts" });
    s.gh.faults.push({ method: "POST", path: /\/git\/refs$/, status: 403, body: { message: "rule" } });
    assert.equal(await s.run(), 1);
    assert.equal(s.gh.pulls.length, 1);
    assert.match(s.record().failures.join(), /attempts\.json on vuln-bot-state.*rule/);
    assert.match(s.summary(), /failed to record/);
  });

  test("dry-run writes nothing", async () => {
    const s = setup({ tracker: "alerts", mode: "dry-run" });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.gh.writes(), []);
    assert.match(s.record().prBody, /code-scanning\/71/);
  });
});
