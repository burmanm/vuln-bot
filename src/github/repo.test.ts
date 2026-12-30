import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { encodeIssueMarker } from "../core/markers.ts";
import { GitHubApiError, GitHubClient } from "./client.ts";
import { FakeGitHub } from "./fake.ts";
import { Repo } from "./repo.ts";
import type { Attempt } from "../core/schemas.ts";

function setup() {
  const gh = new FakeGitHub();
  const client = new GitHubClient({ token: "ghs_test", apiUrl: gh.origin, fetch: gh.fetch, sleep: async () => {}, retry: { baseDelayMs: 0 } });
  return { gh, repo: new Repo(client, gh.repo) };
}
const marker = (id: string) => encodeIssueMarker({ v: 1, id });

describe("listBotIssues", () => {
  test("pages through GraphQL and decodes markers", async () => {
    const { gh, repo } = setup();
    gh.pageSize = 2;
    for (let i = 0; i < 5; i++) gh.addIssue({ title: `[vuln-bot] CVE-${i} (high) in a.jar`, body: `x\n${marker(`CVE-${i}`)}` });
    gh.addIssue({ title: "not ours", body: "x", labels: ["bug"] });
    const issues = await repo.listBotIssues();
    assert.deepEqual(issues.map((i) => i.marker?.id), ["CVE-0", "CVE-1", "CVE-2", "CVE-3", "CVE-4"]);
    assert.equal(gh.requests.filter((r) => r.path === "/graphql").length, 3);
  });

  test("latestPr is the highest-numbered PR from a vuln-bot/ branch; others are ignored", async () => {
    const { gh, repo } = setup();
    const issue = gh.addIssue({ title: "[vuln-bot] CVE-1 (high) in a.jar", body: marker("CVE-1") });
    gh.addPull({ head: "vuln-bot/aaa-1", body: `Fixes #${issue.number}`, state: "closed" });
    const merged = gh.addPull({ head: "vuln-bot/bbb-2", body: `Fixes #${issue.number}`, state: "closed", merged: true });
    gh.addPull({ head: "someone/else", body: `Fixes #${issue.number}` });
    gh.addPull({ head: "vuln-bot/ccc-3", body: "Refs only" });
    const [got] = await repo.listBotIssues();
    assert.deepEqual(got!.latestPr, { number: merged.number, state: "MERGED", merged: true, mergeable: "MERGEABLE", headRef: "vuln-bot/bbb-2" });
    assert.deepEqual(got!.botPrs.map((p) => p.number), [merged.number, merged.number - 1]);
  });
});

describe("writes and their probes", () => {
  test("createIssue after an afterEffect failure creates exactly one issue", async () => {
    const { gh, repo } = setup();
    gh.faults.push({ method: "POST", path: /\/issues$/, status: 502, afterEffect: true });
    const n = await repo.createIssue({ id: "cve-1", title: "[vuln-bot] CVE-1 (high) in a.jar", body: `x\n${marker("CVE-1")}`, labels: ["vuln-bot"] });
    assert.equal(gh.issues.length, 1);
    assert.equal(n, gh.issues[0]!.number);
  });

  test("createIssue after a network failure before the effect retries and creates one", async () => {
    const { gh, repo } = setup();
    gh.faults.push({ method: "POST", path: /\/issues$/, status: 0, network: true });
    await repo.createIssue({ id: "CVE-1", title: "t", body: marker("CVE-1"), labels: ["vuln-bot"] });
    assert.equal(gh.issues.length, 1);
  });

  test("createPr after an afterEffect failure opens exactly one PR", async () => {
    const { gh, repo } = setup();
    gh.branches.add("vuln-bot/abc-1");
    gh.faults.push({ method: "POST", path: /\/pulls$/, status: 500, afterEffect: true });
    const pr = await repo.createPr({ head: "vuln-bot/abc-1", base: "main", title: "t", body: "b" });
    assert.equal(gh.pulls.length, 1);
    assert.equal(pr.number, gh.pulls[0]!.number);
  });

  test("a comment is not retried after an ambiguous failure", async () => {
    const { gh, repo } = setup();
    const issue = gh.addIssue({ title: "t", body: "b" });
    gh.faults.push({ method: "POST", path: /\/comments$/, status: 502, afterEffect: true });
    await assert.rejects(repo.comment(issue.number, "hello"), GitHubApiError);
    assert.equal(issue.comments.length, 1, "it took effect once, and was not repeated");
  });

  test("a 422 from a label counts as success", async () => {
    const { gh, repo } = setup();
    gh.labels.set("vuln-bot", "d73a4a");
    await repo.ensureLabels(["vuln-bot", "vuln-bot/retry-update"]);
    assert.equal(gh.labels.get("vuln-bot/retry-update"), "fbca04");
    await repo.ensureLabels(["vuln-bot/retry-update"]);
  });

  test("removing a label that is not there counts as success", async () => {
    const { gh, repo } = setup();
    const issue = gh.addIssue({ title: "t", body: "b", labels: ["vuln-bot", "vuln-bot/retry-update"] });
    await repo.removeLabel(issue.number, "vuln-bot/retry-update");
    await repo.removeLabel(issue.number, "vuln-bot/retry-update");
    assert.deepEqual(gh.issue(issue.number).labels, ["vuln-bot"]);
  });

  test("issue state, title and body", async () => {
    const { gh, repo } = setup();
    const issue = gh.addIssue({ title: "t", body: "b" });
    await repo.setIssueState(issue.number, "closed");
    assert.equal(gh.issue(issue.number).state, "closed");
    await repo.setIssueState(issue.number, "open", { body: "new" });
    assert.equal(gh.issue(issue.number).body, "new");
    assert.deepEqual(await repo.getIssue(issue.number), { number: issue.number, state: "open", title: "t", body: "new" });
  });

  test("branches, the default branch, the bot user", async () => {
    const { gh, repo } = setup();
    gh.branches.add("vuln-bot/abc-1");
    assert.equal(await repo.branchExists("vuln-bot/abc-1"), true);
    assert.equal(await repo.branchExists("vuln-bot/abc-2"), false);
    assert.equal(await repo.getDefaultBranch(), "main");
    assert.equal(await repo.getBotUserId("vuln-bot-app"), 4242);
    await assert.rejects(repo.getBotUserId("bad slug"), /invalid App slug/);
  });
});

describe("the alerts tracker's operations", () => {
  const attempt = (over: Partial<Attempt> = {}): Attempt => ({ outcome: "not-fixed", fixText: "x", run: "1-1", at: "t", ...over });

  test("bot PRs: open ones by branch, never a fork's, and recorded ones in any state", async () => {
    const { gh, repo } = setup();
    const open = gh.addPull({ head: "vuln-bot/a-1", body: "" });
    gh.addPull({ head: "vuln-bot/b-1", body: "", fork: "someone/r" });
    gh.addPull({ head: "feature", body: "" });
    const merged = gh.addPull({ head: "vuln-bot/c-1", body: "", state: "closed", merged: true, mergeable: "UNKNOWN" });
    const closed = gh.addPull({ head: "vuln-bot/d-1", body: "", state: "closed" });
    assert.deepEqual((await repo.listBotPulls()).map((p) => p.number), [open.number]);
    assert.deepEqual((await repo.listBotPulls([merged.number, closed.number, open.number])).map((p) => [p.number, p.state]), [[closed.number, "CLOSED"], [merged.number, "MERGED"], [open.number, "OPEN"]]);
  });

  test("no analysis yet reads as no alerts; no Advanced Security is an error", async () => {
    const { gh, repo } = setup();
    assert.deepEqual(await repo.listScanningAlerts("vuln-bot", "dismissed"), []);
    gh.faults.push({ method: "GET", path: /code-scanning\/alerts$/, status: 403, body: { message: "Advanced Security must be enabled" } });
    await assert.rejects(repo.listScanningAlerts("vuln-bot", "dismissed"), /Advanced Security/);
  });

  test("attempts: none, then a new branch, then merged into the file", async () => {
    const { gh, repo } = setup();
    assert.deepEqual(await repo.readAttempts(), {});
    await repo.recordAttempts({ "CVE-1": attempt() });
    assert.deepEqual(await repo.readAttempts(), { "CVE-1": attempt() });
    await repo.recordAttempts({ "CVE-2": attempt({ note: "é".repeat(200) }) });
    await repo.recordAttempts({ "CVE-1": attempt({ outcome: "refused" }) });
    assert.deepEqual(await repo.readAttempts(), { "CVE-1": attempt({ outcome: "refused" }), "CVE-2": attempt({ note: "é".repeat(200) }) });
    assert.equal(gh.requests.filter((r) => r.path.endsWith("/git/refs")).length, 1);
  });

  test("attempts: a write in between is kept", async () => {
    const { gh, repo } = setup();
    await repo.recordAttempts({ "CVE-1": attempt() });
    let raced = false;
    gh.onRequest = (r) => {
      if (r.method !== "PUT" || raced) return;
      raced = true;
      gh.files.set("vuln-bot-state:attempts.json", JSON.stringify({ v: 1, attempts: { "CVE-9": attempt() } }));
    };
    await repo.recordAttempts({ "CVE-2": attempt() });
    assert.deepEqual(Object.keys(await repo.readAttempts()), ["CVE-2", "CVE-9"]);
  });

  test("attempts: a damaged file is an error, not an empty one", async () => {
    const { gh, repo } = setup();
    gh.branches.add("vuln-bot-state");
    for (const bad of ["{", "[]", JSON.stringify({ v: 2, attempts: {} })]) {
      gh.files.set("vuln-bot-state:attempts.json", bad);
      await assert.rejects(repo.readAttempts(), /attempts\.json on vuln-bot-state/);
      await assert.rejects(repo.recordAttempts({ "CVE-1": attempt() }), /attempts\.json on vuln-bot-state/);
      assert.equal(gh.files.get("vuln-bot-state:attempts.json"), bad);
    }
  });
});
