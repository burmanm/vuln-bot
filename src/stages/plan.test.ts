import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";
import { parseOptions } from "../config.ts";
import { decodeIssueMarker, encodeIssueMarker } from "../core/markers.ts";
import { RETRY_LABEL } from "../core/render.ts";
import type { Plan } from "../core/schemas.ts";
import { FakeGitHub } from "../github/fake.ts";
import { writeFiles } from "../testing/git-repo.ts";
import { alert } from "../testing/dependabot.ts";
import { type FakeImageTools, fakeImageTools } from "../testing/image-tools.ts";
import { runPlanStage } from "./plan.ts";

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "..", "sources", "fixtures");
const CHECKOUT = "/home/runner/work/cassandra-sidecar/cassandra-sidecar";
const SHA = "e".repeat(40);

function setup(extra: string[] = [], report = join(FIXTURES, "mend-small.json"), tools?: FakeImageTools) {
  const gh = new FakeGitHub({ repo: "o/r" });
  const work = mkdtempSync(join(tmpdir(), "vuln-bot-plan-"));
  const env: NodeJS.ProcessEnv = {
    VULN_BOT_TOKEN: "ghs_test",
    GITHUB_API_URL: gh.origin,
    GITHUB_RUN_ID: "555",
    GITHUB_RUN_ATTEMPT: "1",
    GITHUB_OUTPUT: join(work, "output"),
    GITHUB_STEP_SUMMARY: join(work, "summary.md"),
  };
  const args = ["--repo", "o/r", "--sha", SHA, "--checkout", CHECKOUT, "--report", report, "--runs-dir", join(work, "runs"), "--run-url", "https://github.test/o/r/actions/runs/555", ...extra];
  const err: string[] = [];
  const run = () => runPlanStage(parseOptions(args, {}), { env, io: { stdout: () => {}, stderr: (t) => void err.push(t) }, fetch: gh.fetch, now: () => Date.UTC(2026, 10, 27, 2, 23) }, tools);
  const outputs = () =>
    Object.fromEntries(
      (existsSync(env.GITHUB_OUTPUT!) ? readFileSync(env.GITHUB_OUTPUT!, "utf8") : "")
        .trim()
        .split("\n")
        .filter((l) => l !== "")
        .map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]),
    );
  const plan = (): Plan => JSON.parse(readFileSync(join(work, "runs", "plan.json"), "utf8"));
  const record = () => JSON.parse(readFileSync(join(work, "runs", "555-1", "plan.json"), "utf8"));
  return { gh, work, env, run, outputs, plan, record, err };
}

describe("the plan stage", () => {
  test("full: opens one issue per High/Critical ID, writes plan.json and the outputs", async () => {
    const s = setup(["--mode", "full"]);
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.gh.issues.map((i) => i.title).sort(), ["[vuln-bot] CVE-2026-102554 (high) in guava-33.4.8-jre.jar", "[vuln-bot] CVE-2026-110879 (critical) in jackson-databind-2.22.3.jar"]);
    for (const i of s.gh.issues) {
      assert.deepEqual(i.labels, ["vuln-bot"]);
      assert.equal(i.comments.length, 1);
      assert.ok(decodeIssueMarker(i.body));
    }
    assert.deepEqual([...s.gh.labels.keys()].sort(), ["vuln-bot", RETRY_LABEL].sort());
    const plan = s.plan();
    assert.deepEqual(plan.fix.ids, ["CVE-2026-102554", "CVE-2026-110879"]);
    assert.equal(plan.mode, "full");
    assert.equal(plan.scanSha, SHA);
    assert.equal(plan.run, "555-1");
    assert.deepEqual(Object.keys(plan.issueNumbers).sort(), plan.fix.ids);
    assert.deepEqual(s.outputs(), { mode: "full", ids: "CVE-2026-102554,CVE-2026-110879", "has-fix-work": "true" });
    assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), /\| CVE-2026-110879 \| critical \| #\d+ \| open-issue \| done \|/);
    assert.equal(s.record().scan.trees, 3);

    // A second run changes nothing (E2E step 2).
    const before = s.gh.writes().length;
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.gh.writes().slice(before).map((r) => r.path), ["/repos/o/r/labels", "/repos/o/r/labels"]);
  });

  test("dry-run writes nothing to GitHub, and still writes the plan", async () => {
    const s = setup(["--mode", "dry-run"]);
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.gh.writes(), []);
    assert.deepEqual(s.plan().fix.ids, ["CVE-2026-102554", "CVE-2026-110879"]);
    assert.deepEqual(s.plan().issueNumbers, {});
    assert.equal(s.outputs()["has-fix-work"], "true");
    assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), /open-issue \| skipped \| dry-run: reported at critical/);
  });

  test("--on-default-branch false forces dry-run", async () => {
    const s = setup(["--mode", "full", "--on-default-branch", "false"]);
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.gh.writes(), []);
    assert.equal(s.plan().mode, "dry-run");
    assert.equal(s.outputs().mode, "dry-run");
    assert.match(s.err.join(""), /not on the default branch/);
  });

  test("issues mode: issues written, no fix work", async () => {
    const s = setup(["--mode", "issues"]);
    assert.equal(await s.run(), 0);
    assert.equal(s.gh.issues.length, 2);
    assert.deepEqual(s.plan().fix.ids, []);
    assert.equal(s.outputs()["has-fix-work"], "false");
  });

  test("an unusable scan writes nothing and exits 1", async () => {
    for (const report of ["mend-empty.json", "mend-not-json.txt", "missing.json"]) {
      const s = setup(["--mode", "full"], join(FIXTURES, report));
      s.gh.addIssue({ title: "[vuln-bot] CVE-1 (high) in a.jar", body: encodeIssueMarker({ v: 1, id: "CVE-1" }) });
      assert.equal(await s.run(), 1, report);
      assert.deepEqual(s.gh.requests, [], "not even a read");
      assert.equal(existsSync(join(s.work, "runs", "plan.json")), false);
      assert.equal(s.outputs()["has-fix-work"], "false");
      assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), /the scan is not usable/);
      assert.equal(s.record().exitCode, 1);
    }
  });

  test("a failed comment is recorded, the other actions go on, and the exit code is 1 (R-3)", async () => {
    const s = setup(["--mode", "full"]);
    s.gh.faults.push({ method: "POST", path: /\/issues\/\d+\/comments$/, status: 403 });
    assert.equal(await s.run(), 1);
    assert.equal(s.gh.issues.length, 2, "both issues opened");
    const failed = s.record().results.filter((r: { outcome: string }) => r.outcome === "failed");
    assert.equal(failed.length, 1);
    assert.match(failed[0].error, /403/);
    assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), /write\(s\) failed/);
  });

  test("a failed open drops that ID from the fix work", async () => {
    const s = setup(["--mode", "full"]);
    s.gh.faults.push({ method: "POST", path: /\/repos\/o\/r\/issues$/, status: 422 });
    assert.equal(await s.run(), 1);
    assert.equal(s.plan().fix.ids.length, 1);
  });

  test("retryLabelSeen and the ID list are written", async () => {
    const s = setup(["--mode", "full", "--ids", "CVE-2026-102554"]);
    const marker = encodeIssueMarker({ v: 1, id: "CVE-2026-102554", lastAttempt: { outcome: "not-fixed", fixText: "x", run: "1-1", at: "t" } });
    const labelled = s.gh.addIssue({ title: "[vuln-bot] CVE-2026-102554 (high) in guava-33.4.8-jre.jar", body: `b\n${marker}`, labels: ["vuln-bot", RETRY_LABEL] });
    assert.equal(await s.run(), 0);
    const plan = s.plan();
    assert.deepEqual(plan.retryLabelSeen, ["CVE-2026-102554"]);
    assert.deepEqual(plan.fix.ids, ["CVE-2026-102554"]);
    assert.deepEqual(plan.issueNumbers, { "CVE-2026-102554": labelled.number });
    assert.equal(s.gh.issues.length, 1, "the other ID is left alone");
  });

  test("closes an issue no longer reported, and reopens one reported again", async () => {
    const s = setup(["--mode", "issues"]);
    const gone = s.gh.addIssue({ title: "[vuln-bot] CVE-1 (high) in a.jar", body: encodeIssueMarker({ v: 1, id: "CVE-1" }) });
    const back = s.gh.addIssue({ title: "[vuln-bot] CVE-2026-102554 (high) in guava-33.4.8-jre.jar", body: encodeIssueMarker({ v: 1, id: "CVE-2026-102554" }), state: "closed" });
    assert.equal(await s.run(), 0);
    assert.equal(s.gh.issue(gone.number).state, "closed");
    assert.match(s.gh.issue(gone.number).comments[0]!, /no longer reported/);
    assert.equal(s.gh.issue(back.number).state, "open");
    assert.match(s.gh.issue(back.number).body, /vuln-bot:status/);
  });
});

test("plan.json goes to --plan when given", async () => {
  const s = setup(["--mode", "dry-run"]);
  const file = join(s.work, "elsewhere", "plan.json");
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, "old");
  const args = ["--repo", "o/r", "--sha", SHA, "--checkout", CHECKOUT, "--report", join(FIXTURES, "mend-small.json"), "--runs-dir", join(s.work, "runs"), "--plan", file];
  assert.equal(await runPlanStage(parseOptions(args, {}), { env: s.env, io: { stdout: () => {}, stderr: () => {} }, fetch: s.gh.fetch }), 0);
  assert.equal((JSON.parse(readFileSync(file, "utf8")) as Plan).mode, "dry-run");
});

describe("the plan stage with images", () => {
  const repo = "docker.io/grafana/grafana";
  function withImages(images: Parameters<typeof fakeImageTools>[0], mode = "full") {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-plan-img-"));
    writeFiles(dir, {
      "images.txt": `${repo}:12.4.14\n`,
      "agent/settings.json": JSON.stringify({ vulnBot: { images: { components: { grafana: { images: [repo], tags: [{ file: "values.yaml", path: "tag" }], patch: "tag", minor: "none" } } } } }),
    });
    return setup(["--mode", mode, "--images", join(dir, "images.txt"), "--agent-dir", join(dir, "agent")], undefined, fakeImageTools(images));
  }

  test("an image gets one issue with its CVEs and update, and is fix work next to Mend's IDs", async () => {
    const s = withImages({ [`${repo}:12.4.14`]: ["CVE-2026-1", "CVE-2026-2"], [`${repo}:12.4.17`]: ["CVE-2026-2"] });
    assert.equal(await s.run(), 0, s.err.join(""));
    const issue = s.gh.issues.find((i) => i.title.includes("IMAGE:"))!;
    assert.equal(issue.title, `[vuln-bot] IMAGE:GRAFANA:12.4.14 (high) in ${repo}`);
    assert.match(issue.body, /clears 1 of the 2 below and adds none; 1 remain/);
    assert.match(issue.body, /\| CVE.2026.1 \| high \| openssl/);
    assert.doesNotMatch(issue.body + issue.comments.join(), /Mend/);
    assert.equal(decodeIssueMarker(issue.body)?.id, "IMAGE:GRAFANA:12.4.14");
    assert.deepEqual(s.plan().fix.ids, ["CVE-2026-102554", "CVE-2026-110879", "IMAGE:GRAFANA:12.4.14"]);
    assert.equal(s.plan().fix.findings[2]!.image?.target?.to, "12.4.17");
    assert.equal(s.record().images.scanned[0].outcome, "update to 12.4.17");
  });

  test("an image that cannot be scanned: no issue changes, not even for Mend's findings", async () => {
    const s = withImages({ [`${repo}:12.4.14`]: "error" });
    assert.equal(await s.run(), 1);
    assert.equal(s.gh.issues.length, 0);
    assert.match(s.record().scan.reason, /could not be scanned/);
    assert.equal(s.outputs()["has-fix-work"], "false");
  });

  test("--ids takes an image's ID", () => assert.deepEqual(parseOptions(["--ids", "image:grafana:12.4.14"], {}).ids, ["IMAGE:GRAFANA:12.4.14"]));
});

describe("the plan stage with repository settings", () => {
  function withSettings(vulnBot: unknown, extra: string[] = []) {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-plan-settings-"));
    writeFiles(dir, { "settings.json": JSON.stringify({ vulnBot }) });
    return setup(["--mode", "full", "--agent-dir", dir, ...extra]);
  }

  test("S-2: the configured labels go on every new issue", async () => {
    const s = withSettings({ issueLabels: ["cve"] });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(s.gh.issues.length, 2);
    for (const i of s.gh.issues) assert.deepEqual(i.labels, ["vuln-bot", "cve"]);
  });

  test("S-3: Dependabot alerts are read page by page, merged by ID, and become fix work", async () => {
    const s = withSettings({ dependabot: true });
    s.gh.pageSize = 1;
    s.gh.dependabotAlerts = [alert({ cve: "CVE-2026-1" }), alert({ cve: "CVE-2026-102554", pkg: "com.google.guava:guava", version: "33.4.8-jre", patched: "33.7.2" })];
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.plan().fix.ids, ["CVE-2026-1", "CVE-2026-102554", "CVE-2026-110879"]);
    assert.equal(s.gh.issues.length, 3, "one issue for the ID both report");
    assert.deepEqual(s.record().dependabot, { alerts: 2, ids: ["CVE-2026-1", "CVE-2026-102554"] });

    const before = s.gh.writes().length;
    assert.equal(await s.run(), 0);
    assert.ok(s.gh.writes().slice(before).every((r) => r.path.endsWith("/labels")), "a second run changes nothing");
  });

  test("S-3: alerts that cannot be read: no issue changes, not even for Mend's findings", async () => {
    const s = withSettings({ dependabot: true });
    s.gh.addIssue({ title: "[vuln-bot] CVE-1 (high) in a.jar", body: encodeIssueMarker({ v: 1, id: "CVE-1" }) });
    s.gh.faults.push({ method: "GET", path: /dependabot\/alerts$/, status: 403, body: { message: "Resource not accessible by integration" } });
    assert.equal(await s.run(), 1);
    assert.deepEqual(s.gh.writes(), []);
    assert.match(s.record().scan.reason, /vulnerability-alerts: read.*not accessible/);
  });

  test("the alerts are not asked for unless the setting is on", async () => {
    const s = setup(["--mode", "full"]);
    assert.equal(await s.run(), 0);
    assert.ok(!s.gh.requests.some((r) => r.path.includes("dependabot")));
  });

  test("S-1: images.severity decides which of an image's IDs count", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-plan-imgsev-"));
    writeFiles(dir, { "images.txt": "docker.io/a/b:1.0.0\n", "agent/settings.json": JSON.stringify({ vulnBot: { images: { severity: "critical" } } }) });
    // The fake reports every ID at 7.5, which is high.
    const s = setup(["--mode", "full", "--severity", "low", "--images", join(dir, "images.txt"), "--agent-dir", join(dir, "agent")], undefined, fakeImageTools({ "docker.io/a/b:1.0.0": ["CVE-2026-1"] }));
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.ok(!s.gh.issues.some((i) => i.title.includes("IMAGE:")));
    assert.equal(s.record().imageSeverity, "critical");
  });
});
