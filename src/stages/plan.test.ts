import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";
import { parseOptions } from "../config.ts";
import { decodeIssueMarker, encodeIssueMarker, encodePrMarker } from "../core/markers.ts";
import { RETRY_LABEL } from "../core/render.ts";
import type { Plan } from "../core/schemas.ts";
import { FakeGitHub } from "../github/fake.ts";
import { alert, bumpMessage, lockfile } from "../testing/dependabot.ts";
import { makeRepo, writeFiles } from "../testing/git-repo.ts";
import { type FakeImageTools, fakeImageTools } from "../testing/image-tools.ts";
import { git, makePatch } from "./patch.ts";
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
  const run = () => runPlanStage(parseOptions(args, {}), { env, io: { stdout: () => {}, stderr: (t) => void err.push(t) }, fetch: gh.fetch, sleep: async () => {}, now: () => Date.UTC(2026, 10, 27, 2, 23) }, tools);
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

describe("the plan stage with the alerts tracker", () => {
  const GUAVA = "CVE-2026-102554";
  const JACKSON = "CVE-2026-110879";
  function withAlerts(vulnBot: Record<string, unknown> = {}, extra: string[] = [], report?: string) {
    const dir = mkdtempSync(join(tmpdir(), "vuln-bot-plan-alerts-"));
    writeFiles(dir, { "settings.json": JSON.stringify({ vulnBot: { tracker: "alerts", ...vulnBot } }) });
    return setup(["--mode", "full", "--agent-dir", dir, ...extra], report);
  }
  const alerts = (gh: FakeGitHub) => gh.scanningAlerts.map((a) => `${a.number} ${a.rule} ${a.state}`);
  const attempts = (gh: FakeGitHub, entries: Record<string, unknown>) => {
    gh.branches.add("vuln-bot-state");
    gh.files.set("vuln-bot-state:attempts.json", JSON.stringify({ v: 1, attempts: entries }));
  };

  test("uploads the findings for the default branch, opens no issue, and plans the fix work", async () => {
    const s = withAlerts();
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(alerts(s.gh), [`1 ${GUAVA} open`, `2 ${JACKSON} open`]);
    assert.equal(s.gh.uploads[0]!.ref, "refs/heads/main");
    assert.equal(s.gh.uploads[0]!.sha, SHA);
    assert.deepEqual(s.gh.writes().map((r) => r.path), ["/repos/o/r/code-scanning/sarifs"]);
    assert.ok(!s.gh.requests.some((r) => r.path === "/graphql"));
    assert.equal(s.plan().tracker, "alerts");
    assert.deepEqual(s.plan().alertNumbers, { [GUAVA]: 1, [JACKSON]: 2 });
    assert.deepEqual(s.outputs(), { mode: "full", ids: `${GUAVA},${JACKSON}`, "has-fix-work": "true" });
    assert.ok(existsSync(join(s.work, "runs", "555-1", "vuln-bot.sarif")));

    // The same scan again: the same alerts.
    assert.equal(await s.run(), 0);
    assert.deepEqual(alerts(s.gh), [`1 ${GUAVA} open`, `2 ${JACKSON} open`]);
  });

  test("dry-run uploads nothing and still writes the SARIF file and the plan", async () => {
    const s = withAlerts({}, ["--on-default-branch", "false"]);
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.gh.writes(), []);
    assert.deepEqual(s.plan().fix.ids, [GUAVA, JACKSON]);
    assert.ok(existsSync(join(s.work, "runs", "555-1", "vuln-bot.sarif")));
  });

  test("T-2: --ids limits the fix work, not the upload", async () => {
    const s = withAlerts({}, ["--ids", GUAVA]);
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(s.gh.scanningAlerts.length, 2);
    assert.deepEqual(s.plan().fix.ids, [GUAVA]);
  });

  test("V-5: an ID with a Dependabot alert is not uploaded, and is fix work, also when Mend reports it", async () => {
    const s = withAlerts({ dependabot: true });
    s.gh.dependabotAlerts = [alert({ cve: "CVE-2026-1" }), alert({ cve: GUAVA, pkg: "com.google.guava:guava", version: "33.4.8-jre", patched: "33.7.2" })];
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(alerts(s.gh), [`1 ${JACKSON} open`]);
    assert.deepEqual(s.plan().fix.ids, ["CVE-2026-1", GUAVA, JACKSON]);
    assert.equal(s.plan().dependabotPatch, undefined);
    assert.deepEqual(s.record().trackedByDependabot, ["CVE-2026-1", GUAVA]);
    assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), /tracked by its Dependabot alert/);

    // Dependabot's alert closes, but Mend still reports the ID: it gets a code scanning alert.
    s.gh.dependabotAlerts = [];
    assert.equal(await s.run(), 0);
    assert.deepEqual(alerts(s.gh), [`1 ${JACKSON} open`, `2 ${GUAVA} open`]);
  });

  describe("with Dependabot's PRs", () => {
    const LOCK = "ui/package-lock.json";
    const BEFORE = { "a/node_modules/semver": "7.8.5", pinned: "1.3.0", semver: "6.1.0", tail: "1.0.0" };
    const SEMVER = [
      alert({ number: 11, cve: "CVE-2026-7", severity: "low", range: ">= 7.0.0, < 7.8.6" }),
      alert({ number: 12, cve: "CVE-2026-7", severity: "low", version: "6.1.0", patched: "6.1.1", range: ">= 6.0.0, < 6.1.1" }),
    ];
    const PINNED = alert({ number: 13, cve: "CVE-2026-8", pkg: "pinned", version: "1.3.0", patched: "2.0.1", range: ">= 1.0.0, < 2.0.1" });

    function withPrs(before: Record<string, string> = BEFORE) {
      const repo = makeRepo({ [LOCK]: lockfile(before), "ui/package.json": "{}\n" });
      const s = withAlerts({ dependabot: true }, ["--checkout", repo.dir, "--sha", repo.sha]);
      const bump = (after: Record<string, string>, message: string, over: { author?: string; verified?: boolean; from?: Record<string, string> } = {}) => {
        const base = makeRepo({ [LOCK]: lockfile(over.from ?? before) });
        writeFiles(base.dir, { [LOCK]: lockfile(after) });
        const diff = makePatch(base.dir, base.sha).patch;
        return s.gh.addPull({ head: `dependabot/npm_and_yarn/ui/${s.gh.pulls.length}`, body: "", author: "dependabot[bot]", commits: [{ author: over.author ?? "dependabot[bot]", verified: over.verified ?? true, message }], diff });
      };
      const status = () => git(repo.dir, ["status", "--porcelain"]).stdout;
      return { ...s, bump, status, repo };
    }
    const AFTER = { ...BEFORE, "a/node_modules/semver": "7.8.6", semver: "6.1.1" };

    test("V-1 to V-3: a PR that clears every alert of an ID is taken at any severity, without touching the checkout", async () => {
      const s = withPrs();
      s.gh.dependabotAlerts = SEMVER;
      // The message names one of the two release lines, as Dependabot's do.
      const pr = s.bump(AFTER, bumpMessage(["semver", "7.8.6"]));
      assert.equal(await s.run(), 0, s.err.join(""));
      const f = s.plan().fix.findings.find((x) => x.id === "CVE-2026-7")!;
      assert.deepEqual(f.dependabot!.update, { prs: [pr.number], from: "6.1.0, 7.8.5", to: "6.1.1, 7.8.6", files: [LOCK] });
      assert.match(s.plan().dependabotPatch!, /\+ {6}"version": "7\.8\.6"/);
      assert.equal(s.status(), "");
      assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), /fixes it, no agent needed/);
    });

    test("V-2: a PR that leaves a vulnerable version is not used", async () => {
      const s = withPrs();
      s.gh.dependabotAlerts = SEMVER.map((a) => ({ ...a, security_vulnerability: { ...(a.security_vulnerability as object), severity: "high" } }));
      s.bump({ ...AFTER, semver: "6.1.0" }, bumpMessage(["semver", "7.8.6"]));
      assert.equal(await s.run(), 0, s.err.join(""));
      assert.ok(s.plan().fix.ids.includes("CVE-2026-7"), "it goes to the agent");
      assert.equal(s.plan().dependabotPatch, undefined);
      assert.match(s.record().dependabotUpdates.notes["CVE-2026-7"], /it leaves 6\.1\.0/);
    });

    test("V-2: a PR that someone else pushed to, an unsigned commit, and a PR that is not Dependabot's are not used", async () => {
      const s = withPrs();
      s.gh.dependabotAlerts = SEMVER;
      s.bump(AFTER, bumpMessage(["semver", "7.8.6"]), { author: "mallory" });
      s.bump(AFTER, bumpMessage(["semver", "7.8.6"]), { verified: false });
      s.bump(AFTER, bumpMessage(["semver", "7.8.6"])).author = "mallory";
      s.bump(AFTER, bumpMessage(["semver", "7.8.6"])).fork = "mallory/r";
      assert.equal(await s.run(), 0, s.err.join(""));
      assert.ok(!s.plan().fix.ids.includes("CVE-2026-7"));
      assert.ok(!s.gh.requests.some((r) => r.accept === "application/vnd.github.diff"));
    });

    test("two PRs that change the same lines: the first is taken, the other ID goes to the agent, or waits below the threshold", async () => {
      for (const severity of ["high", "low"]) {
        const s = withPrs();
        s.gh.dependabotAlerts = [...SEMVER, alert({ number: 14, cve: "CVE-2026-9", severity, pkg: "tail", version: "1.0.0", patched: "1.0.1", range: "< 1.0.1" })];
        s.bump(AFTER, bumpMessage(["semver", "7.8.6"]));
        s.bump({ ...BEFORE, semver: "6.1.2", tail: "1.0.1" }, bumpMessage(["tail", "1.0.1"]));
        assert.equal(await s.run(), 0, s.err.join(""));
        const tail = s.plan().fix.findings.find((f) => f.id === "CVE-2026-9");
        assert.equal(tail?.id, severity === "high" ? "CVE-2026-9" : undefined);
        assert.equal(tail?.dependabot!.update, undefined);
        assert.match(s.record().droppedUpdates["CVE-2026-9"], /does not apply together/);
        assert.doesNotMatch(s.plan().dependabotPatch!, /1\.0\.1/);
      }
    });

    test("two PRs with the same unrelated clean-up of the lockfile are both taken", async () => {
      const before = { "a/node_modules/semver": "7.8.5", clean: "1.0.0", mid1: "1.0.0", mid2: "1.0.0", tail: "1.0.0" };
      const base = { ...before, clean: "1.0.1" };
      const t = withPrs(before);
      t.gh.dependabotAlerts = [SEMVER[0], alert({ number: 14, cve: "CVE-2026-9", pkg: "tail", version: "1.0.0", patched: "1.0.1", range: "< 1.0.1" })];
      t.bump({ ...base, "a/node_modules/semver": "7.8.6" }, bumpMessage(["semver", "7.8.6"]));
      t.bump({ ...base, tail: "1.0.1" }, bumpMessage(["tail", "1.0.1"]));
      assert.equal(await t.run(), 0, t.err.join(""));
      assert.equal(t.record().droppedUpdates, undefined);
      const taken = t.plan().fix.findings.filter((f) => f.dependabot?.update !== undefined).map((f) => f.id);
      assert.deepEqual(taken, ["CVE-2026-7", "CVE-2026-9"]);
      assert.equal(t.plan().dependabotPatch!.match(/^\+ +"version"/gm)!.length, 3);
    });

    test("a diff that no longer applies is not used", async () => {
      const s = withPrs();
      s.gh.dependabotAlerts = [PINNED];
      s.bump({ ...BEFORE, pinned: "2.0.1" }, bumpMessage(["pinned", "2.0.1"]), { from: { ...BEFORE, pinned: "1.2.0" } });
      assert.equal(await s.run(), 0, s.err.join(""));
      assert.match(s.record().dependabotUpdates.notes["CVE-2026-8"], /does not apply to the scanned commit/);
    });

    test("V-4: the agent gets Dependabot's error; without it the run goes on", async () => {
      const s = withPrs();
      s.gh.dependabotAlerts = [PINNED];
      s.gh.dependabotErrors.set(13, { title: "Dependabot cannot update pinned", body: "parent requires pinned@^1" });
      assert.equal(await s.run(), 0, s.err.join(""));
      assert.equal(s.plan().fix.findings.find((f) => f.id === "CVE-2026-8")!.dependabot!.error, "Dependabot cannot update pinned: parent requires pinned@^1");

      s.gh.faults.push({ method: "POST", path: /graphql$/, status: 403, body: { message: "Resource not accessible by integration" } });
      assert.equal(await s.run(), 0);
      assert.ok(s.plan().fix.ids.includes("CVE-2026-8"));
      assert.match(s.record().dependabotErrors, /not accessible/);
    });

    test("PRs that cannot be read: the agent does the work", async () => {
      const s = withPrs();
      s.gh.dependabotAlerts = [PINNED];
      s.bump({ ...BEFORE, pinned: "2.0.1" }, bumpMessage(["pinned", "2.0.1"]));
      s.gh.faults.push({ method: "GET", path: /pulls\/\d+\/commits$/, status: 403, body: { message: "no" } });
      assert.equal(await s.run(), 0, s.err.join(""));
      assert.ok(s.plan().fix.ids.includes("CVE-2026-8"));
      assert.match(s.err.join(""), /Dependabot's PRs cannot be used/);
    });
  });

  test("T-5: a dismissed alert stays dismissed and is no fix work; reopened, it is", async () => {
    const s = withAlerts();
    assert.equal(await s.run(), 0);
    s.gh.scanningAlerts[0]!.state = "dismissed";
    assert.equal(await s.run(), 0);
    assert.deepEqual(alerts(s.gh), [`1 ${GUAVA} dismissed`, `2 ${JACKSON} open`]);
    assert.deepEqual(s.plan().fix.ids, [JACKSON]);
    s.gh.scanningAlerts[0]!.state = "open";
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.plan().fix.ids, [GUAVA, JACKSON]);
  });

  test("an open bot PR covers its IDs, and the alert links it", async () => {
    const s = withAlerts();
    const pr = s.gh.addPull({ head: "vuln-bot/a-1", body: `x\n${encodePrMarker({ v: 1, ids: [GUAVA], scanSha: SHA, run: "1-1" })}`, mergeable: "CONFLICTING" });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.plan().fix.ids, [JACKSON]);
    assert.match(s.gh.scanningAlerts[0]!.help, new RegExp(`github\\.com/o/r/pull/${pr.number}\\) is open`));
    assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), new RegExp(`conflict with the default branch.*#${pr.number}`));
  });

  test("a declined PR blocks its ID until a retry run names it (T-8)", async () => {
    const s = withAlerts();
    assert.equal(await s.run(), 0);
    const fixText = s.plan().fix.findings[0]!.fix.text;
    const pr = s.gh.addPull({ head: "vuln-bot/a-1", body: `x\n${encodePrMarker({ v: 1, ids: [GUAVA], scanSha: SHA, run: "1-1" })}`, state: "closed" });
    attempts(s.gh, { [GUAVA]: { outcome: "pr-opened", fixText, pr: pr.number, run: "1-1", at: "t" } });
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.plan().fix.ids, [JACKSON]);
    assert.match(s.record().fixReasons[GUAVA], /declined/);

    const retry = withAlerts({}, ["--ids", GUAVA, "--retry", "true"]);
    retry.gh.pulls = s.gh.pulls;
    retry.gh.branches = s.gh.branches;
    retry.gh.files = s.gh.files;
    assert.equal(await retry.run(), 0, retry.err.join(""));
    assert.deepEqual(retry.plan().fix.ids, [GUAVA]);
  });

  test("a rejected upload fails the run and says why; one still processing does not", async () => {
    const s = withAlerts();
    s.gh.sarifStatus = { processing_status: "failed", errors: ["bad rule"] };
    assert.equal(await s.run(), 1);
    assert.match(readFileSync(s.env.GITHUB_STEP_SUMMARY!, "utf8"), /could not be updated.*bad rule/);
    assert.equal(s.record().upload, "GitHub rejected the SARIF upload: bad rule");
    s.gh.sarifStatus = { processing_status: "pending", errors: null };
    assert.equal(await s.run(), 0);
    assert.equal(s.record().upload, "uploaded, still processing");
  });

  test("no Advanced Security, a damaged attempts file or an unusable scan: nothing is uploaded", async () => {
    const off = withAlerts();
    off.gh.faults.push({ method: "GET", path: /code-scanning\/alerts$/, status: 403, body: { message: "Advanced Security must be enabled" } });
    await assert.rejects(off.run(), /needs Advanced Security.*security-events: write/);
    assert.deepEqual(off.gh.writes(), []);

    const damaged = withAlerts();
    damaged.gh.files.set("vuln-bot-state:attempts.json", "{");
    await assert.rejects(damaged.run(), /attempts\.json/);
    assert.deepEqual(damaged.gh.writes(), []);

    const unusable = withAlerts({}, [], join(FIXTURES, "mend-empty.json"));
    assert.equal(await unusable.run(), 1);
    assert.deepEqual(unusable.gh.requests, []);
  });

  test("--retry needs the alerts tracker", async () => {
    const s = setup(["--mode", "full", "--ids", GUAVA, "--retry", "true"]);
    await assert.rejects(s.run(), /add the label vuln-bot\/retry-update/);
  });
});
