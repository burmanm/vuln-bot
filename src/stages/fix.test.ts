import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";
import { parseOptions } from "../config.ts";
import type { Finding, Plan, Session } from "../core/schemas.ts";
import { lockfile } from "../testing/dependabot.ts";
import { makeRepo, writeFiles } from "../testing/git-repo.ts";
import { FIX_FILES, runFixStage } from "./fix.ts";
import { makePatch } from "./patch.ts";

const FAKE = join(dirname(fileURLToPath(import.meta.url)), "..", "agent", "acp", "fake-agent.ts");
const SECRET = "ghs_secretTokenValue0123";
const RESULT = { results: [{ id: "CVE-1", status: "fixed", from: "33.4.8-jre", to: "33.7.2-jre", files: ["gradle.properties"], note: `done ${SECRET}` }] };

const finding: Finding = {
  id: "CVE-1",
  severity: "high",
  score: 7.5,
  url: "https://mend.test/CVE-1",
  description: "d",
  published: "",
  libraries: [{ file: "guava-33.4.8-jre.jar", sha1: "", dependencyFiles: ["build.gradle"] }],
  fix: { available: true, text: "com.google.guava:guava:33.7.2", url: "" },
};

function setup(o: { scenario?: string; files?: Record<string, string>; env?: Record<string, string>; deadline?: number; headOverride?: string; settings?: unknown; findings?: Finding[]; dependabotPatch?: string } = {}) {
  const repo = makeRepo(o.files ?? { "build.gradle": "plugins {}\n", "gradle.properties": "guavaVersion=33.4.8-jre\n" });
  const work = mkdtempSync(join(tmpdir(), "vuln-bot-fix-"));
  const plan: Plan = { run: "9-1", mode: "full", scanSha: o.headOverride ?? repo.sha, tracker: "issues", fix: { ids: (o.findings ?? [finding]).map((f) => f.id), findings: o.findings ?? [finding] }, issueNumbers: { "CVE-1": 3 }, ...(o.dependabotPatch !== undefined ? { dependabotPatch: o.dependabotPatch } : {}), retryLabelSeen: [] };
  writeFileSync(join(work, "plan.json"), JSON.stringify(plan));
  const agentDir = join(work, "agent");
  writeFiles(agentDir, {
    "acp.json": JSON.stringify({ agents: { fake: { command: "node", args: [FAKE, o.scenario ?? "fix"] } } }),
    "settings.json": JSON.stringify(o.settings ?? { vulnBot: { fixer: "fake" } }),
  });
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? "",
    VULN_BOT_TOKEN: SECRET,
    GITHUB_RUN_ID: "9",
    FAKE_ACP_LOG: join(work, "agent.log"),
    FAKE_WRITE: "gradle.properties=guavaVersion=33.7.2-jre\\n",
    FAKE_FINAL_TEXT: `Done.\n\n\`\`\`json\n${JSON.stringify(RESULT)}\n\`\`\``,
    ...o.env,
  };
  const args = ["--checkout", repo.dir, "--plan", join(work, "plan.json"), "--fix-dir", join(work, "fix"), "--runs-dir", join(work, "runs"), "--agent-dir", agentDir, "--repo", "o/r", ...(o.deadline !== undefined ? ["--deadline", String(o.deadline)] : [])];
  const read = (name: string) => readFileSync(join(work, "fix", name), "utf8");
  const session = (): Session => JSON.parse(read(FIX_FILES.session));
  const record = () => JSON.parse(readFileSync(join(work, "runs", "9-1", "fix.json"), "utf8"));
  const err: string[] = [];
  return { repo, work, env, args, read, session, record, err, run: (signal?: AbortSignal) => runFixStage(parseOptions(args, {}), { env, io: { stdout: () => {}, stderr: (t) => void err.push(t) }, ...(signal ? { signal } : {}) }) };
}

describe("the fix stage", { timeout: 60_000 }, () => {
  test("a finished session: session.json, result.json, patch.diff, transcript and record", async () => {
    const s = setup();
    assert.equal(await s.run(), 0, s.err.join(""));
    const session = s.session();
    assert.equal(session.endedBy, "finished");
    assert.equal(session.started, true);
    assert.equal(session.treeChanged, true);
    assert.equal(JSON.parse(s.read(FIX_FILES.result)).results[0].status, "fixed");
    assert.match(s.read(FIX_FILES.patch), /\+guavaVersion=33\.7\.2-jre/);
    assert.match(s.record().prompt, /## 4\. The build\n\nThis is a Gradle build/);
    assert.equal(s.record().permissions.length, 1);
  });

  test("the transcript and the record are redacted", async () => {
    const s = setup();
    await s.run();
    assert.ok(!s.read(FIX_FILES.transcript).includes(SECRET));
    assert.ok(s.read(FIX_FILES.transcript).includes("[redacted]"));
    assert.ok(!readFileSync(join(s.work, "runs", "9-1", "fix.json"), "utf8").includes(SECRET));
    assert.ok(!s.read("record.json").includes(SECRET));
  });

  test("HEAD differs from scanSha: a config error, exit 0, the agent not started", async () => {
    const s = setup({ headOverride: "f".repeat(40) });
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.session(), { started: false, treeChanged: false, endedBy: "error", errorKind: "config", wallMs: 0, toolCalls: 0 });
    assert.match(s.record().error, /not the scanned commit/);
    assert.equal(existsSync(join(s.work, "agent.log")), false);
    assert.equal(s.read(FIX_FILES.patch), "");
  });

  test("a repository with no known build: a config error", async () => {
    const s = setup({ files: { "README.md": "x\n" } });
    assert.equal(await s.run(), 0);
    assert.equal(s.session().errorKind, "config");
    assert.match(s.record().error, /no build vuln-bot knows \(Gradle, Go, npm, Helm\)/);
  });

  test("an invalid agent configuration: a config error", async () => {
    const s = setup({ settings: { vulnBot: { fixer: "nobody" } } });
    assert.equal(await s.run(), 0);
    assert.equal(s.session().errorKind, "config");
  });

  test("the deadline shortens the session limit", async () => {
    const s = setup({ scenario: "hang", deadline: Math.floor(Date.now() / 1000) + 1 });
    const started = Date.now();
    assert.equal(await s.run(), 0);
    assert.ok(Date.now() - started < 45_000);
    assert.ok(s.record().limits.sessionMs <= 1000);
    assert.match(s.record().error, /session limit/);
    assert.notEqual(s.session().endedBy, "finished");
  });

  test("an abort mid-session still writes session.json, the record and the patch", async () => {
    const s = setup({ scenario: "hang", env: { FAKE_WRITE: "" } });
    writeFiles(s.repo.dir, { "gradle.properties": "guavaVersion=33.7.2-jre\n" });
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 500);
    assert.equal(await s.run(controller.signal), 0);
    assert.equal(s.session().endedBy, "cancelled");
    assert.equal(s.session().treeChanged, true);
    assert.match(s.read(FIX_FILES.patch), /33\.7\.2/);
    assert.equal(existsSync(join(s.work, "fix", FIX_FILES.result)), false);
    assert.match(s.record().error, /cancelled/);
  });

  test("no valid result after the correction round: no result.json, the reason in the record", async () => {
    const s = setup({ env: { FAKE_FINAL_TEXT: "I could not do it." } });
    assert.equal(await s.run(), 0);
    assert.equal(existsSync(join(s.work, "fix", FIX_FILES.result)), false);
    assert.match(s.record().resultError, /no ```json block/);
  });
});

describe("the fix stage with images", { timeout: 60_000 }, () => {
  const IMAGE = "IMAGE:GRAFANA:12.4.14";
  const VALUES = "grafana:\n  tag: 12.4.14 # pinned\n";
  const FILES = { "build.gradle": "plugins {}\n", "gradle.properties": "guavaVersion=33.4.8-jre\n", "values.yaml": VALUES };
  const imageFinding = (path = "grafana.tag", edit: "plain" | "agent" = "plain"): Finding => ({
    ...finding,
    id: IMAGE,
    libraries: [],
    fix: { available: true, text: "docker.io/grafana/grafana 12.4.17", url: "" },
    image: {
      ref: "docker.io/grafana/grafana:12.4.14",
      repository: "docker.io/grafana/grafana",
      tag: "12.4.14",
      digest: "sha256:1",
      component: "grafana",
      vulnerabilities: [],
      target: { from: "12.4.14", to: "12.4.17", level: "patch", via: "tag", edit, tags: [{ file: "values.yaml", path }], digest: "sha256:2", clears: ["CVE-9"], remaining: 0 },
    },
  });
  const answer = (...results: object[]) => ({ FAKE_FINAL_TEXT: `\`\`\`json\n${JSON.stringify({ results })}\n\`\`\`` });
  const imageEntry = { id: IMAGE, status: "fixed", from: "12.4.14", to: "12.4.17", files: ["values.yaml"], note: "" };
  const result = (s: ReturnType<typeof setup>) => JSON.parse(s.read(FIX_FILES.result)).results as Array<{ id: string; status: string; note: string }>;

  test("only tag edits: no agent is started, and no known build is needed", async () => {
    const s = setup({ files: { "values.yaml": VALUES }, findings: [imageFinding()] });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.session(), { started: false, agent: false, treeChanged: true, endedBy: "finished", wallMs: 0, toolCalls: 0 });
    assert.equal(existsSync(join(s.work, "agent.log")), false);
    assert.match(s.read(FIX_FILES.patch), /-  tag: 12\.4\.14 # pinned\n\+  tag: 12\.4\.17 # pinned/);
    assert.deepEqual(result(s).map((r) => [r.id, r.status]), [[IMAGE, "fixed"]]);
  });

  test("with Mend work too: one patch holds both, and the agent is asked only for its own", async () => {
    const s = setup({ files: FILES, findings: [finding, imageFinding()] });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(result(s).map((r) => r.id).sort(), ["CVE-1", IMAGE]);
    assert.match(s.read(FIX_FILES.patch), /12\.4\.17/);
    assert.match(s.read(FIX_FILES.patch), /33\.7\.2/);
    assert.doesNotMatch(s.record().prompt, /IMAGE:/);
    assert.match(s.record().prompt, /already been made in `values\.yaml`/);
  });

  test("the agent fails: the patch and the result keep the tag edit alone", async () => {
    const s = setup({ files: FILES, findings: [finding, imageFinding()], env: { FAKE_FINAL_TEXT: "I could not do it." } });
    assert.equal(await s.run(), 0);
    assert.deepEqual(result(s).map((r) => r.id), [IMAGE]);
    assert.match(s.read(FIX_FILES.patch), /12\.4\.17/);
    assert.doesNotMatch(s.read(FIX_FILES.patch), /33\.7\.2/, "the agent's half-done change is left out");
  });

  test("a pin that is not where it is declared goes to the agent, with the version fixed", async () => {
    const s = setup({ files: FILES, findings: [imageFinding("agent.tag")], env: { ...answer(imageEntry), FAKE_WRITE: "values.yaml=agent:\\n  tag: 12.4.17\\n" } });
    assert.equal(await s.run(), 0);
    assert.match(s.record().plain.handedOver[IMAGE], /no value at agent\.tag/);
    assert.match(s.record().prompt, /from `12\.4\.14` to exactly `12\.4\.17`/);
    assert.deepEqual(result(s).map((r) => r.status), ["fixed"]);
  });

  test("the agent says it is done, but the pin is not there: not fixed", async () => {
    const s = setup({ files: FILES, findings: [imageFinding("grafana.tag", "agent")], env: answer(imageEntry) });
    assert.equal(await s.run(), 0);
    assert.equal(result(s)[0]!.status, "not-fixed");
    assert.match(result(s)[0]!.note, /reported this as done, but values\.yaml does not pin 12\.4\.17/);
  });
});

describe("the fix stage with Dependabot's changes", { timeout: 60_000 }, () => {
  const LOCK = "ui/package-lock.json";
  const FILES = { "build.gradle": "plugins {}\n", "gradle.properties": "guavaVersion=33.4.8-jre\n", [LOCK]: lockfile({ semver: "7.8.5" }) };
  const dependabotPatch = (() => {
    const r = makeRepo(FILES);
    writeFiles(r.dir, { [LOCK]: lockfile({ semver: "7.8.6" }) });
    return makePatch(r.dir, r.sha).patch;
  })();
  const taken: Finding = {
    ...finding,
    id: "CVE-7",
    severity: "low",
    dependabot: { alerts: [], alone: true, vulnerable: [{ package: "semver", manifest: LOCK, range: "< 7.8.6" }], update: { prs: [9], from: "7.8.5", to: "7.8.6", files: [LOCK] } },
  };
  const result = (s: ReturnType<typeof setup>) => (JSON.parse(s.read(FIX_FILES.result)).results as Array<{ id: string; status: string; note: string }>).sort((a, b) => a.id.localeCompare(b.id));

  test("V-1: nothing else to do: no agent is started", async () => {
    const s = setup({ files: FILES, findings: [taken], dependabotPatch });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(s.session(), { started: false, agent: false, treeChanged: true, endedBy: "finished", wallMs: 0, toolCalls: 0 });
    assert.equal(s.read(FIX_FILES.patch), dependabotPatch);
    assert.deepEqual(result(s).map((r) => [r.id, r.status]), [["CVE-7", "fixed"]]);
    assert.match(result(s)[0]!.note, /Dependabot's PR 9 without an agent/);
  });

  test("the agent works on top of it, and is not asked about it", async () => {
    const s = setup({ files: FILES, findings: [finding, taken], dependabotPatch });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(result(s).map((r) => [r.id, r.status]), [["CVE-1", "fixed"], ["CVE-7", "fixed"]]);
    assert.match(s.read(FIX_FILES.patch), /33\.7\.2[\s\S]*7\.8\.6/);
    assert.doesNotMatch(s.record().prompt, /CVE-7/);
    assert.match(s.record().prompt, /already been made in `ui\/package-lock\.json`/);
  });

  test("the agent brings the vulnerable version back: not fixed", async () => {
    const s = setup({ files: FILES, findings: [finding, taken], dependabotPatch, env: { FAKE_WRITE: `${LOCK}=${lockfile({ semver: "7.8.4" }).replace(/\n/g, "\\n")}` } });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(result(s).map((r) => [r.id, r.status]), [["CVE-1", "fixed"], ["CVE-7", "not-fixed"]]);
    assert.match(result(s)[1]!.note, /7\.8\.4 is back/);
  });

  test("the agent fails: Dependabot's change is kept alone", async () => {
    const s = setup({ files: FILES, findings: [finding, taken], dependabotPatch, env: { FAKE_FINAL_TEXT: "I could not do it." } });
    assert.equal(await s.run(), 0);
    assert.deepEqual(result(s).map((r) => r.id), ["CVE-7"]);
    assert.equal(s.read(FIX_FILES.patch), dependabotPatch);
  });

  test("an update without its patch is a config error, so nothing is recorded", async () => {
    const s = setup({ files: FILES, findings: [taken] });
    assert.equal(await s.run(), 0);
    assert.equal(s.session().errorKind, "config");
  });
});
