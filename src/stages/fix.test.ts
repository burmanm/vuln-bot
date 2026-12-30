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

describe("the repository's checks (W-1 to W-5)", { timeout: 60_000 }, () => {
  const PROPS = "gradle.properties";
  /** Passes unless gradle.properties has the word `broken`; leaves a file and an edit behind. */
  const CHECK = { name: "Build", run: `echo x > left-behind; echo changed >> build.gradle; if grep -q broken ${PROPS}; then echo "Module not found: \u001b[31mx.js\u001b[0m"; exit 1; fi` };
  const settings = (...checks: unknown[]) => ({ vulnBot: { fixer: "fake", checks } });
  const write = (version: string) => `${PROPS}=guavaVersion=${version}\\n`;
  const answer = (status: string, id = "CVE-1") => `\`\`\`json\n${JSON.stringify({ results: [{ id, status, from: "33.4.8-jre", to: "33.7.2-jre", files: [PROPS], note: "n" }] })}\n\`\`\``;
  const prompts = (s: ReturnType<typeof setup>) => readFileSync(join(s.work, "agent.log"), "utf8").split("\n").filter((l) => l.startsWith('{"prompt"')).map((l) => JSON.parse(l).text as string);
  const results = (s: ReturnType<typeof setup>) => (JSON.parse(s.read(FIX_FILES.result)).results as Array<{ id: string; status: string; note: string }>).map((r) => ({ ...r }));

  test("a change that passes: one round, and what the check changed is not in the patch", async () => {
    const s = setup({ settings: settings(CHECK) });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(results(s)[0]!.status, "fixed");
    assert.equal(prompts(s).length, 1);
    assert.match(prompts(s)[0]!, /\*\*Build\*\*, for changes in the repository/);
    assert.match(s.read(FIX_FILES.patch), /33\.7\.2/);
    assert.doesNotMatch(s.read(FIX_FILES.patch), /left-behind|changed/);
    assert.deepEqual(s.record().checks.map((c: { on: string; ok: boolean }) => [c.on, c.ok]), [["the change", true]]);
  });

  test("a failed check goes back to the agent, which corrects it", async () => {
    const s = setup({ settings: settings(CHECK), env: { FAKE_WRITE: write("broken"), FAKE_WRITE_2: write("33.7.2-jre") } });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(prompts(s).length, 2);
    assert.match(prompts(s)[1]!, /### Build: exit 1/);
    assert.match(prompts(s)[1]!, /Module not found: x\.js/);
    assert.equal(results(s)[0]!.status, "fixed");
    assert.match(s.read(FIX_FILES.patch), /33\.7\.2/);
    assert.deepEqual(s.record().checks.map((c: { on: string; ok: boolean }) => [c.on, c.ok]), [["the change", false], ["the scanned commit", true], ["the change", true]]);
  });

  test("it fails again: the change is dropped, and the reason is the check's", async () => {
    const s = setup({ settings: settings(CHECK), env: { FAKE_WRITE: write("broken"), FAKE_WRITE_2: write("broken again") } });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.equal(prompts(s).length, 2);
    assert.equal(s.session().endedBy, "finished");
    assert.equal(results(s)[0]!.status, "not-fixed");
    assert.match(results(s)[0]!.note, /these checks fail with it: Build \(exit 1\)\. Module not found: x\.js/);
    assert.equal(s.read(FIX_FILES.patch), "");
  });

  test("the agent gives up after a failed check: nothing is checked again", async () => {
    const s = setup({ settings: settings(CHECK), env: { FAKE_WRITE: write("broken"), FAKE_CORRECTED_TEXT: answer("not-fixed") } });
    assert.equal(await s.run(), 0);
    assert.deepEqual(results(s).map((r) => [r.status, r.note]), [["not-fixed", "n"]]);
    assert.equal(s.record().checks.length, 2);
  });

  test("W-4: a check that fails on the scanned commit too is not used", async () => {
    const s = setup({ settings: settings({ name: "Broken", run: "exit 3" }, CHECK) });
    assert.equal(await s.run(), 0);
    assert.equal(prompts(s).length, 1);
    assert.equal(results(s)[0]!.status, "fixed");
    assert.deepEqual(s.record().checks.map((c: { name: string; on: string; ok: boolean }) => [c.name, c.on, c.ok]), [["Broken", "the change", false], ["Broken", "the scanned commit", false], ["Build", "the change", true]]);
  });

  test("a check runs only for changes under its paths, and gets no secrets", async () => {
    const s = setup({
      files: { "build.gradle": "plugins {}\n", [PROPS]: "guavaVersion=33.4.8-jre\n", "ui/a": "a\n" },
      settings: settings({ name: "UI", directory: "ui", run: "exit 1" }, { name: "Env", paths: [PROPS], run: 'test -z "$BOB_API_KEY$VULN_BOT_TOKEN" && test "$FAKE_EXTRA" = kept' }),
      env: { BOB_API_KEY: "a-secret-api-key", FAKE_EXTRA: "kept" },
    });
    assert.equal(await s.run(), 0);
    assert.deepEqual(s.record().checks.map((c: { name: string; ok: boolean }) => [c.name, c.ok]), [["Env", true]]);
  });

  test("a check that takes too long fails, with everything it started", async () => {
    const s = setup({ settings: settings({ name: "Slow", run: "sleep 60 & sleep 60", minutes: 0.01 }) });
    const started = Date.now();
    assert.equal(await s.run(), 0);
    assert.ok(Date.now() - started < 20_000);
    assert.match(results(s)[0]!.note, /Slow \(stopped after 1 s\)/);
  });

  describe("go mod tidy (W-3)", () => {
    /** A `go` whose `mod tidy` sorts out go.sum, or fails when go.mod has the word `bad`. */
    const goEnv = () => {
      const bin = mkdtempSync(join(tmpdir(), "vuln-bot-go-"));
      writeFileSync(join(bin, "go"), '#!/bin/sh\n[ "$1 $2" = "mod tidy" ] || exit 9\nif grep -q bad go.mod; then echo "go: no such version"; exit 1; fi\necho tidied > go.sum\n', { mode: 0o755 });
      return { PATH: `${bin}:${process.env.PATH}` };
    };
    const FILES = { "go.mod": "module x\n", "sub/go.mod": "module y\n", "sub/go.sum": "old\n" };

    test("it runs in the modules the agent changed, and its result is in the patch", async () => {
      const s = setup({ files: FILES, env: { ...goEnv(), FAKE_WRITE: "sub/go.mod=module y\\nrequire a v1.0.1\\n" } });
      assert.equal(await s.run(), 0, s.err.join(""));
      assert.match(s.read(FIX_FILES.patch), /\+tidied/);
      assert.deepEqual(s.record().checks.map((c: { directory: string; ok: boolean }) => [c.directory, c.ok]), [["sub", true]]);
    });

    test("it fails: the agent gets the error", async () => {
      const s = setup({ files: FILES, env: { ...goEnv(), FAKE_WRITE: "go.mod=module x\\nrequire bad v1\\n", FAKE_WRITE_2: "go.mod=module x\\nrequire a v1\\n" } });
      assert.equal(await s.run(), 0, s.err.join(""));
      assert.match(prompts(s)[1]!, /### go mod tidy: exit 1[\s\S]*no such version/);
      assert.equal(results(s)[0]!.status, "fixed");
    });
  });

  test("the vulnerable version is still in the lockfile: the agent is told", async () => {
    const LOCK = "ui/package-lock.json";
    const f: Finding = { ...finding, dependabot: { alerts: [], alone: true, vulnerable: [{ package: "semver", manifest: LOCK, range: "< 7.8.6" }] } };
    const s = setup({ files: { "ui/package.json": "{}\n", [LOCK]: lockfile({ semver: "7.8.4" }) }, findings: [f], env: { FAKE_WRITE: `${LOCK}=${lockfile({ semver: "7.8.5" }).replace(/\n/g, "\\n")}`, FAKE_WRITE_2: `${LOCK}=${lockfile({ semver: "7.8.6" }).replace(/\n/g, "\\n")}` } });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.match(prompts(s)[1]!, /semver in ui\/package-lock\.json still resolves 7\.8\.5/);
    assert.equal(results(s)[0]!.status, "fixed");
    assert.match(s.read(FIX_FILES.patch), /7\.8\.6/);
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

  test("W-5: Dependabot's change fails a check: it is undone, and the agent gets the ID and the reason", async () => {
    const check = { name: "UI build", directory: "ui", run: "if grep -q '\"7.8.6\"' package-lock.json; then echo 'cannot resolve x'; exit 1; fi" };
    const other = { results: [{ id: "CVE-7", status: "fixed", from: "7.8.5", to: "7.9.0", files: [LOCK], note: "n" }] };
    const s = setup({ files: FILES, findings: [taken], dependabotPatch, settings: { vulnBot: { fixer: "fake", checks: [check] } }, env: { FAKE_WRITE: `${LOCK}=${lockfile({ semver: "7.9.0" }).replace(/\n/g, "\\n")}`, FAKE_FINAL_TEXT: `\`\`\`json\n${JSON.stringify(other)}\n\`\`\`` } });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.match(s.record().prompt, /Dependabot could not make this update\. Why:[\s\S]*UI build \(exit 1\)[\s\S]*cannot resolve x/);
    assert.deepEqual(result(s).map((r) => [r.id, r.status]), [["CVE-7", "fixed"]]);
    assert.match(s.read(FIX_FILES.patch), /7\.9\.0/);
    assert.doesNotMatch(s.read(FIX_FILES.patch), /7\.8\.6/);
  });

  test("the agent's change fails a check twice: Dependabot's change is kept alone", async () => {
    const check = { name: "Build", paths: ["gradle.properties"], run: "grep -q 33.4.8 gradle.properties" };
    const s = setup({ files: FILES, findings: [finding, taken], dependabotPatch, settings: { vulnBot: { fixer: "fake", checks: [check] } } });
    assert.equal(await s.run(), 0, s.err.join(""));
    assert.deepEqual(result(s).map((r) => [r.id, r.status]), [["CVE-1", "not-fixed"], ["CVE-7", "fixed"]]);
    assert.equal(s.read(FIX_FILES.patch), dependabotPatch);
  });
});
