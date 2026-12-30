import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";
import { agentEnv, DEFAULT_LIMITS, type FixLimits, runFixSession } from "./fix-step.ts";

const FAKE = join(dirname(fileURLToPath(import.meta.url)), "fake-agent.ts");
const LIMITS: FixLimits = { sessionMs: 20_000, idleMs: 20_000, cancelGraceMs: 500, termGraceMs: 500, maxCorrections: 1 };
const GOOD = '```json\n{"results": []}\n```';

function run(scenario: string, o: { env?: Record<string, string>; limits?: Partial<FixLimits>; agentEnv?: Record<string, string>; model?: string; signal?: AbortSignal; command?: string; validate?: (t: string) => string | undefined; check?: (t: string, signal: AbortSignal) => Promise<string | undefined> } = {}) {
  const cwd = mkdtempSync(join(tmpdir(), "vuln-bot-fix-step-"));
  const logFile = join(cwd, "..", `${cwd.split("/").pop()}.log`);
  const result = runFixSession({
    agent: { command: o.command ?? process.execPath, args: [FAKE, scenario], ...(o.agentEnv ? { env: o.agentEnv } : {}), ...(o.model ? { model: o.model } : {}) },
    cwd,
    prompt: "Fix CVE-1.",
    validate: o.validate ?? ((t) => (t.includes("```json") ? undefined : "no json block")),
    ...(o.check ? { check: o.check } : {}),
    limits: { ...LIMITS, ...o.limits },
    ...(o.signal ? { signal: o.signal } : {}),
    env: { PATH: process.env.PATH ?? "", FAKE_ACP_LOG: logFile, FAKE_FINAL_TEXT: GOOD, ...o.env },
  });
  const log = () => (existsSync(logFile) ? readFileSync(logFile, "utf8").trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>) : []);
  return { result, cwd, log };
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

describe("runFixSession", { timeout: 60_000 }, () => {
  test("a finished session: the protocol, the files written, the final text, the transcript", async () => {
    const r = run("fix", { env: { FAKE_WRITE: "gradle.properties=guavaVersion=33.7.2-jre\\n" }, model: "m-1" });
    const out = await r.result;
    assert.deepEqual(out.session, { started: true, treeChanged: false, endedBy: "finished", stopReason: "end_turn", wallMs: out.session.wallMs, toolCalls: 2 });
    assert.equal(out.finalText, GOOD);
    assert.equal(readFileSync(join(r.cwd, "gradle.properties"), "utf8"), "guavaVersion=33.7.2-jre\n");
    const log = r.log();
    const init = log.find((e) => e.initialize)!.initialize as Record<string, unknown>;
    assert.deepEqual(init.clientCapabilities, { fs: { readTextFile: false, writeTextFile: false }, terminal: false });
    assert.deepEqual(log.find((e) => e.new)!.new, { cwd: r.cwd, mcpServers: [] });
    assert.deepEqual(log.find((e) => e.setModel)!.setModel, { sessionId: "s1", modelId: "m-1" });
    assert.ok(out.transcript.some((l) => JSON.parse(l).dir === "out" && JSON.parse(l).line.includes('"session/prompt"')));
    assert.deepEqual(out.agentInfo, { name: "fake-agent", version: "9.9.9" });
  });

  test("set_model is not sent without a model", async () => {
    const r = run("fix");
    await r.result;
    assert.equal(r.log().some((e) => e.setModel), false);
  });

  test("permission requests are granted (allow_once first, else allow_always) and logged", async () => {
    const r = run("permission");
    const out = await r.result;
    assert.deepEqual(out.permissions, [
      { kind: "execute", title: "./gradlew test", granted: "allow_once" },
      { kind: "edit", title: "Edit build.gradle", granted: "allow_always" },
    ]);
    const log = r.log();
    assert.deepEqual((log.find((e) => e.granted)!.granted as { result: unknown }).result, { outcome: { outcome: "selected", optionId: "once" } });
    assert.deepEqual((log.find((e) => e.grantedAlways)!.grantedAlways as { result: unknown }).result, { outcome: { outcome: "selected", optionId: "always" } });
  });

  test("the environment is inherited, agent.env merged over it, GRADLE_OPTS gets the daemon flag", async () => {
    const r = run("fix", { env: { INHERITED: "yes", GRADLE_OPTS: "-Xmx2g", BOB_API_KEY: "k" }, agentEnv: { FAKE_EXTRA: "extra", INHERITED: "overridden" } });
    await r.result;
    assert.deepEqual(r.log()[0]!.env, { GRADLE_OPTS: "-Xmx2g -Dorg.gradle.daemon=false", FAKE_EXTRA: "extra", INHERITED: "overridden", BOB_API_KEY: "set" });
    assert.equal(agentEnv({}, undefined).GRADLE_OPTS, "-Dorg.gradle.daemon=false");
    assert.equal(agentEnv({ GRADLE_OPTS: "-Dorg.gradle.daemon=false" }, undefined).GRADLE_OPTS, "-Dorg.gradle.daemon=false");
  });

  test("the correction round: one more prompt with the problem", async () => {
    const r = run("fix", { env: { FAKE_FINAL_TEXT: "done, no block", FAKE_CORRECTED_TEXT: GOOD } });
    const out = await r.result;
    assert.equal(out.finalText, GOOD);
    const prompts = r.log().filter((e) => e.prompt !== undefined);
    assert.equal(prompts.length, 2);
    assert.match(String(prompts[1]!.text), /could not be read: no json block/);

    const stubborn = run("fix", { env: { FAKE_FINAL_TEXT: "never a block" } });
    const out2 = await stubborn.result;
    assert.equal(out2.session.endedBy, "finished");
    assert.equal(stubborn.log().filter((e) => e.prompt !== undefined).length, 2, "only one correction round");
  });

  test("the idle limit stops a silent agent, and cancel is honoured: cancelled", async () => {
    // Long enough for the agent to start on a busy machine.
    const r = run("hang", { limits: { idleMs: 1500 } });
    const out = await r.result;
    assert.equal(out.session.endedBy, "cancelled");
    assert.match(out.error ?? "", /no ACP message/);
    assert.ok(r.log().some((e) => e.cancel));
  });

  test("the session limit stops a session that keeps talking too long", async () => {
    const r = run("silent", { limits: { sessionMs: 300 }, env: { FAKE_SILENT_MS: "5000" } });
    const out = await r.result;
    assert.match(out.error ?? "", /session limit/);
    assert.equal(out.session.started, true);
    assert.ok(["cancelled", "terminated"].includes(out.session.endedBy));
  });

  test("cancel ignored: SIGTERM ends it (terminated)", async () => {
    const out = await run("deaf", { limits: { sessionMs: 200 } }).result;
    assert.equal(out.session.endedBy, "terminated");
  });

  test("a child that ignores SIGTERM: SIGKILL is sent (killed), and the child is gone afterwards", async () => {
    const pidFile = join(mkdtempSync(join(tmpdir(), "vuln-bot-pid-")), "pid");
    const out = await run("stubborn", { limits: { sessionMs: 500, termGraceMs: 300 }, env: { FAKE_CHILD_PID: pidFile } }).result;
    assert.equal(out.session.endedBy, "killed");
    const pid = Number(readFileSync(pidFile, "utf8"));
    for (let i = 0; i < 20 && alive(pid); i++) await new Promise((r) => setTimeout(r, 50));
    assert.equal(alive(pid), false);
  });

  test("an abort from the caller stops the session", async () => {
    const controller = new AbortController();
    const r = run("hang", { signal: controller.signal });
    setTimeout(() => controller.abort(), 300);
    const out = await r.result;
    assert.equal(out.session.endedBy, "cancelled");
    assert.match(out.error ?? "", /cancelled/);
  });

  test("the agent exiting mid-session: error/agent", async () => {
    const out = await run("exit").result;
    assert.equal(out.session.endedBy, "error");
    assert.equal(out.session.errorKind, "agent");
    assert.equal(out.session.started, true);
  });

  test("a check sends the agent back to work; its time does not count as idle", async () => {
    const seen: string[] = [];
    const r = run("fix", {
      validate: () => undefined,
      env: { FAKE_FINAL_TEXT: "one", FAKE_CORRECTED_TEXT: "two" },
      limits: { idleMs: 1500 },
      check: async (text: string) => {
        seen.push(text);
        await new Promise((resolve) => setTimeout(resolve, seen.length === 1 ? 2000 : 0));
        return seen.length === 1 ? "try again" : undefined;
      },
    });
    const out = await r.result;
    assert.equal(out.session.endedBy, "finished", out.error);
    assert.deepEqual(seen, ["one", "two"]);
    assert.equal(out.finalText, "two");
    assert.equal(r.log().filter((e) => e.prompt).at(-1)!.text, "try again");
  });

  test("a stop during a check: the check is told, and the runner waits for it", async () => {
    let cleaned = false;
    const out = await run("fix", {
      validate: () => undefined,
      env: { FAKE_FINAL_TEXT: "one" },
      limits: { sessionMs: 2000 },
      check: (_: string, signal: AbortSignal) => new Promise<undefined>((resolve) => signal.addEventListener("abort", () => setTimeout(() => ((cleaned = true), resolve(undefined)), 200))),
    }).result;
    assert.equal(out.session.endedBy, "cancelled");
    assert.match(out.error ?? "", /session limit/);
    assert.equal(cleaned, true);
  });

  test("AUTH_REQUIRED: error/provider", async () => {
    const out = await run("auth").result;
    assert.deepEqual([out.session.endedBy, out.session.errorKind, out.session.started], ["error", "provider", false]);
    assert.match(out.error ?? "", /authentication/);
  });

  test("a protocol version mismatch: error/agent", async () => {
    const out = await run("old").result;
    assert.deepEqual([out.session.endedBy, out.session.errorKind], ["error", "agent"]);
  });

  test("a start failure: error/config", async () => {
    const out = await run("fix", { command: "/nonexistent/agent-binary" }).result;
    assert.deepEqual([out.session.endedBy, out.session.errorKind, out.session.started], ["error", "config", false]);
  });

  test("defaults match the design", () => {
    assert.deepEqual(DEFAULT_LIMITS, { cancelGraceMs: 30_000, termGraceMs: 10_000, maxCorrections: 1 });
  });
});
