/**
 * The `/vuln-bot` command: in-process with a stand-in for pi's API, and
 * through the launcher with the real pi CLI (no model is needed: the stages
 * are plain code, and the fix stage's agent is the scripted fake agent).
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, test } from "node:test";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { quoteCommandArgs } from "../../src/cli/command-args.ts";
import type { Plan, Session } from "../../src/core/schemas.ts";
import { makeRepo, writeFiles } from "../../src/testing/git-repo.ts";
import vulnBotCommand, { COMMAND_NAME } from "./index.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const MAIN = join(ROOT, "src", "cli", "main.ts");
const FAKE = join(ROOT, "src", "agent", "acp", "fake-agent.ts");
const SHA = "a".repeat(40);
const savedExitCode = process.exitCode;
afterEach(() => {
  process.exitCode = savedExitCode;
});

type Handler = (args: string, ctx: unknown) => Promise<void>;

function load() {
  let handler: Handler | undefined;
  const events = new Map<string, () => Promise<void>>();
  const pi = {
    registerCommand: (name: string, o: { handler: Handler }) => {
      assert.equal(name, COMMAND_NAME);
      handler = o.handler;
    },
    on: (event: string, h: () => Promise<void>) => void events.set(event, h),
  };
  vulnBotCommand(pi as unknown as ExtensionAPI);
  assert.ok(handler);
  return { handler, shutdown: () => events.get("session_shutdown")!() };
}
const printMode = { hasUI: false, ui: { notify: () => {} } };

describe("in-process", () => {
  test("a stage runs and sets the exit code; a usage error is 2; an unclosed quote is 2", async () => {
    const { handler } = load();
    const runs = realpathSync(mkdtempSync(join(tmpdir(), "vuln-bot-cmd-")));
    await handler(quoteCommandArgs(["publish", "--mode", "issues", "--runs-dir", runs, "--plan", "x", "--sha", SHA, "--repo", "o/r"]), printMode);
    assert.equal(process.exitCode, 0);
    await handler("plan --mode yolo", printMode);
    assert.equal(process.exitCode, 2);
    await handler("plan --mode 'unclosed", printMode);
    assert.equal(process.exitCode, 2);
  });

  test("a thrown error gives exit code 1, never pi's 0", async () => {
    const { handler } = load();
    await handler(quoteCommandArgs(["publish", "--mode", "full", "--runs-dir", tmpdir(), "--plan", "/no/such/plan.json", "--sha", SHA, "--repo", "o/r"]), printMode);
    assert.equal(process.exitCode, 1);
  });

  test("interactively, the exit code is shown, not set", async () => {
    const { handler } = load();
    const notes: string[] = [];
    await handler("plan --mode yolo", { hasUI: true, ui: { notify: (t: string) => void notes.push(t) } });
    assert.equal(process.exitCode, savedExitCode);
    assert.ok(notes.some((n) => /exit code 2/.test(n)));
  });
});

describe("through the launcher", { timeout: 120_000 }, () => {
  test("SIGTERM (a cancelled job): session_shutdown aborts the fix stage, and its files are still written", async () => {
    const repo = makeRepo({ "build.gradle": "plugins {}\n" });
    const work = realpathSync(mkdtempSync(join(tmpdir(), "vuln-bot-cmd-")));
    const plan: Plan = {
      run: "1-1",
      mode: "full",
      scanSha: repo.sha,
      tracker: "issues",
      fix: { ids: ["CVE-1"], findings: [{ id: "CVE-1", severity: "high", score: 7, url: "", description: "", published: "", libraries: [], fix: { available: true, text: "a:b:2", url: "" } }] },
      issueNumbers: { "CVE-1": 1 },
      retryLabelSeen: [],
    };
    writeFileSync(join(work, "plan.json"), JSON.stringify(plan));
    writeFiles(join(work, "agent"), {
      "acp.json": JSON.stringify({ agents: { fake: { command: "node", args: [FAKE, "hang"] } } }),
      "settings.json": JSON.stringify({ vulnBot: { fixer: "fake" } }),
    });
    const log = join(work, "agent.log");
    const child = spawn(
      process.execPath,
      [MAIN, "launch", "fix", "--checkout", repo.dir, "--plan", join(work, "plan.json"), "--fix-dir", join(work, "fix"), "--runs-dir", join(work, "runs"), "--agent-dir", join(work, "agent")],
      { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, FAKE_ACP_LOG: log } },
    );
    let stderr = "";
    child.stderr.setEncoding("utf8").on("data", (t: string) => void (stderr += t));
    const closed = new Promise<number | null>((done) => child.once("close", (c) => done(c)));
    // Wait until the agent has the prompt, then cancel the job.
    for (let i = 0; i < 200 && !(existsSync(log) && readFileSync(log, "utf8").includes('"prompt"')); i++) await new Promise((r) => setTimeout(r, 50));
    assert.ok(existsSync(log) && readFileSync(log, "utf8").includes('"prompt"'), `the agent got the prompt; stderr: ${stderr}`);
    child.kill("SIGTERM");
    await closed;
    const session = JSON.parse(readFileSync(join(work, "fix", "session.json"), "utf8")) as Session;
    assert.equal(session.endedBy, "cancelled", stderr);
    assert.match(readFileSync(log, "utf8"), /"cancel":true/);
    assert.ok(existsSync(join(work, "fix", "record.json")));
  });
});
