/**
 * The launcher, and `/vuln-bot` through the real pi CLI from node_modules.
 * Offline, no model, no key.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, test } from "node:test";
import { absoluteStageArgs, PI_VULN_DIR, prepareLaunch, runLaunch } from "./launch.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const MAIN = join(HERE, "main.ts");
const FIXTURES = join(HERE, "..", "sources", "fixtures");
const SHA = "a".repeat(40);

function capture() {
  const out = { stdout: "", stderr: "" };
  return { out, io: { stdout: (s: string) => void (out.stdout += s), stderr: (s: string) => void (out.stderr += s) } };
}

describe("prepareLaunch", () => {
  test("the argument list and the environment", () => {
    const l = prepareLaunch("plan", ["--mode", "full", "--report", "r.json", "--ids", "CVE-1,CVE-2"], { env: { KEEP: "1" }, piCli: "/pi/cli.js" });
    try {
      assert.equal(l.command, process.execPath);
      assert.deepEqual(l.args.slice(0, -1), ["/pi/cli.js", "-ne", "-e", PI_VULN_DIR, "-ns", "-np", "--no-themes", "-nc", "-na", "--no-session", "--offline", "-p"]);
      assert.equal(l.args.at(-1), `/vuln-bot plan --mode full --ids CVE-1,CVE-2 --report ${resolve("r.json")}`);
      assert.equal(l.env.KEEP, "1");
      assert.equal(l.env.PI_OFFLINE, "1");
      assert.equal(l.env.PI_SKIP_VERSION_CHECK, "1");
      assert.equal(l.env.PI_TELEMETRY, "0");
      assert.deepEqual(readdirSync(l.env.PI_CODING_AGENT_DIR!), [], "an empty private agent directory");
      assert.deepEqual(readdirSync(l.cwd), [], "an empty working directory");
      assert.equal(l.env[`GIT_CONFIG_KEY_${Number(l.env.GIT_CONFIG_COUNT) - 1}`], "safe.bareRepository");
    } finally {
      l.cleanup();
    }
    assert.equal(existsSync(l.cwd), false, "cleaned up");
  });

  test("the six path options are made absolute; others are not", () => {
    const args = absoluteStageArgs(["--checkout", "c", "--report", "r", "--plan", "p", "--fix-dir", "f", "--runs-dir", "u", "--agent-dir", "a", "--repo", "o/r", "--run-url", "https://x/y", "--ids", ""]);
    assert.deepEqual(args, ["--repo", "o/r", "--run-url", "https://x/y", "--checkout", resolve("c"), "--report", resolve("r"), "--plan", resolve("p"), "--fix-dir", resolve("f"), "--runs-dir", resolve("u"), "--agent-dir", resolve("a")]);
  });

  test("a quoted value survives", () => {
    const l = prepareLaunch("plan", ["--run-url", "https://x/y", "--checkout", "/tmp/with space"], { piCli: "/pi" });
    l.cleanup();
    assert.match(l.args.at(-1)!, /--checkout '\/tmp\/with space'/);
  });
});

describe("/vuln-bot through pi", { timeout: 120_000 }, () => {
  test("exit codes pass through: 0, 1 (an unusable report), 2 (a usage error)", async () => {
    const runs = realpathSync(mkdtempSync(join(tmpdir(), "vuln-bot-launch-")));
    const ok = capture();
    assert.equal(await runLaunch(["publish", "--mode", "issues", "--runs-dir", runs, "--plan", "x", "--sha", SHA, "--repo", "o/r"], ok.io), 0, ok.out.stderr);
    assert.ok(existsSync(join(runs, readdirSync(runs)[0]!, "publish.json")), "the stage ran inside pi and wrote its record");

    const failed = capture();
    const code = await runLaunch(["plan", "--mode", "full", "--runs-dir", runs, "--report", join(FIXTURES, "mend-empty.json"), "--sha", SHA, "--repo", "o/r"], failed.io);
    assert.equal(code, 1, failed.out.stderr);
    assert.match(failed.out.stderr, /the scan is not usable/);

    const usage = capture();
    assert.equal(await runLaunch(["plan", "--mode", "yolo"], usage.io), 2);
    assert.match(usage.out.stderr, /--mode must be one of/);

    const unknown = capture();
    assert.equal(await runLaunch(["deploy"], unknown.io), 2);
  });

  test("loaded by path: a missing package exits 1", async () => {
    const c = capture();
    const missing = join(tmpdir(), "no-such-vuln-bot-package");
    assert.equal(await runLaunch(["publish", "--mode", "issues"], c.io, { packageDir: missing }), 1);
    assert.match(c.out.stderr, /no-such-vuln-bot-package/);
  });

  test("stdin is closed: the launcher returns even when its own stdin stays open", async () => {
    const runs = realpathSync(mkdtempSync(join(tmpdir(), "vuln-bot-launch-")));
    const child = spawn(process.execPath, [MAIN, "launch", "publish", "--mode", "issues", "--runs-dir", runs, "--plan", "x", "--sha", SHA, "--repo", "o/r"], { stdio: ["pipe", "pipe", "pipe"] });
    const code = await new Promise<number | null>((done) => child.once("close", (c) => done(c)));
    child.stdin.destroy();
    assert.equal(code, 0);
    assert.equal(readFileSync(join(runs, readdirSync(runs)[0]!, "publish.json"), "utf8").includes('"exitCode": 0'), true);
  });
});
