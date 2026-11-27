/**
 * The launcher (item 33): starts pi with the `/vuln-bot <stage>` command.
 * Adapted from review-bot src/cli/launch.ts at commit 7fcb9d0.
 *
 * - pi comes from this install's node_modules (pinned), never from PATH.
 * - It loads exactly one package, `pi-vuln`, by path (`-ne -e`): a package
 *   already on the machine cannot register a `/vuln-bot` of its own, and a
 *   missing path exits 1.
 * - No skills, prompt templates, themes, context files or session file;
 *   `--offline` and `PI_OFFLINE=1`: pi itself uses no network (the stage's
 *   GitHub calls and the agent's network are not affected).
 * - pi's own agent directory is a new, empty private one; its working
 *   directory a new, empty one with no `.git` or context file above it.
 * - stdin is closed (pi waits while it is open); SIGTERM, SIGINT and SIGHUP
 *   are forwarded, so a cancelled job still writes its files; the exit code
 *   is the command's.
 * - The six path options are made absolute against the launcher's working
 *   directory, since pi runs elsewhere.
 */
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, parse, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { OPTIONS, PATH_OPTIONS, parseRawOptions, type Stage, UsageError } from "../config.ts";
import { requireExplicitBareRepository } from "../core/git-env.ts";
import type { Io } from "../stages/context.ts";
import { quoteCommandArgs } from "./command-args.ts";
import { isStage, STAGE_USAGE } from "./stage.ts";

export const LAUNCH_USAGE = `Launch:
  vuln-bot launch <plan|fix|publish> [options]
      The stage in pi, as the /vuln-bot command of the pi-vuln package: pi
      from this install, started with -ne -e <pi-vuln>, --offline, stdin
      closed and an empty working directory. Relative paths are made
      absolute. The exit code is the stage's.
`;

/** The `pi-vuln` package directory of this install. */
export const PI_VULN_DIR = fileURLToPath(new URL("../../pi-vuln", import.meta.url));

/** pi's CLI from this install's node_modules (pinned), never one on PATH. */
export function piCliPath(): string {
  const main = fileURLToPath(import.meta.resolve("@earendil-works/pi-coding-agent"));
  const cli = join(dirname(main), "bundle", "cli.js");
  if (!existsSync(cli)) throw new Error(`pi's CLI is not at ${cli}; run npm ci --ignore-scripts`);
  return cli;
}

/**
 * Names that make pi or another harness pick up context or a repository
 * from a parent directory. Copied from review-bot src/platform/snapshot.ts
 * (`CONTEXT_NAMES`, `assertIsolatedLocation`) at commit 7fcb9d0.
 */
export const CONTEXT_NAMES = [".git", "AGENTS.md", "AGENTS.override.md", "CLAUDE.md"] as const;

/** Throws when `dir` or any parent contains a `.git` entry or a context file. */
export function assertIsolatedLocation(dir: string): void {
  let current = resolve(dir);
  const root = parse(current).root;
  for (;;) {
    for (const name of CONTEXT_NAMES) {
      if (existsSync(join(current, name))) throw new Error(`${dir} is not isolated: ${join(current, name)} exists`);
    }
    if (current === root) return;
    current = dirname(current);
  }
}

export interface LaunchOptions {
  /** Environment for pi; default process.env. */
  env?: NodeJS.ProcessEnv;
  /** pi's cli.js; default `piCliPath()`. */
  piCli?: string;
  /** The package to load; default `PI_VULN_DIR`. Tests use a missing path. */
  packageDir?: string;
}

export interface PiLaunch {
  command: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
  /** Removes the working directory and the private agent directory. */
  cleanup(): void;
}

class LaunchConfigError extends Error {}

/** The stage's options with every path made absolute, in the option table's order. Throws UsageError. */
export function absoluteStageArgs(argv: readonly string[]): string[] {
  const values = parseRawOptions(argv);
  const paths = new Set<string>(PATH_OPTIONS);
  const out: string[] = [];
  for (const name of Object.keys(OPTIONS) as Array<keyof typeof OPTIONS>) {
    const value = values[name];
    if (value === undefined) continue;
    out.push(`--${name}`, paths.has(name) ? resolve(value) : value);
  }
  return out;
}

/** Everything needed to start pi; creates the empty directories. Throws UsageError or LaunchConfigError. */
export function prepareLaunch(stage: Stage, argv: readonly string[], options: LaunchOptions = {}): PiLaunch {
  const stageArgs = absoluteStageArgs(argv);
  const temp = realpathSync(tmpdir());
  const created: string[] = [];
  const cleanup = () => {
    for (const dir of created) rmSync(dir, { recursive: true, force: true });
  };
  try {
    const cwd = mkdtempSync(join(temp, "vuln-bot-pi-cwd-"));
    created.push(cwd);
    try {
      assertIsolatedLocation(cwd);
    } catch {
      throw new LaunchConfigError(`the temporary directory ${temp} has a .git entry or a context file in or above it; set TMPDIR to another directory`);
    }
    const piAgentDir = mkdtempSync(join(temp, "vuln-bot-pi-agent-"));
    created.push(piAgentDir);
    const env: NodeJS.ProcessEnv = {
      ...(options.env ?? process.env),
      PI_CODING_AGENT_DIR: piAgentDir,
      PI_OFFLINE: "1",
      PI_SKIP_VERSION_CHECK: "1",
      PI_TELEMETRY: "0",
    };
    requireExplicitBareRepository(env);
    const args = [
      options.piCli ?? piCliPath(),
      "-ne",
      "-e",
      options.packageDir ?? PI_VULN_DIR,
      "-ns",
      "-np",
      "--no-themes",
      "-nc",
      "-na",
      "--no-session",
      "--offline",
      "-p",
      `/vuln-bot ${quoteCommandArgs([stage, ...stageArgs])}`,
    ];
    return { command: process.execPath, args, cwd, env, cleanup };
  } catch (e) {
    cleanup();
    throw e;
  }
}

const SIGNALS = ["SIGTERM", "SIGINT", "SIGHUP"] as const;
const SIGNAL_NUMBERS: Record<string, number> = { SIGHUP: 1, SIGINT: 2, SIGTERM: 15 };

/** `vuln-bot launch <stage> …`: run pi with the command; resolves to its exit code. */
export async function runLaunch(argv: readonly string[], io: Io, options: LaunchOptions = {}): Promise<number> {
  const [stage, ...rest] = argv;
  if (!isStage(stage)) {
    io.stderr(`vuln-bot launch: unknown stage ${JSON.stringify(stage ?? "")}\n\n${LAUNCH_USAGE}\n${STAGE_USAGE}\n`);
    return 2;
  }
  let launch: PiLaunch;
  try {
    launch = prepareLaunch(stage, rest, options);
  } catch (e) {
    if (e instanceof UsageError) {
      io.stderr(`vuln-bot launch: ${e.message}\n\n${LAUNCH_USAGE}\n${STAGE_USAGE}\n`);
      return 2;
    }
    if (e instanceof LaunchConfigError) {
      io.stderr(`vuln-bot: configuration error: ${e.message}\n`);
      return 1;
    }
    throw e;
  }
  try {
    return await new Promise<number>((done, fail) => {
      const child = spawn(launch.command, launch.args, { cwd: launch.cwd, env: launch.env, stdio: ["ignore", "pipe", "pipe"] });
      child.stdout.setEncoding("utf8").on("data", (t: string) => io.stdout(t));
      child.stderr.setEncoding("utf8").on("data", (t: string) => io.stderr(t));
      let exited: number | undefined;
      let streams = 2;
      const settle = () => {
        if (exited !== undefined && streams === 0) done(exited);
      };
      for (const stream of [child.stdout, child.stderr]) {
        stream.once("close", () => {
          streams--;
          settle();
        });
      }
      const forward = (signal: NodeJS.Signals) => () => void child.kill(signal);
      const handlers = SIGNALS.map((s) => [s, forward(s)] as const);
      for (const [s, h] of handlers) process.on(s, h);
      const stop = () => {
        for (const [s, h] of handlers) process.off(s, h);
      };
      child.once("error", (e) => {
        stop();
        fail(e);
      });
      child.once("exit", (code, signal) => {
        stop();
        exited = code ?? 128 + (SIGNAL_NUMBERS[signal ?? ""] ?? 0);
        settle();
      });
    });
  } finally {
    launch.cleanup();
  }
}
