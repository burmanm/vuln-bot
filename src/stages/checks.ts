/**
 * The repository's own checks on the change (design: "vuln-bot checks the
 * agent's work", W-1 to W-5). An agent that is told to build its change may
 * not do it, so plain code does, in the fix job.
 *
 * - A check runs when a changed file is under one of its paths, and passes
 *   when its command exits with 0. What it changes in tracked files is undone.
 * - A check that fails is tried on the scanned commit too: when it also fails
 *   there, the change is not to blame, and the check is not used in this run.
 * - `go mod tidy` runs in each module whose go.mod or go.sum the agent
 *   changed, and its changes are kept.
 * - The commands get the agent's environment without its secrets.
 */
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { agentEnv } from "../agent/acp/fix-step.ts";
import type { CheckConfig } from "../core/schemas.ts";
import { secretValues } from "../record.ts";
import { git } from "./patch.ts";

/** How much of a command's output is kept: the end, where the error is. */
const MAX_OUTPUT = 8000;
/** After the command has exited, how long to wait for something that still holds its output. */
const DRAIN_MS = 2_000;
const TIDY_MINUTES = 10;

export interface CheckFailure {
  name: string;
  /** What failed, as the agent can run it; missing when plain code found it. */
  command?: string;
  directory?: string;
  why: string;
  output: string;
}

export interface CommandResult {
  ok: boolean;
  /** `exit 1`, `stopped after 600 s` … */
  why: string;
  timedOut: boolean;
  output: string;
  ms: number;
}

/** Run a shell command in its own process group; nothing it started is left when this returns. */
export async function runCommand(command: string, o: { cwd: string; env: NodeJS.ProcessEnv; timeoutMs: number; signal?: AbortSignal }): Promise<CommandResult> {
  const started = performance.now();
  const child = spawn("bash", ["-eo", "pipefail", "-c", command], { cwd: o.cwd, env: o.env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  for (const stream of [child.stdout, child.stderr]) {
    stream.setEncoding("utf8");
    stream.on("data", (text: string) => void (output = (output + text).slice(-4 * MAX_OUTPUT)));
  }
  const kill = () => {
    if (child.pid === undefined) return;
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      // The whole group has already exited.
    }
  };
  let stopped: string | undefined;
  let timedOut = false;
  const timer = setTimeout(() => {
    stopped = `stopped after ${Math.round(o.timeoutMs / 1000)} s`;
    timedOut = true;
    kill();
  }, Math.max(0, o.timeoutMs));
  const onAbort = () => {
    stopped ??= "stopped with the session";
    kill();
  };
  o.signal?.addEventListener("abort", onAbort, { once: true });
  if (o.signal?.aborted) onAbort();
  const closed = new Promise<void>((resolve) => child.once("close", () => resolve()));
  const ended = await new Promise<string>((resolve) => {
    child.once("error", (e) => resolve(`cannot start: ${e.message}`));
    child.once("exit", (code, signal) => resolve(signal !== null ? `ended by ${signal}` : `exit ${code}`));
  });
  clearTimeout(timer);
  o.signal?.removeEventListener("abort", onAbort);
  kill();
  await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, DRAIN_MS).unref())]);
  child.stdout.destroy();
  child.stderr.destroy();
  const why = stopped ?? ended;
  return { ok: why === "exit 0", why, timedOut, output: output.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "").slice(-MAX_OUTPUT), ms: Math.round(performance.now() - started) };
}

/** The directory of a check, "" for the root. */
const root = (directory: string): string => (directory === "." ? "" : directory);
const under = (path: string, prefix: string): boolean => prefix === "" || path === prefix || path.startsWith(`${prefix}/`);

export class Checker {
  /** Every command that ran, for the record. */
  readonly log: Array<Record<string, unknown>> = [];
  private readonly checkout: string;
  private readonly sha: string;
  private readonly checks: readonly CheckConfig[];
  private readonly env: NodeJS.ProcessEnv;
  private readonly timeLeft: () => number;
  /** Commands that fail on the scanned commit. */
  private readonly broken = new Set<string>();

  constructor(o: { checkout: string; sha: string; checks: readonly CheckConfig[]; env: NodeJS.ProcessEnv; timeLeft?: () => number }) {
    this.checkout = o.checkout;
    this.sha = o.sha;
    this.checks = o.checks;
    const secrets = new Set(secretValues(o.env));
    this.env = agentEnv(Object.fromEntries(Object.entries(o.env).filter(([, v]) => v === undefined || !secrets.has(v))), undefined);
    this.timeLeft = o.timeLeft ?? (() => Number.POSITIVE_INFINITY);
  }

  /** The working tree as a git tree. */
  snapshot(): string {
    git(this.checkout, ["add", "-A"]);
    return git(this.checkout, ["write-tree"]).stdout.trim();
  }

  /** Put the working tree back. Ignored files, such as node_modules, stay as they are. */
  restore(tree: string): void {
    git(this.checkout, ["read-tree", "--reset", tree]);
    git(this.checkout, ["checkout-index", "-f", "-a"]);
    git(this.checkout, ["clean", "-fdq"]);
  }

  private changed(from: string, to: string): string[] {
    return git(this.checkout, ["diff", "--name-only", "--no-renames", "-z", from, to]).stdout.split("\0").filter((p) => p !== "");
  }

  /** Check what changed since the tree `from`. Empty when everything passes. */
  async verify(from: string, o: { phase: string; tidy: boolean; signal?: AbortSignal }): Promise<CheckFailure[]> {
    const failures: CheckFailure[] = [];
    let tree = this.snapshot();
    const attempt = async (name: string, command: string, directory: string, minutes: number) => {
      const key = `${directory}\0${command}`;
      if (this.broken.has(key) || o.signal?.aborted) return true;
      const run = async (on: string) => {
        const r = await runCommand(command, { cwd: join(this.checkout, directory), env: this.env, timeoutMs: Math.min(minutes * 60_000, this.timeLeft()), ...(o.signal ? { signal: o.signal } : {}) });
        this.log.push({ phase: o.phase, name, directory, command, on, ok: r.ok, why: r.why, ms: r.ms, ...(r.ok ? {} : { output: r.output }) });
        return r;
      };
      const r = await run("the change");
      if (r.ok || o.signal?.aborted) return r.ok;
      if (!r.timedOut) {
        this.restore(this.sha);
        try {
          if (!existsSync(join(this.checkout, directory)) || !(await run("the scanned commit")).ok) {
            if (!o.signal?.aborted) this.broken.add(key);
            return true;
          }
        } finally {
          this.restore(tree);
        }
      }
      failures.push({ name, command, directory, why: r.why, output: r.output });
      return false;
    };

    if (o.tidy) {
      const modules = new Set(this.changed(from, tree).filter((p) => ["go.mod", "go.sum"].includes(basename(p))).map((p) => dirname(p)));
      for (const directory of [...modules].sort()) {
        if (!existsSync(join(this.checkout, directory, "go.mod"))) continue;
        if (await attempt("go mod tidy", "go mod tidy", directory, TIDY_MINUTES)) tree = this.snapshot();
        else this.restore(tree);
      }
    }
    const paths = this.changed(from, tree);
    for (const c of this.checks) {
      const directory = c.directory ?? ".";
      const prefixes = c.paths ?? [root(directory)];
      if (!paths.some((p) => prefixes.some((x) => under(p, x)))) continue;
      if (!existsSync(join(this.checkout, directory))) continue;
      try {
        await attempt(c.name, c.run, directory, c.minutes ?? 10);
      } finally {
        this.restore(tree);
      }
    }
    return failures;
  }
}

/** One line for a note: which checks failed, and how. */
export function failedChecks(failures: readonly CheckFailure[]): string {
  return failures.map((f) => `${f.name} (${f.why})`).join(", ");
}

/** The end of the first failure's output, short enough for a note. */
export function lastLines(failures: readonly CheckFailure[], max = 500): string {
  return (failures[0]?.output ?? "").trim().slice(-max).trim();
}
