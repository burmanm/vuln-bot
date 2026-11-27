/**
 * Run records and the job summary (item 20, G-6).
 *
 * Each job writes `<runs-dir>/<GITHUB_RUN_ID>-<GITHUB_RUN_ATTEMPT>/<job>.json`.
 * Known secret values are replaced with `[redacted]` before anything is
 * written: the value of `BOB_API_KEY`, of every variable whose name contains
 * `TOKEN`, and of `ACTIONS_*` variables.
 */
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { jobSummary, type SummaryParts } from "./core/render.ts";

export const REDACTED = "[redacted]";
/** Shorter values are not treated as secrets: replacing `true` or `1` everywhere would garble the record. */
const MIN_SECRET_LENGTH = 8;

/** The secret values in an environment, longest first. */
export function secretValues(env: NodeJS.ProcessEnv): string[] {
  const values = new Set<string>();
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined || value.length < MIN_SECRET_LENGTH) continue;
    if (name === "BOB_API_KEY" || name.toUpperCase().includes("TOKEN") || name.startsWith("ACTIONS_")) values.add(value);
  }
  return [...values].sort((a, b) => b.length - a.length);
}

/** `value` with every secret of `env` replaced, in strings at any depth (keys included). */
export function redact<T>(value: T, env: NodeJS.ProcessEnv): T {
  const secrets = secretValues(env);
  if (secrets.length === 0) return value;
  const text = (s: string) => secrets.reduce((acc, secret) => acc.split(secret).join(REDACTED), s);
  const walk = (v: unknown): unknown => {
    if (typeof v === "string") return text(v);
    if (Array.isArray(v)) return v.map(walk);
    if (typeof v === "object" && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [text(k), walk(x)]));
    return v;
  };
  return walk(value) as T;
}

/** The run's directory name: `<GITHUB_RUN_ID>-<GITHUB_RUN_ATTEMPT>`, or `local-<time>` outside Actions. */
export function runKey(env: NodeJS.ProcessEnv, now: () => number = Date.now): string {
  return env.GITHUB_RUN_ID ? `${env.GITHUB_RUN_ID}-${env.GITHUB_RUN_ATTEMPT || "1"}` : `local-${now()}`;
}

/** Write the job's record, redacted. Returns its path. */
export function writeRecord(runsDir: string, job: string, data: unknown, env: NodeJS.ProcessEnv, key: string = runKey(env)): string {
  const dir = join(runsDir, key);
  mkdirSync(dir, { recursive: true });
  const file = join(dir, `${job}.json`);
  writeFileSync(file, `${JSON.stringify(redact(data, env), null, 2)}\n`);
  return file;
}

/** Append the job summary to `$GITHUB_STEP_SUMMARY`, when it is set. Returns the Markdown. */
export function appendSummary(parts: SummaryParts, env: NodeJS.ProcessEnv): string {
  const md = redact(jobSummary(parts), env);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${md}\n`);
  return md;
}

/**
 * Append outputs to `$GITHUB_OUTPUT`. Copied from review-bot src/cli/ci.ts
 * (`writeOutputs`) at commit 7fcb9d0; it writes nowhere when the variable
 * is unset, instead of to stdout.
 */
export function writeOutputs(values: Record<string, string>, env: NodeJS.ProcessEnv): void {
  const lines = Object.entries(values)
    .map(([k, v]) => `${k}=${v.replace(/[\r\n]+/g, " ")}`)
    .join("\n");
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `${lines}\n`);
}
