/**
 * What failed in the CI of a bot PR (design: "CI failures go back to the
 * agent", C-1 to C-6): which jobs count, whether they are done, and the part
 * of a log that shows the failure. Pure functions; src/stages/plan-ci.ts
 * reads GitHub.
 */

/** Job names to watch per workflow name; `*` matches anything. Other jobs are never looked at (C-1). */
export type CiConfig = Readonly<Record<string, readonly string[]>>;

export interface CiStep {
  name: string;
  conclusion: string | null;
  startedAt?: string;
}
export interface CiJob {
  id: number;
  name: string;
  status: string;
  conclusion: string | null;
  steps: CiStep[];
}
export interface CiRun {
  id: number;
  workflowId: number;
  /** The workflow's name. */
  workflow: string;
  event: string;
  status: string;
}

export interface FailedJob {
  run: CiRun;
  job: CiJob;
  /** The step that failed; missing when GitHub names none. */
  step?: CiStep;
}

export function nameMatches(pattern: string, name: string): boolean {
  const re = pattern.split("*").map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*");
  return new RegExp(`^${re}$`, "s").test(name);
}

/** The newest run of each watched workflow for the PR. */
export function watchedRuns(config: CiConfig, runs: readonly CiRun[]): CiRun[] {
  return Object.keys(config).flatMap((w) => runs.filter((r) => r.workflow === w && r.event === "pull_request").sort((a, b) => b.id - a.id).slice(0, 1));
}

/** Watched jobs that are still to finish. A job that waits for another one is not listed by GitHub yet, so it counts while its run goes on. */
export function unfinished(patterns: readonly string[], run: CiRun, jobs: readonly CiJob[]): string[] {
  if (run.status === "completed") return [];
  return patterns.flatMap((p) => {
    const matching = jobs.filter((j) => nameMatches(p, j.name));
    if (matching.length === 0) return [`${run.workflow}: ${p}`];
    return matching.filter((j) => j.status !== "completed").map((j) => `${run.workflow}: ${j.name}`);
  });
}

/** The runner's own steps, and those that fetch actions, tools or a login: a failure there is not the change's (C-2). */
const SETUP_STEP = /^(Set up job|Initialize containers|Stop containers|Complete job|Post .*)$|^Run (actions\/|docker\/(login|setup-)[^/]*@)/;

/** The failed watched jobs of one run, and those whose failure cannot come from the change. */
export function failedJobs(patterns: readonly string[], run: CiRun, jobs: readonly CiJob[]): { failed: FailedJob[]; setup: FailedJob[] } {
  const out: { failed: FailedJob[]; setup: FailedJob[] } = { failed: [], setup: [] };
  for (const job of jobs) {
    if (job.conclusion !== "failure" || !patterns.some((p) => nameMatches(p, job.name))) continue;
    const step = job.steps.find((s) => s.conclusion === "failure");
    (step !== undefined && SETUP_STEP.test(step.name) ? out.setup : out.failed).push({ run, job, ...(step !== undefined ? { step } : {}) });
  }
  return out;
}

const TIMESTAMP = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z ?/;
const ERROR_LINE = /\b(error|errors|fail|failed|failure|fatal|panic|exception|cannot|can't|undefined)\b|✕|●|^--- FAIL/i;
const CONTEXT = 3;

/**
 * The part of a job log that shows the failure, at most `max` characters:
 * from the start of the failed step to the last error GitHub marks, because
 * clean-up follows it. When that is too long, the end of it, after the first
 * lines that look like errors.
 */
export function logExcerpt(raw: string, max: number, stepStartedAt?: string): string {
  const from = stepStartedAt?.slice(0, 19);
  let lines: string[] = [];
  let inStep = from === undefined;
  let end = -1;
  for (const line of raw.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const at = TIMESTAMP.exec(line);
    if (!inStep && at !== null && at[1]! >= from!) inStep = true;
    if (!inStep) continue;
    const text = line.slice(at?.[0].length ?? 0).replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "").replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "").trimEnd();
    if (text.startsWith("##[error]")) end = lines.length;
    if (text !== "##[endgroup]") lines.push(text.replace(/^##\[(?:group|command|error|warning)\]/, (m) => (m === "##[error]" ? "Error: " : "")));
  }
  if (end >= 0) lines = lines.slice(0, end + 1);
  const text = lines.join("\n").trim();
  if (text.length <= max) return text;

  const tail = text.slice(-Math.floor(max * 0.6)).replace(/^[^\n]*\n/, "");
  const before = lines.slice(0, Math.max(0, lines.length - tail.split("\n").length));
  const keep = new Set<number>();
  before.forEach((l, i) => {
    if (ERROR_LINE.test(l)) for (let k = Math.max(0, i - CONTEXT); k <= Math.min(before.length - 1, i + CONTEXT); k++) keep.add(k);
  });
  let head = "";
  let last = -1;
  for (const i of [...keep].sort((a, b) => a - b)) {
    const next = `${i > last + 1 ? "[…]\n" : ""}${before[i]!.slice(0, 500)}\n`;
    if (head.length + next.length > max - tail.length - 10) break;
    head += next;
    last = i;
  }
  return `${head}[…]\n${tail}`;
}
