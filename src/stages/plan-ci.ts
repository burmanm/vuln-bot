/**
 * The plan stage for a bot PR whose CI failed (`--pr`; design: "CI failures
 * go back to the agent", C-1 to C-6). It reads GitHub and writes `plan.json`
 * with the failed jobs; it changes nothing.
 *
 * 1. The PR must be vuln-bot's, open, and untouched: one commit, on the
 *    commit that was scanned, and no correction before (C-4). `--retry`
 *    allows another round while every commit is a bot's.
 * 2. Every watched job must be done. Each watched workflow that finishes
 *    starts a run, so the last one sees them all.
 * 3. A failure that the default branch has too, or that is in a set-up step,
 *    is not the change's (C-2).
 * 4. The findings come from the plan of the run that opened the PR, which
 *    must be a run of this workflow on the default branch: the PR's body
 *    names it, and people can edit that.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Value } from "typebox/value";
import { type Options, readAgentConfig } from "../config.ts";
import { type CiConfig, type CiJob, type FailedJob, failedJobs, logExcerpt, unfinished, watchedRuns } from "../core/ci.ts";
import { canonicalId, type CiFailure, FixResult, type FixResultEntry, Plan, type PrMarker, schemaErrors } from "../core/schemas.ts";
import { clientFromEnv, GitHubApiError } from "../github/client.ts";
import { Repo } from "../github/repo.ts";
import { appendSummary, redact, writeOutputs, writeRecord } from "../record.ts";
import { Nothing, untouchedPull } from "./bot-pull.ts";
import { errorText, runIdOf, type StageContext } from "./context.ts";
import { FIX_FILES } from "./fix-files.ts";
import { planPath } from "./plan.ts";

/** Characters of log for one job, and for all of them. */
const MAX_LOG = 12_000;
const MAX_LOGS = 48_000;
/** How many finished runs of a workflow on the default branch are searched for a job. */
const BASE_RUNS = 5;
/** One file of a zip archive. */
function unzip(bytes: Uint8Array, name: string): string {
  const dir = mkdtempSync(join(tmpdir(), "vuln-bot-artifact-"));
  try {
    const file = join(dir, "a.zip");
    writeFileSync(file, bytes);
    const r = spawnSync("unzip", ["-p", file, name], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    if (r.error !== undefined || r.status !== 0) throw new Error(`cannot read ${name} in the artifact: ${r.error?.message ?? (r.stderr.trim() || `exit ${r.status}`)}`);
    return r.stdout;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The plan of the run that opened the PR, and what its fix stage reported. */
async function sourceRun(repo: Repo, marker: PrMarker, env: NodeJS.ProcessEnv): Promise<{ plan: Plan; results: FixResultEntry[] }> {
  const id = /^(\d+)-\d+$/.exec(marker.run)?.[1];
  if (id === undefined) throw new Nothing(`the PR's marker names no Actions run: ${marker.run}`);
  const workflow = /^[^/]+\/[^/]+\/(.+)@/.exec(env.GITHUB_WORKFLOW_REF ?? "")?.[1];
  if (workflow === undefined) throw new Error("GITHUB_WORKFLOW_REF is not set, so the run that opened the PR cannot be checked");
  const run = await repo.getRun(Number(id));
  if (run.path !== workflow || run.headBranch !== (await repo.getDefaultBranch()) || !run.sameRepo) throw new Nothing(`run ${id}, which the PR's marker names, is not a run of ${workflow} on the default branch`);
  const zip = await repo.artifact(Number(id), "vuln-bot-plan");
  if (zip === undefined) throw new Nothing(`the plan of run ${id} is gone (artifacts are kept for 7 days)`);
  const plan: unknown = JSON.parse(unzip(zip, "plan.json"));
  if (!Value.Check(Plan, plan)) throw new Nothing(`the plan of run ${id} is from another version of vuln-bot: ${schemaErrors(Plan, plan)}`);
  if (plan.scanSha !== marker.scanSha) throw new Nothing(`the plan of run ${id} is for another commit`);
  let results: FixResultEntry[] = [];
  try {
    const fix = await repo.artifact(Number(id), "vuln-bot-fix");
    const data: unknown = fix !== undefined ? JSON.parse(unzip(fix, FIX_FILES.result)) : undefined;
    if (Value.Check(FixResult, data)) results = data.results.map((r) => ({ ...r, id: canonicalId(r.id) }));
  } catch {
    // Only the wording of the PR's notes depends on it.
  }
  return { plan, results };
}

/** The failed watched jobs that the change may have caused. */
async function failuresOf(repo: Repo, config: CiConfig, sha: string, record: Record<string, unknown>): Promise<FailedJob[]> {
  const runs = watchedRuns(config, await repo.runsFor(sha));
  if (runs.length === 0) throw new Nothing(`none of the watched workflows has run on ${sha.slice(0, 12)}`);
  const jobs = new Map<number, CiJob[]>();
  const jobsOf = async (id: number) => {
    const known = jobs.get(id) ?? (await repo.runJobs(id));
    jobs.set(id, known);
    return known;
  };
  const waiting: string[] = [];
  for (const run of runs) waiting.push(...unfinished(config[run.workflow]!, run, await jobsOf(run.id)));
  if (waiting.length > 0) throw new Nothing(`these jobs are not done yet: ${waiting.join(", ")}`);

  const failed: FailedJob[] = [];
  const ignored: Record<string, string> = {};
  for (const run of runs) {
    const r = failedJobs(config[run.workflow]!, run, await jobsOf(run.id));
    for (const f of r.setup) ignored[`${run.workflow}: ${f.job.name}`] = `it failed in the set-up step "${f.step!.name}"`;
    for (const f of r.failed) {
      let base: string | null | undefined;
      for (const b of await repo.finishedRuns(run.workflowId, await repo.getDefaultBranch(), BASE_RUNS)) {
        base = (await jobsOf(b.id)).find((j) => j.name === f.job.name && (j.conclusion === "failure" || j.conclusion === "success"))?.conclusion;
        if (base !== undefined) break;
      }
      if (base === "failure") ignored[`${run.workflow}: ${f.job.name}`] = "it also fails on the default branch";
      else failed.push(f);
    }
  }
  record.ignoredFailures = ignored;
  if (failed.length === 0) throw new Nothing(Object.keys(ignored).length > 0 ? `the change is not to blame for: ${Object.entries(ignored).map(([k, why]) => `${k} (${why})`).join(", ")}` : "no watched job failed");
  return failed;
}

export async function runCiPlanStage(o: Options, ctx: StageContext): Promise<number> {
  const { env, io } = ctx;
  const now = ctx.now ?? Date.now;
  if (o.runsDir === undefined) throw new Error("give --runs-dir, where run records go");
  if (o.repo === undefined) throw new Error("no repository: give --repo or set GITHUB_REPOSITORY");
  const runsDir = o.runsDir;
  const mode = o.onDefaultBranch ? o.mode : "dry-run";
  const run = runIdOf(env);
  const record: Record<string, unknown> = { job: "plan-ci", run, mode, pr: o.pr, startedAt: new Date(now()).toISOString() };
  const finish = (message: string, outputs: Record<string, string>) => {
    record.message = message;
    record.finishedAt = new Date(now()).toISOString();
    writeRecord(runsDir, "plan-ci", record, env);
    writeOutputs({ mode, ids: "", sha: "", pr: "", "has-fix-work": "false", ...outputs }, env);
    appendSummary({ title: `vuln-bot CI check (${mode})`, message, rows: [] }, env);
    io.stderr(`vuln-bot: ${message}\n`);
    return 0;
  };

  const { ci } = readAgentConfig(o.agentDir).settings;
  if (ci === undefined || Object.keys(ci).length === 0) return finish("vulnBot.ci lists no CI jobs, so there is nothing to look at.", {});
  if (mode === "issues") return finish("Nothing to correct in issues mode.", {});
  const repo = new Repo(clientFromEnv(env, { ...(ctx.fetch ? { fetch: ctx.fetch } : {}), log: (l) => io.stderr(`${l}\n`) }), o.repo);
  try {
    const { pull, marker } = await untouchedPull(repo, o.pr!, o.retry);
    Object.assign(record, { number: pull.number, headSha: pull.headSha, marker });
    const failed = await failuresOf(repo, ci, pull.headSha, record);
    const source = await sourceRun(repo, marker, env);
    const ids = [...new Set(marker.ids.map(canonicalId))].filter((id) => source.plan.fix.findings.some((f) => canonicalId(f.id) === id));
    if (ids.length === 0) throw new Nothing(`the plan of run ${marker.run} has none of the PR's IDs`);

    const max = Math.min(MAX_LOG, Math.floor(MAX_LOGS / failed.length));
    const failures: CiFailure[] = [];
    for (const f of failed) {
      let log: string;
      try {
        log = logExcerpt(await repo.jobLog(f.job.id), max, f.step?.startedAt);
      } catch (e) {
        if (!(e instanceof GitHubApiError)) throw e;
        log = `(the log cannot be read: ${errorText(e)})`;
      }
      failures.push({ workflow: f.run.workflow, job: f.job.name, ...(f.step !== undefined ? { step: f.step.name } : {}), log });
    }
    const plan: Plan = redact(
      {
        run,
        mode,
        scanSha: pull.headSha,
        tracker: source.plan.tracker,
        fix: { ids, findings: source.plan.fix.findings.filter((f) => ids.includes(canonicalId(f.id))) },
        issueNumbers: source.plan.issueNumbers,
        ...(source.plan.alertNumbers !== undefined ? { alertNumbers: source.plan.alertNumbers } : {}),
        retryLabelSeen: [],
        ci: { pr: pull.number, baseSha: marker.scanSha, results: source.results.filter((r) => ids.includes(r.id)), failures },
      },
      env,
    );
    const file = planPath({ ...o, runsDir });
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, `${JSON.stringify(plan, null, 2)}\n`);
    record.plan = plan;
    return finish(`These jobs failed on PR #${pull.number}, and the agent gets their logs: ${failures.map((f) => `${f.workflow}: ${f.job}`).join(", ")}.`, { ids: ids.join(","), sha: pull.headSha, pr: String(pull.number), "has-fix-work": "true" });
  } catch (e) {
    if (e instanceof Nothing) return finish(`Nothing goes back to the agent: ${e.message}.`, {});
    record.error = errorText(e);
    writeRecord(runsDir, "plan-ci", record, env);
    throw e;
  }
}

