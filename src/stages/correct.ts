/**
 * The publish stage for a bot PR whose CI failed (`--pr`; design: "CI
 * failures go back to the agent", C-3 to C-5). Like publish.ts it holds the
 * App's token, runs no repository code, and trusts nothing the fix job
 * uploaded: the PR, the IDs and the commit come from the plan job's outputs,
 * and the PR is read again from GitHub.
 *
 * - The correction is pushed as a second commit, never forced: when someone
 *   else has pushed in the meantime, GitHub refuses it.
 * - IDs whose update was undone leave the PR's title, body and marker, and
 *   are recorded as `not-fixed`.
 * - One comment says what happened, also when nothing was pushed. It is what
 *   keeps the PR from a second round.
 *
 * It imports nothing from src/sources/ or src/ecosystems/ (G-8).
 */
import { readFileSync } from "node:fs";
import { Value } from "typebox/value";
import { type Options, readAgentConfig } from "../config.ts";
import { ciComment, prBody, type SummaryRow } from "../core/render.ts";
import { canonicalId, type FixResultEntry, Plan, schemaErrors } from "../core/schemas.ts";
import { clientFromEnv } from "../github/client.ts";
import { Repo } from "../github/repo.ts";
import { appendSummary, writeRecord } from "../record.ts";
import { Nothing, untouchedPull } from "./bot-pull.ts";
import { errorText, repoUrlOf, runIdOf, type StageContext } from "./context.ts";
import { checkPatch, git } from "./patch.ts";
import { alertUrlsOf, commitAsApp, decideOutcomes, type FixArtifacts, type IdOutcome, prSubject, pushHead, readFixDir, recordOutcomes, row, sessionEnding, verifiedIssues } from "./publish.ts";

/** What to push, or why not. */
function decide(ids: readonly string[], fix: FixArtifacts | undefined, plan: Plan, checkout: string): { outcomes: IdOutcome[]; why?: string } {
  const none = (why: string, outcomes: IdOutcome[] = []) => ({ outcomes, why });
  if (fix === undefined) return none("the fix job left no artifact (it was stopped or timed out)");
  if (fix.session === undefined) return none(fix.sessionError ?? "no session.json");
  const ending = sessionEnding(fix.session, fix);
  if (ending !== undefined) return none(ending.reason.replace("; tried again next run", ""));
  const entries = (fix.result?.results ?? []).filter((r) => ids.includes(r.id));
  const asReported = entries.map((entry): IdOutcome => ({ id: entry.id, outcome: "none", reason: entry.note, entry }));
  if (fix.patch.trim() === "") return none("there is no correction to push.", asReported);
  if (!entries.some((r) => r.status === "fixed")) return none("none of the updates can be kept, so this PR can be closed.", asReported);
  const outcomes = decideOutcomes(ids, fix, (patch) => checkPatch(patch, checkout), plan.fix.findings);
  const refused = outcomes.find((x) => x.outcome === "refused");
  return refused !== undefined ? none(refused.reason) : { outcomes };
}

export async function runCorrectStage(o: Options, ctx: StageContext): Promise<number> {
  const { env, io } = ctx;
  const now = ctx.now ?? Date.now;
  if (o.runsDir === undefined) throw new Error("give --runs-dir, where run records go");
  if (o.plan === undefined) throw new Error("give --plan");
  if (o.sha === undefined) throw new Error("give --sha, the PR's head commit");
  if (o.repo === undefined) throw new Error("no repository: give --repo or set GITHUB_REPOSITORY");
  const runsDir = o.runsDir;
  const run = runIdOf(env);
  const record: Record<string, unknown> = { job: "publish", run, mode: o.mode, pr: o.pr, ids: o.ids ?? [], sha: o.sha, startedAt: new Date(now()).toISOString() };
  const rows: SummaryRow[] = [];
  let tracker: Plan["tracker"] = "alerts";
  const finish = (code: number, message: string, comment?: string) => {
    record.message = message;
    record.finishedAt = new Date(now()).toISOString();
    record.exitCode = code;
    writeRecord(runsDir, "publish", record, env);
    appendSummary({ title: `vuln-bot correction (${o.mode})`, message, tracker, ...(rows.length > 0 ? { rows } : {}) }, env);
    if (comment !== undefined && env.GITHUB_STEP_SUMMARY) appendSummary({ title: "The comment vuln-bot would leave (dry-run)", message: comment.replace(/<!--[\s\S]*?-->/g, "").trim() }, env);
    io.stderr(`vuln-bot: ${message}\n`);
    return code;
  };

  if (o.mode === "issues") return finish(0, "Nothing to correct in issues mode.");
  const plan = JSON.parse(readFileSync(o.plan, "utf8")) as unknown;
  if (!Value.Check(Plan, plan)) throw new Error(`plan.json does not match its schema: ${schemaErrors(Plan, plan)}`);
  tracker = plan.tracker;
  if (plan.ci === undefined || plan.scanSha !== o.sha) throw new Error(`plan.json is not for the PR's head ${o.sha}`);
  const ids = (o.ids ?? []).map(canonicalId).filter((id) => plan.fix.ids.includes(id));
  if (ids.length === 0) return finish(0, "No fix work.");
  const head = git(o.checkout, ["rev-parse", "HEAD"]).stdout.trim();
  if (head !== o.sha) throw new Error(`the checkout is at ${head}, not the PR's head ${o.sha}`);

  const repo = new Repo(clientFromEnv(env, { ...(ctx.fetch ? { fetch: ctx.fetch } : {}), log: (l) => io.stderr(`${l}\n`) }), o.repo);
  let target: Awaited<ReturnType<typeof untouchedPull>>;
  try {
    target = await untouchedPull(repo, o.pr!, o.retry);
    if (target.pull.headSha !== o.sha) throw new Nothing(`PR #${target.pull.number} has moved on to ${target.pull.headSha.slice(0, 12)}`);
  } catch (e) {
    if (e instanceof Nothing) return finish(0, `Nothing was pushed: ${e.message}.`);
    throw e;
  }
  const { pull, marker } = target;

  const fix = readFixDir(o.fixDir);
  record.session = fix?.session ?? null;
  const { outcomes, why } = decide(ids, fix, plan, o.checkout);
  record.outcomes = outcomes;
  if (why !== undefined) record.why = why;
  const entries = outcomes.flatMap((x) => (x.entry !== undefined ? [x.entry] : []));
  // An ID the agent gave no entry for keeps its update: nothing says that it was undone.
  const undone = why === undefined ? entries.filter((r) => r.status === "not-fixed") : [];
  const kept = ids.filter((id) => !undone.some((r) => r.id === id));
  const comment = ciComment({ failures: plan.ci.failures, pushed: why === undefined, undone, notes: entries, ...(why !== undefined ? { why } : {}), run, ...(o.runUrl !== undefined ? { runUrl: o.runUrl } : {}) });
  record.comment = comment;
  const findings = new Map(plan.fix.findings.map((f) => [canonicalId(f.id), f]));

  if (o.mode === "dry-run") {
    for (const x of outcomes) rows.push(row(x, findings.get(x.id), plan.alertNumbers?.[x.id], why !== undefined ? "nothing" : undone.some((r) => r.id === x.id) ? "would leave the PR" : "would stay in the PR"));
    return finish(0, `dry-run: nothing was written to GitHub. ${why === undefined ? `A correction would be pushed to PR #${pull.number}` : `Nothing would be pushed to PR #${pull.number}: ${why}`}`, comment);
  }

  const failures: string[] = [];
  if (why === undefined) {
    const settings = readAgentConfig(o.agentDir).settings;
    try {
      await commitAsApp(repo, env, o.checkout, fix!.patch, `${settings.commitPrefix} Correct the change after failed CI${undone.length > 0 ? `\n\nUndone: ${undone.map((r) => r.id).join(", ")}` : ""}`);
      pushHead(o.checkout, pull.headRef, false);
      record.pushed = true;
    } catch (e) {
      return finish(1, `The correction could not be pushed to PR #${pull.number}: ${errorText(e)}`);
    }

    const issueOf = plan.tracker === "alerts" ? new Map() : verifiedIssues(await repo.listBotIssues(), plan.issueNumbers);
    const before = new Map(plan.ci.results.map((r) => [canonicalId(r.id), r]));
    const reported = (id: string): FixResultEntry[] => {
      const r = entries.find((x) => x.id === id) ?? before.get(id);
      return r === undefined ? [] : [r];
    };
    if (undone.length > 0 || entries.some((r) => before.get(r.id)?.to !== r.to)) {
      try {
        const issueNumbers = Object.fromEntries([...issueOf].map(([id, i]) => [id, i.number]));
        const alertUrls = plan.tracker === "alerts" ? alertUrlsOf(`${repoUrlOf(env, o.repo)}/security`, findings, plan.alertNumbers ?? {}) : undefined;
        await repo.updatePull(pull.number, { title: prSubject(settings.commitPrefix, kept), body: prBody(ids.flatMap(reported), [...findings.values()], issueNumbers, { ...marker, ids: [...kept].sort() }, alertUrls) });
      } catch (e) {
        failures.push(`updating the text of PR #${pull.number}: ${errorText(e)}`);
      }
    }
    record.recorded = await recordOutcomes({ repo, plan, outcomes: outcomes.filter((x) => undone.some((r) => r.id === x.id)), findings, issueOf, run, at: () => new Date(now()).toISOString(), ...(o.runUrl !== undefined ? { runUrl: o.runUrl } : {}), rows, failures });
  }
  try {
    await repo.comment(pull.number, comment);
  } catch (e) {
    failures.push(`commenting on PR #${pull.number}: ${errorText(e)}`);
  }
  record.failures = failures;
  return finish(failures.length > 0 ? 1 : 0, [why === undefined ? `Pushed a correction to PR #${pull.number}.` : `Nothing was pushed to PR #${pull.number}: ${why}`, ...failures.map((f) => `Failed: ${f}`)].join("\n"));
}
