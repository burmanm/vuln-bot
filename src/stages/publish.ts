/**
 * The publish stage (item 31, design: "The publish stage"), in the publish
 * job: the only job that holds the App's write token. It never builds or
 * runs repository code: it applies a text patch, commits, pushes and calls
 * the GitHub API. Everything the fix job uploaded is untrusted here.
 *
 * 1. `mode`, `ids` and `sha` come from the command line (scan-plan's job
 *    outputs), not from a file.
 * 2. The fix stage's ending maps to an outcome per requested ID (the outcome
 *    table); only then is `result.json` read.
 * 3. For the IDs left: the result's schema, the claims, the image versions
 *    (each must be the one the plan chose, I-14), a non-empty patch,
 *    its size, no gitlinks, nothing under `.github/`, `git apply --check`.
 *    A failure refuses every requested ID, naming the check.
 * 4. In `full` mode: re-read the issues and adopt an open bot PR that names
 *    the same fixed IDs; else commit, push `vuln-bot/<h>-<run_id>`, open
 *    the PR; record the attempts (re-reading each issue body just before
 *    writing it); remove the retry label from the issues the plan saw it on.
 * 5. In `dry-run`: the checks run and the PR body goes to the summary;
 *    nothing is written to GitHub, not even the outcomes.
 *
 * Issue numbers from plan.json are used only for issues whose marker names
 * that ID, as re-read from GitHub: plan.json is a file, and the PR's
 * `Fixes #N` lines must not close anything else.
 *
 * With the `alerts` tracker (T-1) no issue is read or written: open bot PRs
 * are found by their branch (T-7), the PR body links the alerts, and the
 * attempts go into `attempts.json` on the branch `vuln-bot-state` (T-6).
 *
 * It imports nothing from src/sources/ or src/ecosystems/ (G-8).
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Value } from "typebox/value";
import { checkClaims } from "../agent/result.ts";
import { type Options, readAgentConfig } from "../config.ts";
import { branchName, decodeIssueMarker, decodePrMarker, fixTextKey } from "../core/markers.ts";
import { issueId } from "../core/planner.ts";
import { type IssueStatus, prBody, RETRY_LABEL, stateComment, type SummaryRow, updatedIssueBody } from "../core/render.ts";
import { type Attempt, type AttemptOutcome, canonicalId, type Finding, FixResult, type FixResultEntry, type IssueMarker, isImageId, Plan, schemaErrors, Session } from "../core/schemas.ts";
import { clientFromEnv } from "../github/client.ts";
import { ATTEMPTS_PATH, type LinkedPr, Repo, type RepoIssue, STATE_BRANCH } from "../github/repo.ts";
import { appendSummary, writeRecord } from "../record.ts";
import { errorText, repoUrlOf, runIdOf, type StageContext } from "./context.ts";
import { alertNumber } from "./dependabot-updates.ts";
import { FIX_FILES } from "./fix-files.ts";
import { applyPatch, checkPatch, git } from "./patch.ts";

/** Longest reason kept with an attempt; the run record has all of it. */
const MAX_NOTE = 1000;

export const PR_LABELS = ["vuln-bot", "dependencies", "security"];

/** What happens to one requested ID. `none` records nothing, so the ID is tried again the next night. */
export interface IdOutcome {
  id: string;
  outcome: AttemptOutcome | "none";
  reason: string;
  /** The agent's entry, when it gave one. */
  entry?: FixResultEntry;
}

export interface FixArtifacts {
  session?: Session;
  sessionError?: string;
  result?: FixResult;
  resultError?: string;
  patch: string;
}

export function readFixDir(dir: string | undefined): FixArtifacts | undefined {
  if (dir === undefined || !existsSync(join(dir, FIX_FILES.session))) return undefined;
  const out: FixArtifacts = { patch: "" };
  try {
    const data: unknown = JSON.parse(readFileSync(join(dir, FIX_FILES.session), "utf8"));
    if (Value.Check(Session, data)) out.session = data;
    else out.sessionError = `session.json does not match its schema: ${schemaErrors(Session, data)}`;
  } catch (e) {
    out.sessionError = `session.json does not parse: ${errorText(e)}`;
  }
  if (existsSync(join(dir, FIX_FILES.result))) {
    try {
      const data: unknown = JSON.parse(readFileSync(join(dir, FIX_FILES.result), "utf8"));
      if (Value.Check(FixResult, data)) out.result = { results: data.results.map((r) => ({ ...r, id: canonicalId(r.id) })) };
      else out.resultError = `result.json does not match its schema: ${schemaErrors(FixResult, data)}`;
    } catch (e) {
      out.resultError = `result.json does not parse: ${errorText(e)}`;
    }
  }
  if (existsSync(join(dir, FIX_FILES.patch))) out.patch = readFileSync(join(dir, FIX_FILES.patch), "utf8");
  return out;
}

const all = (ids: readonly string[], outcome: IdOutcome["outcome"], reason: string): IdOutcome[] => ids.map((id) => ({ id, outcome, reason }));

/** Why the session gives no usable result, or undefined when result.json decides. */
export function sessionEnding(s: Session, fix: FixArtifacts): Pick<IdOutcome, "outcome" | "reason"> | undefined {
  const noResult = { outcome: "not-fixed" as const, reason: `no result${fix.resultError ? ` (${fix.resultError})` : ""}` };
  if (s.agent === false) return fix.result === undefined ? noResult : undefined;
  if (!s.started || (s.endedBy === "error" && s.errorKind === "config")) return { outcome: "none", reason: `the agent session did not start (${s.endedBy}${s.errorKind ? `/${s.errorKind}` : ""}); tried again next run` };
  if (s.endedBy === "error" && !s.treeChanged) return { outcome: "none", reason: `the agent session failed (${s.errorKind ?? "unknown"}) before changing anything; tried again next run` };
  if (s.endedBy !== "finished") return { outcome: "timed-out", reason: `the agent session ended: ${s.endedBy}${s.errorKind ? `/${s.errorKind}` : ""}` };
  return fix.result === undefined ? noResult : undefined;
}

/**
 * The outcome table: the fix stage's ending first, then the result and the
 * patch checks. `patchCheck` runs the checks that need a checkout.
 *
 * An ID that the plan gives to plain code (I-9, V-1) does not depend on the
 * session: its entry counts even when the agent failed on the other IDs.
 */
export function decideOutcomes(ids: readonly string[], fix: FixArtifacts | undefined, patchCheck: (patch: string) => { ok: true } | { ok: false; check: string; reason: string }, findings: readonly Finding[] = []): IdOutcome[] {
  if (fix === undefined) return all(ids, "timed-out", "the fix job left no artifact (it was stopped or timed out)");
  if (fix.session === undefined) return all(ids, "refused", fix.sessionError ?? "no session.json");
  // What plain code or the plan decided: the version the result must name.
  const targets = new Map(
    findings.flatMap((f): Array<[string, { to: string; plain: boolean; exact: boolean }]> => {
      if (f.image?.target !== undefined) return [[canonicalId(f.id), { to: f.image.target.to, plain: f.image.target.edit === "plain", exact: true }]];
      // When Dependabot's version fails the repository's checks, the agent may choose another (W-5).
      if (f.dependabot?.update !== undefined) return [[canonicalId(f.id), { to: f.dependabot.update.to, plain: true, exact: false }]];
      return [];
    }),
  );
  const byId = new Map((fix.result?.results ?? []).map((r) => [canonicalId(r.id), r]));
  const ending = sessionEnding(fix.session, fix);
  const decided = new Set(ending === undefined ? ids : ids.filter((id) => targets.get(id)?.plain === true && byId.get(id)?.status === "fixed" && byId.get(id)?.to === targets.get(id)?.to));
  if (ending !== undefined && decided.size === 0) return all(ids, ending.outcome, ending.reason);

  const claims = checkClaims(fix.result!, ids);
  if (claims.errors.length > 0) return all(ids, "refused", `check claims: ${claims.errors.join("; ")}`);
  const fixed = [...decided].filter((id) => byId.get(id)?.status === "fixed");
  for (const id of fixed) {
    const t = targets.get(id);
    const to = byId.get(id)!.to;
    if (t?.exact === true && to !== t.to) return all(ids, "refused", `check target: ${id} was to go to ${t.to}, but the result says ${to || "nothing"}`);
  }
  if (fixed.length > 0) {
    if (fix.patch.trim() === "") return all(ids, "refused", "check patch: the agent reported fixes, but the patch is empty");
    const check = patchCheck(fix.patch);
    if (!check.ok) return all(ids, "refused", `check ${check.check}: ${check.reason}`);
  }
  return ids.map((id) => {
    if (!decided.has(id)) return { id, ...ending! };
    const entry = byId.get(id);
    if (entry === undefined) return { id, outcome: "not-fixed", reason: "no status" };
    return entry.status === "fixed" ? { id, outcome: "pr-opened", reason: "fixed", entry } : { id, outcome: "not-fixed", reason: entry.note.trim() || "not fixed", entry };
  });
}

/** GitHub refuses a PR title over 256 characters; the PR body lists every ID. */
export function prSubject(prefix: string, ids: readonly string[]): string {
  const sorted = [...ids].sort();
  const title = (n: number) => `${prefix} Fix ${sorted.slice(0, n).join(", ")}${n < sorted.length ? ` and ${sorted.length - n} more` : ""}`;
  let n = sorted.length;
  while (n > 1 && title(n).length > 200) n--;
  return title(n);
}

export async function runPublishStage(o: Options, ctx: StageContext): Promise<number> {
  const { env, io } = ctx;
  const now = ctx.now ?? Date.now;
  if (o.runsDir === undefined) throw new Error("give --runs-dir, where run records go");
  if (o.plan === undefined) throw new Error("give --plan");
  if (o.sha === undefined) throw new Error("give --sha, the scanned commit");
  if (o.repo === undefined) throw new Error("no repository: give --repo or set GITHUB_REPOSITORY");
  const runsDir = o.runsDir;
  const mode = o.mode;
  const run = runIdOf(env);
  const record: Record<string, unknown> = { job: "publish", run, mode, ids: o.ids ?? [], sha: o.sha, startedAt: new Date(now()).toISOString() };
  const rows: SummaryRow[] = [];
  let tracker: Plan["tracker"] = "issues";
  const finish = (code: number, message?: string, extra?: string) => {
    record.finishedAt = new Date(now()).toISOString();
    record.exitCode = code;
    writeRecord(runsDir, "publish", record, env);
    appendSummary({ title: `vuln-bot publish (${mode})`, ...(message !== undefined ? { message } : {}), rows, tracker }, env);
    if (extra !== undefined && env.GITHUB_STEP_SUMMARY) appendSummary({ title: "The PR body vuln-bot would open (dry-run)", message: extra, rows: [] }, env);
    return code;
  };

  if (mode === "issues") return finish(0, "Nothing to publish in issues mode.");
  const plan = JSON.parse(readFileSync(o.plan, "utf8")) as unknown;
  if (!Value.Check(Plan, plan)) throw new Error(`plan.json does not match its schema: ${schemaErrors(Plan, plan)}`);
  tracker = plan.tracker;
  record.tracker = tracker;
  const ids = (o.ids ?? []).map(canonicalId).filter((id) => plan.fix.ids.includes(id));
  if (ids.length === 0) return finish(0, "No fix work.");
  if (plan.scanSha !== o.sha) throw new Error(`plan.json is for ${plan.scanSha}, not the scanned commit ${o.sha}`);
  const findings = new Map(plan.fix.findings.map((f) => [canonicalId(f.id), f]));

  const head = git(o.checkout, ["rev-parse", "HEAD"]).stdout.trim();
  if (head !== o.sha) throw new Error(`the checkout is at ${head}, not the scanned commit ${o.sha}`);
  const fix = readFixDir(o.fixDir);
  record.session = fix?.session ?? null;
  const outcomes = decideOutcomes(ids, fix, (patch) => checkPatch(patch, o.checkout), [...findings.values()]);
  record.outcomes = outcomes;
  const fixedIds = outcomes.filter((x) => x.outcome === "pr-opened").map((x) => x.id);
  const results: FixResultEntry[] = outcomes.flatMap((x) => (x.entry !== undefined ? [x.entry] : []));

  const repo = new Repo(clientFromEnv(env, { ...(ctx.fetch ? { fetch: ctx.fetch } : {}), log: (l) => io.stderr(`${l}\n`) }), o.repo);
  const withAlerts = plan.tracker === "alerts";
  const issues = withAlerts ? [] : await repo.listBotIssues();
  const botPrs = withAlerts ? await repo.listBotPulls() : issues.flatMap((i) => i.botPrs);
  const alertNumbers = plan.alertNumbers ?? {};
  const alertUrls = withAlerts ? alertUrlsOf(`${repoUrlOf(env, o.repo)}/security`, findings, alertNumbers) : undefined;
  const issueOf = verifiedIssues(issues, plan.issueNumbers);
  const issueNumbers = Object.fromEntries([...issueOf].map(([id, i]) => [id, i.number]));
  const dropped = Object.keys(plan.issueNumbers).filter((id) => !issueOf.has(id));
  if (dropped.length > 0) record.droppedIssueNumbers = dropped;

  const markerOf = (prIds: string[]) => ({ v: 1 as const, ids: [...prIds].sort(), scanSha: o.sha!, run });
  const bodyOf = () => prBody(results, [...findings.values()], issueNumbers, markerOf(fixedIds), alertUrls);
  if (mode === "dry-run") {
    for (const x of outcomes) rows.push(row(x, findings.get(x.id), (withAlerts ? alertNumbers : issueNumbers)[x.id], x.outcome === "none" ? "nothing recorded" : `would record ${x.outcome}`));
    const body = fixedIds.length > 0 ? bodyOf() : undefined;
    record.prBody = body ?? null;
    return finish(0, `dry-run: nothing was written to GitHub.${fixedIds.length > 0 ? ` A PR would fix ${fixedIds.join(", ")} on ${branchName(fixedIds, env.GITHUB_RUN_ID ?? "local")}.` : ""}`, body);
  }

  // ---- full mode ----------------------------------------------------------------------------
  const settings = readAgentConfig(o.agentDir).settings;
  const failures: string[] = [];
  let pr: number | undefined;
  if (fixedIds.length > 0) {
    const branch = branchName(fixedIds, env.GITHUB_RUN_ID ?? "local");
    record.branch = branch;
    const adopted = adoptable(botPrs, fixedIds) ?? (await repo.findOpenPr(branch))?.number;
    if (adopted !== undefined) {
      pr = adopted;
      record.adoptedPr = adopted;
      io.stderr(`vuln-bot: PR #${adopted} already covers ${fixedIds.join(", ")}; adopting it\n`);
    } else {
      try {
        pr = await openPr({ repo, o, env, branch, fixedIds, settings, patch: fix!.patch, body: bodyOf() });
        record.pr = pr;
        try {
          await repo.ensureLabels(PR_LABELS);
          await repo.addLabels(pr, PR_LABELS);
          await repo.requestReviewers(pr, settings.reviewers);
        } catch (e) {
          failures.push(`labelling PR #${pr} or requesting reviewers: ${errorText(e)}`);
        }
      } catch (e) {
        if (e instanceof PushRejected) {
          // Recorded as refused, so the next runs do not start bob again for it; the job fails,
          // because a person has to remove the cause (a conflicting ref, a branch rule) and add the retry label.
          for (const x of outcomes) if (x.outcome !== "none") Object.assign(x, { outcome: "refused", reason: `push rejected: ${e.message}` });
          failures.push(`pushing ${branch}: ${e.message}. Remove the cause, then ${withAlerts ? "run the workflow by hand with retry on and these ids:" : `add the label ${RETRY_LABEL} to the issues of`} ${fixedIds.join(", ")}`);
        } else {
          failures.push(`opening the PR: ${errorText(e)}`);
          for (const x of outcomes) if (x.outcome === "pr-opened") Object.assign(x, { outcome: "none", reason: `the PR could not be opened (${errorText(e)}); tried again next run` });
        }
      }
    }
  }

  const recorded = await recordOutcomes({ repo, plan, outcomes, findings, issueOf, ...(pr !== undefined ? { pr } : {}), run, at: () => new Date(now()).toISOString(), ...(o.runUrl !== undefined ? { runUrl: o.runUrl } : {}), rows, failures });

  // R-2: the retry label goes only from issues the plan saw it on, once an attempt is recorded.
  for (const id of plan.retryLabelSeen.map(canonicalId).filter((id) => recorded.includes(id))) {
    const issue = issueOf.get(id);
    if (issue === undefined) continue;
    try {
      await repo.removeLabel(issue.number, RETRY_LABEL);
    } catch (e) {
      failures.push(`removing ${RETRY_LABEL} from #${issue.number}: ${errorText(e)}`);
    }
  }
  record.recorded = recorded;
  record.failures = failures;
  return finish(failures.length > 0 ? 1 : 0, [pr !== undefined ? `PR #${pr}.` : "", ...failures.map((f) => `Failed: ${f}`)].filter((s) => s !== "").join("\n") || undefined);
}

/** Record the attempts: in one commit with alerts, else on each issue, re-read just before writing it. Returns the IDs recorded. */
export async function recordOutcomes(a: {
  repo: Repo;
  plan: Plan;
  outcomes: readonly IdOutcome[];
  findings: ReadonlyMap<string, Finding>;
  issueOf: ReadonlyMap<string, RepoIssue>;
  pr?: number;
  run: string;
  at: () => string;
  runUrl?: string;
  rows: SummaryRow[];
  failures: string[];
}): Promise<string[]> {
  const { repo, plan, outcomes, findings, issueOf, pr, run, at, runUrl, rows, failures } = a;
  const withAlerts = plan.tracker === "alerts";
  const alertNumbers = plan.alertNumbers ?? {};
  const recorded: string[] = [];
  if (withAlerts) {
    const update: Record<string, Attempt> = {};
    for (const x of outcomes) {
      const f = findings.get(x.id);
      if (x.outcome === "none" || f === undefined) continue;
      const opened = x.outcome === "pr-opened";
      update[x.id] = {
        outcome: x.outcome,
        fixText: fixTextKey(f.fix.text),
        ...(opened && pr !== undefined ? { pr } : {}),
        run,
        at: at(),
        ...(opened ? {} : { note: (x.outcome === "not-fixed" && x.entry !== undefined ? x.entry.note : x.reason).slice(0, MAX_NOTE) }),
      };
    }
    let failed: string | undefined;
    if (Object.keys(update).length > 0) {
      try {
        await repo.recordAttempts(update);
        recorded.push(...Object.keys(update));
      } catch (e) {
        failed = errorText(e);
        failures.push(`recording the attempts in ${ATTEMPTS_PATH} on ${STATE_BRANCH}: ${failed}`);
      }
    }
    for (const x of outcomes) {
      const known = Object.hasOwn(update, x.id);
      const where = known && x.outcome === "pr-opened" && pr !== undefined ? ` (PR #${pr})` : "";
      rows.push(row(x, findings.get(x.id), alertNumbers[x.id], !known ? "nothing recorded" : failed !== undefined ? `failed to record: ${failed}` : `recorded ${x.outcome}${where}`));
    }
  }
  for (const x of withAlerts ? [] : outcomes) {
    const issue = issueOf.get(x.id);
    const f = findings.get(x.id);
    if (x.outcome === "none" || issue === undefined || f === undefined) {
      rows.push(row(x, f, issue?.number, x.outcome === "none" ? "nothing recorded" : "no issue to record on"));
      continue;
    }
    const outcome: AttemptOutcome = x.outcome;
    const attemptPr = outcome === "pr-opened" ? pr : undefined;
    try {
      const current = await repo.getIssue(issue.number);
      const known = decodeIssueMarker(current.body);
      if (known !== undefined && canonicalId(known.id) !== x.id) throw new Error(`issue #${issue.number} now belongs to ${known.id}`);
      const marker: IssueMarker = { v: 1, id: x.id, lastAttempt: { outcome, fixText: fixTextKey(f.fix.text), ...(attemptPr !== undefined ? { pr: attemptPr } : {}), run, at: at() } };
      const status: IssueStatus = outcome === "pr-opened" && attemptPr !== undefined ? { kind: "pr-open", pr: attemptPr } : { kind: "attempt", outcome, ...(attemptPr !== undefined ? { pr: attemptPr } : {}), retrying: false };
      await repo.updateIssue(issue.number, { body: updatedIssueBody(current.body, f, marker, status) });
      // The agent's note explains its own not-fixed; any other outcome is explained by vuln-bot's reason.
      const note = outcome === "not-fixed" && x.entry !== undefined ? x.entry.note : x.reason;
      await repo.comment(issue.number, outcome === "pr-opened" && attemptPr !== undefined ? stateComment({ kind: "pr-opened", pr: attemptPr }, runUrl, isImageId(x.id)) : stateComment({ kind: "attempt", outcome, note }, runUrl, isImageId(x.id)));
      recorded.push(x.id);
      rows.push(row(x, f, issue.number, `recorded ${outcome}${attemptPr !== undefined ? ` (PR #${attemptPr})` : ""}`));
    } catch (e) {
      failures.push(`recording ${x.id}: ${errorText(e)}`);
      rows.push(row(x, f, issue.number, `failed to record: ${errorText(e)}`));
    }
  }
  return recorded;
}

export function row(x: IdOutcome, f: Finding | undefined, issue: number | undefined, action: string): SummaryRow {
  return { id: x.id, severity: f?.severity ?? "", ...(issue !== undefined ? { issue } : {}), action, outcome: x.outcome, reason: x.reason };
}

/** Bot issues for plan.json's issue numbers, kept only when the issue's marker (or title) names that ID. */
export function verifiedIssues(issues: readonly RepoIssue[], numbers: Readonly<Record<string, number>>): Map<string, RepoIssue> {
  const out = new Map<string, RepoIssue>();
  for (const [id, number] of Object.entries(numbers)) {
    const issue = issues.find((i) => i.number === number);
    if (issue !== undefined && issueId(issue) === canonicalId(id)) out.set(canonicalId(id), issue);
  }
  return out;
}

/** The alert's page per ID, for the PR body: vuln-bot's own alert, else Dependabot's. */
export function alertUrlsOf(security: string, findings: ReadonlyMap<string, Finding>, alertNumbers: Readonly<Record<string, number>>): Record<string, string> {
  return {
    ...Object.fromEntries([...findings].flatMap(([id, f]) => (f.dependabot?.alerts ?? []).slice(0, 1).map((u) => [id, alertNumber(u)] as const)).filter(([, n]) => n !== undefined).map(([id, n]) => [id, `${security}/dependabot/${n}`])),
    ...Object.fromEntries(Object.entries(alertNumbers).map(([id, n]) => [canonicalId(id), `${security}/code-scanning/${n}`])),
  };
}

/** An open bot PR whose marker names exactly the fixed IDs. */
function adoptable(prs: readonly LinkedPr[], fixedIds: readonly string[]): number | undefined {
  const want = [...fixedIds].sort().join("\n");
  return prs.find((p) => {
    const m = p.state === "OPEN" ? decodePrMarker(p.body) : undefined;
    return m !== undefined && [...m.ids].map(canonicalId).sort().join("\n") === want;
  })?.number;
}

export class PushRejected extends Error {}

/** Commit the patch on the checkout as `<app slug>[bot]`. */
export async function commitAsApp(repo: Repo, env: NodeJS.ProcessEnv, checkout: string, patch: string, message: string): Promise<void> {
  const slug = env.VULN_BOT_APP_SLUG?.trim();
  if (!slug) throw new Error("VULN_BOT_APP_SLUG is not set: the action's app-slug input names the App the commit is made as");
  const userId = await repo.getBotUserId(slug);
  const login = `${slug}[bot]`;
  const email = `${userId}+${login}@users.noreply.github.com`;
  applyPatch(patch, checkout);
  const identity = { ...process.env, GIT_AUTHOR_NAME: login, GIT_AUTHOR_EMAIL: email, GIT_COMMITTER_NAME: login, GIT_COMMITTER_EMAIL: email };
  git(checkout, ["-c", "commit.gpgsign=false", "commit", "--no-verify", "-q", "-m", message], { env: identity });
}

/** Push HEAD to a branch of `origin`. Throws PushRejected. */
export function pushHead(checkout: string, branch: string, force: boolean): void {
  const push = git(checkout, ["push", ...(force ? ["--force"] : []), "origin", `HEAD:refs/heads/${branch}`], { allowFail: true });
  if (push.status !== 0) throw new PushRejected(push.stderr.trim().split("\n").slice(-3).join("; ") || `exit ${push.status}`);
}

async function openPr(a: {
  repo: Repo;
  o: Options;
  env: NodeJS.ProcessEnv;
  branch: string;
  fixedIds: string[];
  settings: { commitPrefix: string };
  patch: string;
  body: string;
}): Promise<number> {
  const { repo, o, env, branch, fixedIds, settings } = a;
  const subject = prSubject(settings.commitPrefix, fixedIds);
  await commitAsApp(repo, env, o.checkout, a.patch, subject);

  // A re-run of the same run may find its own branch left without a PR: only then is the push forced.
  const exists = await repo.branchExists(branch);
  pushHead(o.checkout, branch, exists);

  const base = await repo.getDefaultBranch();
  return (await repo.createPr({ head: branch, base, title: subject, body: a.body })).number;
}
