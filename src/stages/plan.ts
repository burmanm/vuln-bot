/**
 * The plan stage (item 21), in the scan-plan job: the scan and the
 * bot's issues into issue writes and `plan.json`.
 *
 * 1. `--on-default-branch false` forces `dry-run`: issues track the default
 *    branch only.
 * 2. An unusable report changes nothing and fails the run (CUJ 6). With
 *    `vulnBot.dependabot`, the open Dependabot alerts are read too (S-3), and
 *    with `--images` the shipped images are scanned; either one being
 *    unusable counts the same (I-1). Dependabot's open PRs are tried on the
 *    scanned commit: an ID they fix needs no agent (V-1).
 * 3. Unless the mode is `dry-run`, the actions are carried out in order:
 *    labels; opens, reopens and updates; closes; recorded attempts. A failed
 *    write is recorded and the stage goes on; it then exits 1, so the fix
 *    and publish jobs do not run and the next night starts again from
 *    GitHub's state (R-3).
 *    With `vulnBot.tracker` set to `alerts`, plan-alerts.ts uploads the
 *    findings to code scanning instead, and no issue is read or written (T-1).
 * 4. `plan.json`, the outputs `mode`, `ids` and `has-fix-work`, the record
 *    and the summary are written in every mode.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { type Action, plan, type PlanResult } from "../core/planner.ts";
import type { SummaryRow } from "../core/render.ts";
import { type Finding, type Plan, type ScanResult, type Severity, type UsableScan } from "../core/schemas.ts";
import { type Options, readAgentConfig, type Settings, UsageError } from "../config.ts";
import { clientFromEnv } from "../github/client.ts";
import { Repo, type RepoIssue } from "../github/repo.ts";
import { appendSummary, writeOutputs, writeRecord } from "../record.ts";
import { mergeFindings, readAlerts } from "../sources/dependabot.ts";
import { type ImageTools, imageTools } from "../sources/image-tools.ts";
import { scanImages } from "../sources/images.ts";
import { readMend } from "../sources/mend.ts";
import { errorText, runIdOf, type StageContext } from "./context.ts";
import { combineUpdates, findUpdates, type FoundUpdates, withErrors } from "./dependabot-updates.ts";
import { trackWithAlerts } from "./plan-alerts.ts";

export interface ActionResult {
  kind: Action["kind"];
  id?: string;
  issue?: number;
  outcome: "done" | "skipped" | "failed";
  reason: string;
  error?: string;
}

export function planPath(o: Pick<Options, "plan" | "runsDir">): string {
  if (o.plan !== undefined) return o.plan;
  if (o.runsDir !== undefined) return join(o.runsDir, "plan.json");
  throw new Error("give --plan or --runs-dir");
}

/**
 * The Mend report, the Dependabot alerts when the repository asks for them
 * (S-3), and, with `--images`, the image scan. Usable only when each of them
 * is (I-1). Image IDs never overlap with the others (I-3).
 */
async function readScan(o: Options & { report: string; sha: string }, settings: Settings, repo: () => Repo, ctx: StageContext, record: Record<string, unknown>, tools: ImageTools): Promise<ScanResult> {
  const mend = readMend(o.report, o.checkout, o.sha);
  if (!mend.usable) return mend;
  let findings = mend.findings;
  if (settings.dependabot) {
    let alerts: unknown[];
    try {
      alerts = await repo().listDependabotAlerts();
    } catch (e) {
      return { usable: false, reason: `the Dependabot alerts cannot be read (the job needs "vulnerability-alerts: read"): ${errorText(e)}` };
    }
    const read = readAlerts(alerts);
    if (!read.usable) return read;
    record.dependabot = { alerts: alerts.length, ids: read.findings.map((f) => f.id) };
    findings = mergeFindings(findings, read.findings);
  }
  if (o.images === undefined) return { ...mend, findings };
  const config = settings.images ?? {};
  const images = await scanImages({ list: o.images, checkout: o.checkout, config, threshold: config.severity ?? o.severity, tools, log: (l) => ctx.io.stderr(`vuln-bot: image ${l}\n`) });
  if (!images.usable) return images;
  record.images = { scanned: images.images, skipped: images.skipped };
  return { ...mend, findings: [...findings, ...images.findings] };
}

/** Mark the IDs that Dependabot's open PRs fix. Without them the agent does the work, so a failed read is only recorded. */
async function markUpdates(o: { checkout: string; sha: string }, scan: UsableScan, repo: Repo, ctx: StageContext, record: Record<string, unknown>): Promise<FoundUpdates["diffs"]> {
  try {
    const found = await findUpdates(repo, o.checkout, o.sha, scan.findings);
    scan.findings = scan.findings.map((f) => {
      const update = found.updates.get(f.id);
      return update === undefined ? f : { ...f, dependabot: { ...f.dependabot!, update } };
    });
    record.dependabotUpdates = { updates: Object.fromEntries(found.updates), notes: found.notes };
    for (const [id, note] of Object.entries(found.notes)) ctx.io.stderr(`vuln-bot: ${id}: ${note}\n`);
    return found.diffs;
  } catch (e) {
    record.dependabotUpdates = { error: errorText(e) };
    ctx.io.stderr(`vuln-bot: Dependabot's PRs cannot be used, so its alerts are left for the agent: ${errorText(e)}\n`);
    return new Map();
  }
}

/** The fix work with its Dependabot updates as one patch, and Dependabot's errors for the IDs left to the agent. */
async function prepareFix(o: { checkout: string; sha: string; severity: Severity }, fix: readonly Finding[], diffs: FoundUpdates["diffs"], repo: Repo, ctx: StageContext, record: Record<string, unknown>): Promise<Pick<Plan, "fix" | "dependabotPatch">> {
  const combined = combineUpdates(o.checkout, o.sha, fix, diffs, o.severity);
  if (Object.keys(combined.dropped).length > 0) record.droppedUpdates = combined.dropped;
  let findings = combined.findings;
  if (findings.some((f) => f.dependabot !== undefined && f.dependabot.update === undefined)) {
    try {
      findings = withErrors(findings, await repo.dependabotErrors());
    } catch (e) {
      record.dependabotErrors = errorText(e);
      ctx.io.stderr(`vuln-bot: Dependabot's errors cannot be read, so the agent works without them: ${errorText(e)}\n`);
    }
  }
  return { fix: { ids: findings.map((f) => f.id), findings }, ...(combined.patch !== "" ? { dependabotPatch: combined.patch } : {}) };
}

/** Why an ID is fix work, and who makes the change when that is Dependabot. */
const fixReason = (f: Finding, reason: string | undefined): string => `${reason ?? ""}${f.dependabot?.update !== undefined ? `; Dependabot's PR ${f.dependabot.update.prs.join(", ")} fixes it, no agent needed` : ""}`;

export async function runPlanStage(o: Options, ctx: StageContext, tools: ImageTools = imageTools(ctx.env)): Promise<number> {
  const { env, io } = ctx;
  const now = ctx.now ?? Date.now;
  if (o.runsDir === undefined) throw new Error("give --runs-dir, where run records go");
  const runsDir = o.runsDir;
  const mode = o.onDefaultBranch ? o.mode : "dry-run";
  const run = runIdOf(env);
  const record: Record<string, unknown> = {
    job: "plan",
    run,
    requestedMode: o.mode,
    mode,
    onDefaultBranch: o.onDefaultBranch,
    severity: o.severity,
    ids: o.ids ?? null,
    startedAt: new Date(now()).toISOString(),
  };
  const finish = (code: number, summary: Parameters<typeof appendSummary>[0]) => {
    record.finishedAt = new Date(now()).toISOString();
    record.exitCode = code;
    writeRecord(runsDir, "plan", record, env);
    appendSummary(summary, env);
    return code;
  };
  if (mode !== o.mode) io.stderr(`vuln-bot: not on the default branch, so the mode is dry-run instead of ${o.mode}\n`);

  if (o.repo === undefined) throw new Error("no repository: give --repo or set GITHUB_REPOSITORY");
  if (o.sha === undefined) throw new Error("give --sha, the scanned commit");
  if (o.report === undefined) throw new Error("give --report, the Mend report");

  const { settings } = readAgentConfig(o.agentDir);
  const imageSeverity = settings.images?.severity ?? o.severity;
  record.imageSeverity = imageSeverity;
  record.tracker = settings.tracker;
  if (o.retry && settings.tracker !== "alerts") throw new UsageError("--retry is for the alerts tracker; with issues, add the label vuln-bot/retry-update to the issue");
  const repoName = o.repo;
  let opened: Repo | undefined;
  const openRepo = () => (opened ??= new Repo(clientFromEnv(env, { ...(ctx.fetch ? { fetch: ctx.fetch } : {}), log: (l) => io.stderr(`${l}\n`) }), repoName));

  const scan = await readScan({ ...o, report: o.report, sha: o.sha }, settings, openRepo, ctx, record, tools);
  if (!scan.usable) {
    record.scan = scan;
    writeOutputs({ mode, ids: "", "has-fix-work": "false" }, env);
    io.stderr(`vuln-bot: the scan is not usable: ${scan.reason}\n`);
    return finish(1, { title: "vuln-bot plan: the scan is not usable", message: `${scan.reason}. No ${settings.tracker === "alerts" ? "alert" : "issue"} was changed.`, rows: [] });
  }
  record.scan = { sha: scan.sha, reportDigest: scan.reportDigest, trees: scan.trees, ids: scan.findings.map((f) => `${f.id} (${f.severity})`) };

  const repo = openRepo();
  const at = { checkout: o.checkout, sha: scan.sha, severity: o.severity };
  const diffs: FoundUpdates["diffs"] = settings.dependabot ? await markUpdates(at, scan, repo, ctx, record) : new Map();
  record.findings = scan.findings;
  const file = planPath({ ...o, runsDir });
  const writePlan = (p: Plan) => {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, `${JSON.stringify(p, null, 2)}\n`);
    record.plan = p;
    const has = p.fix.ids.length > 0 && mode !== "issues";
    writeOutputs({ mode, ids: p.fix.ids.join(","), "has-fix-work": String(has) }, env);
    return has;
  };

  if (settings.tracker === "alerts") {
    const t = await trackWithAlerts({ scan, repo, repoName, mode, severity: o.severity, imageSeverity, retry: o.retry, runsDir, ...(o.ids !== undefined ? { onlyIds: o.ids } : {}) }, ctx, record);
    const work = await prepareFix(at, t.plan.fix.findings, diffs, repo, ctx, record);
    const has = writePlan({ run, mode, scanSha: scan.sha, tracker: "alerts", ...work, issueNumbers: {}, alertNumbers: t.alertNumbers, retryLabelSeen: [] });
    io.stderr(`vuln-bot: ${scan.findings.length} findings, ${t.plan.tracked.length} tracked, ${t.plan.trackedByDependabot.length} tracked by Dependabot alerts, fix work: ${work.fix.ids.join(", ") || "none"}\n`);
    const prs = (note: string) => t.plan.notes.flatMap((n) => (n.note === note ? [n.pr] : []));
    const fixRows = work.fix.findings.map((f) => ({ id: f.id, severity: f.severity, ...(t.alertNumbers[f.id] !== undefined ? { issue: t.alertNumbers[f.id]! } : {}), action: "fix", outcome: has ? "planned" : "skipped", reason: fixReason(f, t.plan.fixReasons[f.id]) }));
    return finish(t.failure !== undefined ? 1 : 0, {
      title: `vuln-bot plan (${mode})`,
      ...(t.failure !== undefined ? { message: `The alerts could not be updated, so this run stops here: ${t.failure}` } : {}),
      tracker: "alerts",
      rows: [...t.rows, ...fixRows],
      conflicting: prs("conflicting"),
      unknownMergeState: prs("merge-state-unknown"),
      obsolete: prs("obsolete"),
    });
  }

  const issues: RepoIssue[] = await repo.listBotIssues();
  const result: PlanResult = plan({
    scan,
    issues,
    config: { severity: o.severity, imageSeverity, issueLabels: settings.issueLabels, mode, ...(o.ids !== undefined ? { onlyIds: o.ids } : {}) },
    run: { id: run, ...(o.runUrl !== undefined ? { url: o.runUrl } : {}), at: new Date(now()).toISOString() },
  });
  record.issues = issues.map((i) => ({ number: i.number, state: i.state, id: i.marker?.id ?? null, latestPr: i.latestPr ?? null, labels: i.labels }));
  record.actions = result.actions.map(({ kind, reason, ...rest }) => ({ kind, reason, ...("id" in rest ? { id: rest.id } : {}), ...("number" in rest ? { number: rest.number } : {}) }));
  record.fixReasons = result.fixReasons;

  const issueNumbers: Record<string, number> = { ...result.issueNumbers };
  const results: ActionResult[] = mode === "dry-run" ? result.actions.map((a) => skipped(a)) : await carryOut(repo, result.actions, issueNumbers);
  record.results = results;
  const failed = results.filter((r) => r.outcome === "failed");

  // An ID whose issue could not be opened has no issue to record on: no fix work for it.
  const work = await prepareFix(at, result.fix.findings.filter((f) => mode === "dry-run" || Object.hasOwn(issueNumbers, f.id)), diffs, repo, ctx, record);
  const planFile: Plan = {
    run,
    mode,
    scanSha: scan.sha,
    tracker: "issues",
    ...work,
    issueNumbers,
    retryLabelSeen: result.retryLabelSeen,
  };
  const hasFixWork = writePlan(planFile);
  io.stderr(`vuln-bot: ${scan.findings.length} findings, ${result.actions.length - 1} actions, ${failed.length} failed, fix work: ${planFile.fix.ids.join(", ") || "none"}\n`);

  const severities = new Map(scan.findings.map((f) => [f.id, f.severity]));
  const rows: SummaryRow[] = [];
  for (const r of results) {
    if (r.kind === "ensure-labels" && r.outcome !== "failed") continue;
    rows.push({ id: r.id ?? "", severity: r.id !== undefined ? (severities.get(r.id) ?? "") : "", ...(r.issue !== undefined ? { issue: r.issue } : {}), action: r.kind, outcome: r.outcome, reason: r.error !== undefined ? `${r.reason}: ${r.error}` : r.reason });
  }
  for (const f of planFile.fix.findings) {
    const id = f.id;
    rows.push({ id, severity: f.severity, ...(issueNumbers[id] !== undefined ? { issue: issueNumbers[id] } : {}), action: "fix", outcome: hasFixWork ? "planned" : "skipped", reason: fixReason(f, result.fixReasons[id]) });
  }
  const notes = (note: string) => result.actions.flatMap((a) => (a.kind === "note-pr" && a.note === note ? [a.pr] : []));
  return finish(failed.length > 0 ? 1 : 0, {
    title: `vuln-bot plan (${mode})`,
    ...(failed.length > 0 ? { message: `${failed.length} GitHub write(s) failed, so this run stops here; the next run starts again from GitHub's state.` } : {}),
    rows,
    conflicting: notes("conflicting"),
    unknownMergeState: notes("merge-state-unknown"),
    obsolete: notes("obsolete"),
  });
}

function skipped(a: Action): ActionResult {
  return { kind: a.kind, ...("id" in a ? { id: a.id } : {}), ...("number" in a ? { issue: a.number } : {}), outcome: a.kind === "note-pr" ? "done" : "skipped", reason: a.kind === "note-pr" ? a.reason : `dry-run: ${a.reason}` };
}

const ORDER: Record<Action["kind"], number> = { "ensure-labels": 0, "open-issue": 1, "reopen-issue": 1, "update-issue": 1, "close-issue": 2, "record-attempt": 3, "note-pr": 4 };

/** Carry out the actions in the design's order; a failed write is recorded and the rest go on. */
async function carryOut(repo: Repo, actions: readonly Action[], issueNumbers: Record<string, number>): Promise<ActionResult[]> {
  const out: ActionResult[] = [];
  const sorted = [...actions].sort((a, b) => ORDER[a.kind] - ORDER[b.kind]);
  for (const a of sorted) {
    const base = { kind: a.kind, ...("id" in a ? { id: a.id } : {}), ...("number" in a ? { issue: a.number } : {}), reason: a.reason };
    try {
      switch (a.kind) {
        case "ensure-labels":
          await repo.ensureLabels(a.labels);
          break;
        case "open-issue": {
          const number = await repo.createIssue({ id: a.id, title: a.title, body: a.body, labels: a.labels });
          issueNumbers[a.id] = number;
          Object.assign(base, { issue: number });
          await repo.comment(number, a.comment);
          break;
        }
        case "reopen-issue":
          await repo.setIssueState(a.number, "open", { ...(a.title !== undefined ? { title: a.title } : {}), ...(a.body !== undefined ? { body: a.body } : {}) });
          await repo.comment(a.number, a.comment);
          break;
        case "update-issue":
          await repo.updateIssue(a.number, { ...(a.title !== undefined ? { title: a.title } : {}), ...(a.body !== undefined ? { body: a.body } : {}) });
          break;
        case "close-issue":
          await repo.comment(a.number, a.comment);
          await repo.setIssueState(a.number, "closed");
          break;
        case "record-attempt":
          await repo.updateIssue(a.number, { body: a.body, ...(a.title !== undefined ? { title: a.title } : {}) });
          if (a.comment !== undefined) await repo.comment(a.number, a.comment);
          break;
        case "note-pr":
          break;
      }
      out.push({ ...base, outcome: "done" });
    } catch (e) {
      out.push({ ...base, outcome: "failed", error: errorText(e) });
    }
  }
  return out;
}
