/**
 * The planner (design: "The planner", item 10): a pure function from a scan
 * and the bot's issues (with each issue's latest bot PR) to the actions that
 * bring the issues in line with the scan, and the fix work. Every action
 * carries a reason, for the run record and the job summary.
 *
 * It never refers to Mend or Gradle (G-8): a scan is a list of Findings.
 */
import { fixTextKey, issueTitle, titleId } from "./markers.ts";
import { type IssueStatus, issueBody, MANUAL_FIX, RETRY_LABEL, type StateComment, stateComment, updatedIssueBody } from "./render.ts";
import { type AttemptOutcome, atLeast, canonicalId, type Finding, type IssueMarker, isImageId, type LastAttempt, type Mode, type Severity, type UsableScan } from "./schemas.ts";

export const BOT_LABEL = "vuln-bot";

export interface BotPr {
  number: number;
  state: "OPEN" | "CLOSED" | "MERGED";
  merged: boolean;
  mergeable: "MERGEABLE" | "CONFLICTING" | "UNKNOWN";
  headRef: string;
}

export interface BotIssue {
  number: number;
  state: "OPEN" | "CLOSED";
  title: string;
  body: string;
  labels: string[];
  createdAt: string;
  /** The marker read from the body's last line, if any. */
  marker?: IssueMarker;
  /** The highest-numbered linked PR whose head branch starts with `vuln-bot/`. */
  latestPr?: BotPr;
}

export interface PlanConfig {
  severity: Severity;
  /** The threshold for image findings; `severity` when not set (S-1). */
  imageSeverity?: Severity;
  /** Labels for the issues opened in this run, next to `vuln-bot` (S-2). */
  issueLabels?: readonly string[];
  mode: Mode;
  /** Limit every action and the fix work to these IDs. */
  onlyIds?: readonly string[];
}

/** The run, for comments and recorded attempts. */
export interface PlanRun {
  id: string;
  url?: string;
  /** ISO time stamp for recorded attempts. */
  at: string;
}

export type NoteKind = "conflicting" | "merge-state-unknown" | "obsolete";

export type Action =
  | { kind: "ensure-labels"; labels: string[]; reason: string }
  | { kind: "open-issue"; id: string; title: string; body: string; labels: string[]; comment: string; reason: string }
  | { kind: "reopen-issue"; id: string; number: number; title?: string; body?: string; comment: string; reason: string }
  | { kind: "update-issue"; id: string; number: number; title?: string; body?: string; reason: string }
  | { kind: "close-issue"; id: string; number: number; comment: string; reason: string }
  | { kind: "record-attempt"; id: string; number: number; outcome: AttemptOutcome; pr?: number; body: string; title?: string; comment?: string; reason: string }
  | { kind: "note-pr"; id: string; number: number; pr: number; note: NoteKind; reason: string };

export interface PlanResult {
  actions: Action[];
  /** The fix work: IDs and their findings, in ID order. Empty in `issues` mode. */
  fix: { ids: string[]; findings: Finding[] };
  /** IDs whose issue has the retry label (R-2). */
  retryLabelSeen: string[];
  /** Issue number per ID, for the IDs that have an issue before this run's writes. */
  issueNumbers: Record<string, number>;
  /** Why each in-scope ID is or is not fix work, for the record. */
  fixReasons: Record<string, string>;
}

export interface PlanInput {
  scan: UsableScan;
  issues: readonly BotIssue[];
  config: PlanConfig;
  run: PlanRun;
}

/** The ID an issue belongs to: its marker's, else its title prefix's. */
export function issueId(issue: Pick<BotIssue, "marker" | "title">): string | undefined {
  return issue.marker !== undefined ? canonicalId(issue.marker.id) : titleId(issue.title);
}

/** One issue per ID: an open one before a closed one, then the lowest number. */
function indexIssues(issues: readonly BotIssue[]): Map<string, BotIssue> {
  const byId = new Map<string, BotIssue>();
  const sorted = [...issues].sort((a, b) => (a.state === b.state ? a.number - b.number : a.state === "OPEN" ? -1 : 1));
  for (const issue of sorted) {
    const id = issueId(issue);
    if (id !== undefined && !byId.has(id)) byId.set(id, issue);
  }
  return byId;
}

function status(f: Finding, marker: IssueMarker, latestPr: BotPr | undefined, retrying: boolean): IssueStatus {
  if (latestPr?.state === "OPEN") return { kind: "pr-open", pr: latestPr.number };
  const last = marker.lastAttempt;
  if (last !== undefined && last.outcome !== "pr-opened") {
    const blocked = last.fixText === fixTextKey(f.fix.text) && !retrying;
    return { kind: "attempt", outcome: last.outcome, ...(last.pr !== undefined ? { pr: last.pr } : {}), retrying: !blocked && f.fix.available };
  }
  return f.fix.available ? { kind: "fixable" } : { kind: "no-fix" };
}

export function plan(input: PlanInput): PlanResult {
  const { scan, config, run } = input;
  const only = config.onlyIds !== undefined && config.onlyIds.length > 0 ? new Set(config.onlyIds.map(canonicalId)) : undefined;
  const inScope = (id: string) => only === undefined || only.has(id);
  const findings = new Map(scan.findings.map((f) => [canonicalId(f.id), f]));
  const issues = indexIssues(input.issues);
  const comment = (id: string, c: StateComment) => stateComment(c, run.url, isImageId(id));

  const issueLabels = [...new Set([BOT_LABEL, ...(config.issueLabels ?? [])])];
  const actions: Action[] = [{ kind: "ensure-labels", labels: [...issueLabels, RETRY_LABEL], reason: "the labels the plan stage uses" }];
  const fixIds: string[] = [];
  const fixReasons: Record<string, string> = {};
  const retryLabelSeen: string[] = [];
  const issueNumbers: Record<string, number> = {};

  const ids = [...new Set([...findings.keys(), ...issues.keys()])].filter(inScope).sort();
  for (const id of ids) {
    const f = findings.get(id);
    const issue = issues.get(id);
    const threshold = isImageId(id) ? (config.imageSeverity ?? config.severity) : config.severity;
    const reported = f !== undefined && atLeast(f.severity, threshold);
    if (issue !== undefined) issueNumbers[id] = issue.number;

    if (issue === undefined) {
      if (!reported) continue;
      const marker: IssueMarker = { v: 1, id };
      actions.push({
        kind: "open-issue",
        id,
        title: issueTitle(f),
        body: issueBody(f, marker, f.fix.available ? { kind: "fixable" } : { kind: "no-fix" }),
        labels: issueLabels,
        comment: comment(id, { kind: "opened", sha: scan.sha }),
        reason: `reported at ${f.severity}, no bot issue yet`,
      });
      decideFix(id, f, undefined, undefined, false);
      continue;
    }

    const labelled = issue.labels.includes(RETRY_LABEL);
    if (labelled) retryLabelSeen.push(id);
    const pr = issue.latestPr;
    const prOpen = pr?.state === "OPEN";
    const prMerged = pr !== undefined && (pr.merged || pr.state === "MERGED");

    if (!reported) {
      if (issue.state === "OPEN") {
        const below = f !== undefined;
        actions.push({
          kind: "close-issue",
          id,
          number: issue.number,
          comment: below ? comment(id, { kind: "closed-below-threshold", severity: f.severity }) : comment(id, { kind: "closed-not-reported", sha: scan.sha }),
          reason: below ? `severity is now ${f.severity}, below the threshold ${threshold}` : `no longer reported at ${scan.sha}`,
        });
        if (prOpen) actions.push({ kind: "note-pr", id, number: issue.number, pr: pr.number, note: "obsolete", reason: `PR #${pr.number} is open, but its vulnerability is no longer reported` });
      }
      continue;
    }

    // Reported at or above the threshold, with an issue.
    let marker: IssueMarker = issue.marker ?? { v: 1, id };
    let recorded: { outcome: AttemptOutcome; pr: number; reason: string } | undefined;
    if (pr !== undefined && prMerged && !(marker.lastAttempt?.outcome === "not-fixed-after-merge" && marker.lastAttempt.pr === pr.number)) {
      recorded = { outcome: "not-fixed-after-merge", pr: pr.number, reason: `PR #${pr.number} was merged, but the ID is still reported` };
    } else if (pr !== undefined && !prOpen && !prMerged && marker.lastAttempt?.outcome === "pr-opened" && marker.lastAttempt.pr === pr.number) {
      recorded = { outcome: "declined", pr: pr.number, reason: `PR #${pr.number} was closed without merging` };
    }
    if (recorded !== undefined) {
      const last = marker.lastAttempt;
      const fixText = last?.pr === recorded.pr ? last.fixText : fixTextKey(f.fix.text);
      const attempt: LastAttempt = { outcome: recorded.outcome, fixText, pr: recorded.pr, run: run.id, at: run.at };
      marker = { v: 1, id, lastAttempt: attempt };
    }

    const title = issueTitle(f);
    const body = updatedIssueBody(issue.body, f, marker, status(f, marker, pr, labelled));
    const newTitle = title !== issue.title ? title : undefined;
    const newBody = body !== issue.body ? body : undefined;
    const changes = { ...(newTitle !== undefined ? { title: newTitle } : {}), ...(newBody !== undefined ? { body: newBody } : {}) };

    if (issue.state === "CLOSED") {
      const mergedPr = recorded?.outcome === "not-fixed-after-merge" ? recorded.pr : undefined;
      actions.push({
        kind: "reopen-issue",
        id,
        number: issue.number,
        ...(recorded === undefined ? changes : {}),
        comment: comment(id, { kind: "reopened", sha: scan.sha, ...(mergedPr !== undefined ? { mergedPr } : {}) }),
        reason: mergedPr !== undefined ? `reported again after PR #${mergedPr} was merged` : "reported again",
      });
    } else if (recorded === undefined && (newTitle !== undefined || newBody !== undefined)) {
      actions.push({ kind: "update-issue", id, number: issue.number, ...changes, reason: issue.marker === undefined ? "marker restored from the title" : "status or title changed" });
    }
    if (recorded !== undefined) {
      const reopenedWithComment = issue.state === "CLOSED" && recorded.outcome === "not-fixed-after-merge";
      actions.push({
        kind: "record-attempt",
        id,
        number: issue.number,
        outcome: recorded.outcome,
        pr: recorded.pr,
        body,
        ...(newTitle !== undefined ? { title: newTitle } : {}),
        ...(reopenedWithComment ? {} : { comment: comment(id, { kind: "attempt", outcome: recorded.outcome, pr: recorded.pr }) }),
        reason: recorded.reason,
      });
    }

    if (prOpen && pr.mergeable === "CONFLICTING") {
      actions.push({ kind: "note-pr", id, number: issue.number, pr: pr.number, note: "conflicting", reason: `PR #${pr.number} conflicts with the default branch` });
    } else if (prOpen && pr.mergeable === "UNKNOWN") {
      actions.push({ kind: "note-pr", id, number: issue.number, pr: pr.number, note: "merge-state-unknown", reason: `GitHub has not computed whether PR #${pr.number} can be merged` });
    }
    decideFix(id, f, marker, pr, labelled);
  }

  const fixFindings = config.mode === "issues" ? [] : fixIds.map((id) => findings.get(id)!);
  return {
    actions,
    fix: { ids: fixFindings.map((f) => canonicalId(f.id)), findings: fixFindings },
    retryLabelSeen,
    issueNumbers,
    fixReasons,
  };

  /** Fix-work rules 1-3 (design: "Fix work"). */
  function decideFix(id: string, f: Finding, marker: IssueMarker | undefined, pr: BotPr | undefined, labelled: boolean): void {
    if (!f.fix.available) {
      fixReasons[id] = f.fix.manual === true ? MANUAL_FIX : "no fix available";
      return;
    }
    if (pr?.state === "OPEN") {
      fixReasons[id] = `PR #${pr.number} is open`;
      return;
    }
    const last = marker?.lastAttempt;
    let why: string;
    if (last === undefined) why = "no recorded attempt";
    else if (last.fixText !== fixTextKey(f.fix.text)) why = `${isImageId(id) ? "the image's update" : "the fix text"} changed since the last attempt`;
    else if (labelled) why = `the issue has the label ${RETRY_LABEL}`;
    else {
      fixReasons[id] = `last attempt ${last.outcome}; waiting for a new fix text or the label ${RETRY_LABEL}`;
      return;
    }
    if (config.mode === "issues") {
      fixReasons[id] = `${why}, but the mode is issues`;
      return;
    }
    fixReasons[id] = why;
    fixIds.push(id);
  }
}
