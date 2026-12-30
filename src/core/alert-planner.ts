/**
 * The planner for the `alerts` tracker (design: "Code scanning alerts as the
 * tracker"): a pure function from a scan, the bot's PRs, the recorded
 * attempts and the dismissed alerts to the findings to upload and the fix
 * work. GitHub opens and closes the alerts from the upload, so there are no
 * open, reopen or close actions here.
 *
 * Like the issue planner it never refers to Mend or Gradle (G-8).
 */
import { fixTextKey } from "./markers.ts";
import { type BotPr, type NoteKind } from "./planner.ts";
import { type IssueStatus, MANUAL_FIX } from "./render.ts";
import type { TrackedFinding } from "./sarif.ts";
import { type Attempt, atLeast, canonicalId, type Finding, isImageId, type Mode, type Severity, type UsableScan } from "./schemas.ts";

/** A bot PR with what its marker says; an unreadable marker gives no IDs. */
export interface TrackedPr extends BotPr {
  ids: readonly string[];
  /** The run that opened it, or "" when unknown. */
  run: string;
}

export interface AlertPlanInput {
  scan: UsableScan;
  prs: readonly TrackedPr[];
  /** `attempts.json`: the last recorded attempt per ID (T-6). */
  attempts: Readonly<Record<string, Attempt>>;
  /** IDs whose code scanning alert is dismissed (T-5). */
  dismissed: ReadonlySet<string>;
  config: {
    severity: Severity;
    /** The threshold for image findings; `severity` when not set (S-1). */
    imageSeverity?: Severity;
    mode: Mode;
    /** Limit the fix work, never the upload, to these IDs (T-2). */
    onlyIds?: readonly string[];
    /** Ignore the last attempt of `onlyIds` (T-8). */
    retry?: boolean;
  };
}

export interface PrNote {
  pr: number;
  note: NoteKind;
}

export interface AlertPlan {
  /** What to upload: every finding at or above its threshold that Dependabot does not track. */
  tracked: TrackedFinding[];
  /** Findings whose open Dependabot alert tracks them, so that they are not uploaded (V-5). */
  trackedByDependabot: Finding[];
  fix: { ids: string[]; findings: Finding[] };
  /** Why each reported ID is or is not fix work. */
  fixReasons: Record<string, string>;
  notes: PrNote[];
}

/** `<run id>-<attempt>` as numbers; GitHub's run IDs only grow. Anything else counts as the oldest. */
function runOrder(run: string): [number, number] {
  const m = /^(\d+)-(\d+)$/.exec(run);
  return m ? [Number(m[1]), Number(m[2])] : [0, 0];
}
function isAfter(a: string, b: string): boolean {
  const [x, y] = [runOrder(a), runOrder(b)];
  return x[0] !== y[0] ? x[0] > y[0] : x[1] > y[1];
}

/**
 * The last attempt at an ID whose latest PR is not open. A closed PR is an
 * attempt of its own, `declined` or `not-fixed-after-merge`, unless a later
 * run recorded another one. A closed PR with no recorded fix text blocks the
 * ID until a retry run, so that a declined PR is not opened again.
 */
export function lastAttempt(f: Finding, pr: TrackedPr | undefined, entry: Attempt | undefined): Attempt | undefined {
  if (pr === undefined || pr.state === "OPEN") return entry;
  if (entry !== undefined && entry.outcome !== "pr-opened" && isAfter(entry.run, pr.run)) return entry;
  const recorded = entry?.pr === pr.number ? entry : undefined;
  return {
    outcome: pr.merged || pr.state === "MERGED" ? "not-fixed-after-merge" : "declined",
    fixText: recorded?.fixText ?? fixTextKey(f.fix.text),
    pr: pr.number,
    run: recorded?.run ?? (pr.run || "unknown"),
    at: recorded?.at ?? "",
  };
}

export function planAlerts(input: AlertPlanInput): AlertPlan {
  const { scan, attempts, dismissed, config } = input;
  const only = config.onlyIds !== undefined && config.onlyIds.length > 0 ? new Set(config.onlyIds.map(canonicalId)) : undefined;
  const prsOf = new Map<string, TrackedPr[]>();
  const newestFirst = [...input.prs].sort((a, b) => b.number - a.number);
  for (const pr of newestFirst) {
    const recorded = Object.entries(attempts).flatMap(([id, a]) => (a.pr === pr.number ? [id] : []));
    for (const id of new Set([...pr.ids, ...recorded].map(canonicalId))) prsOf.set(id, [...(prsOf.get(id) ?? []), pr]);
  }

  // V-3: a change Dependabot has already made needs no agent, so it is taken at any severity.
  const reported = scan.findings.map((f) => ({ ...f, id: canonicalId(f.id) })).filter((f) => f.dependabot?.update !== undefined || atLeast(f.severity, isImageId(f.id) ? (config.imageSeverity ?? config.severity) : config.severity));
  const out: AlertPlan = { tracked: [], trackedByDependabot: [], fix: { ids: [], findings: [] }, fixReasons: {}, notes: [] };
  for (const f of reported.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))) {
    // An open PR covers the ID even when a later one was closed.
    const prs = prsOf.get(f.id) ?? [];
    const pr = prs.find((p) => p.state === "OPEN") ?? prs[0];
    const last = lastAttempt(f, pr, Object.hasOwn(attempts, f.id) ? attempts[f.id] : undefined);
    const { fix, reason, status } = decide(f, pr, last);
    if (f.dependabot !== undefined) out.trackedByDependabot.push(f);
    else out.tracked.push({ finding: f, status });
    out.fixReasons[f.id] = reason;
    if (fix) {
      out.fix.ids.push(f.id);
      out.fix.findings.push(f);
    }
  }

  const ids = new Set(reported.map((f) => f.id));
  for (const pr of newestFirst.filter((p) => p.state === "OPEN")) {
    if (pr.ids.length > 0 && !pr.ids.some((id) => ids.has(canonicalId(id)))) out.notes.push({ pr: pr.number, note: "obsolete" });
    if (pr.mergeable === "CONFLICTING") out.notes.push({ pr: pr.number, note: "conflicting" });
    else if (pr.mergeable === "UNKNOWN") out.notes.push({ pr: pr.number, note: "merge-state-unknown" });
  }
  return out;

  function decide(f: Finding, pr: TrackedPr | undefined, last: Attempt | undefined): { fix: boolean; reason: string; status: IssueStatus } {
    if (pr?.state === "OPEN") return { fix: false, reason: `PR #${pr.number} is open`, status: { kind: "pr-open", pr: pr.number } };
    if (dismissed.has(f.id)) return { fix: false, reason: "its alert is dismissed", status: { kind: "dismissed" } };
    const inScope = only === undefined || only.has(f.id);
    const retry = config.retry === true && only !== undefined && inScope;
    const changed = last !== undefined && last.fixText !== fixTextKey(f.fix.text);
    const again = f.fix.available && (changed || retry);
    const status: IssueStatus =
      last !== undefined
        ? { kind: "attempt", outcome: last.outcome, ...(last.pr !== undefined ? { pr: last.pr } : {}), ...(last.note !== undefined ? { note: last.note } : {}), retrying: again }
        : { kind: f.fix.available ? "fixable" : "no-fix" };
    const no = (reason: string) => ({ fix: false, reason, status });
    if (!f.fix.available) return no(f.fix.manual === true ? MANUAL_FIX : "no fix available");
    if (last !== undefined && !again) return no(`last attempt ${last.outcome}; waiting for a new fix text or a run with retry`);
    const why = last === undefined ? "no recorded attempt" : changed ? `${f.image !== undefined ? "the image's update" : "the fix text"} changed since the last attempt` : "this run retries it";
    if (!inScope) return no(`${why}, but this run is limited to other IDs`);
    if (config.mode === "issues") return no(`${why}, but the mode is issues`);
    return { fix: true, reason: why, status };
  }
}
