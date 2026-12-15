/**
 * Pure Markdown rendering (item 9). Every piece of text from Mend or the
 * agent goes through markdown.ts, so mentions, HTML, links and `#N`
 * references stay text (design: "Non-Functional Requirements / Security").
 * Only text written here, and the run URL the workflow passes, is live.
 */
import { breakIssueRefs, codeSpan, safeLine, safeSummary, safeText, tableCell } from "./markdown.ts";
import { encodeIssueMarker, encodePrMarker, neutralizeMarkers, replaceMarkerLine, replaceStatusBlock, STATUS_CLOSE, STATUS_OPEN } from "./markers.ts";
import type { AttemptOutcome, Finding, FixResultEntry, IssueMarker, PrMarker, Severity } from "./schemas.ts";

export const RETRY_LABEL = "vuln-bot/retry-update";

/** What the status block says about the bot's work on an issue. */
export type IssueStatus =
  | { kind: "no-fix" }
  | { kind: "fixable" }
  | { kind: "pr-open"; pr: number }
  | { kind: "attempt"; outcome: AttemptOutcome; pr?: number; retrying: boolean };

const OUTCOME_TEXT: Record<AttemptOutcome, string> = {
  "pr-opened": "a PR was opened",
  "not-fixed": "the agent could not fix it",
  "timed-out": "the agent's session timed out or was stopped",
  refused: "the publish job refused the agent's change or could not push it; the run's summary gives the reason",
  declined: "the PR was closed without merging",
  "not-fixed-after-merge": "the PR was merged, but Mend still reports the vulnerability",
};

/** A link to a run, only when it is the https URL the workflow passed. */
function runLink(runUrl: string | undefined): string {
  if (runUrl === undefined || !/^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9._/-]+$/.test(runUrl)) return "";
  return ` ([run](${runUrl}))`;
}

/** Untrusted multi-line text that must not reference issues or forge markers. */
export function inert(s: string, o: { indent?: number; inline?: boolean } = {}): string {
  return neutralizeMarkers(breakIssueRefs(safeText(s, o)));
}

function inertLine(s: string): string {
  return neutralizeMarkers(breakIssueRefs(safeLine(s)));
}

function cell(s: string): string {
  return neutralizeMarkers(breakIssueRefs(tableCell(s)));
}

function statusLine(s: IssueStatus): string {
  switch (s.kind) {
    case "no-fix":
      return "No fix is available yet. vuln-bot will try once Mend lists one.";
    case "fixable":
      return "A fix is available. vuln-bot will try it in its next full run.";
    case "pr-open":
      return `PR #${s.pr} is open for this vulnerability.`;
    case "attempt": {
      const pr = s.pr !== undefined ? ` (PR #${s.pr})` : "";
      const why = `Last attempt${pr}: ${s.outcome}, ${OUTCOME_TEXT[s.outcome]}.`;
      return s.retrying
        ? `${why} vuln-bot will try again.`
        : `${why} vuln-bot tries again when Mend's fix text changes, or when the label \`${RETRY_LABEL}\` is added.`;
    }
  }
}

/**
 * The bot-owned part of the issue body, without its delimiters. It lists the
 * libraries but not their dependency files: Mend attributes a library to a
 * different set of build files from one scan of the same commit to the next,
 * and every difference here rewrites the issue (item 9).
 */
export function statusBlock(f: Finding, status: IssueStatus): string {
  const rows = f.libraries.map((l) => `| ${cell(l.file)} |`);
  return [
    "### Status",
    "",
    `- **Severity:** ${f.severity} (score ${Number.isFinite(f.score) ? f.score : 0})`,
    `- **Mend:** ${f.url === "" ? "no link" : codeSpan(f.url)}`,
    `- **Fix:** ${f.fix.available ? codeSpan(f.fix.text) : "none listed"}${f.fix.available && f.fix.url !== "" ? ` (${codeSpan(f.fix.url)})` : ""}`,
    `- **vuln-bot:** ${statusLine(status)}`,
    "",
    "| Library |",
    "| --- |",
    ...rows,
  ].join("\n");
}

/** A new issue's body: the text, the status block, and the marker as the last line. */
export function issueBody(f: Finding, marker: IssueMarker, status: IssueStatus): string {
  const description = f.description.trim() === "" ? "" : `${inert(f.description)}\n\n`;
  return [
    `Mend reports **${inertLine(f.id)}** in this repository's dependencies on the default branch. vuln-bot keeps this issue open while Mend reports it.`,
    "",
    `${description}${STATUS_OPEN}`,
    statusBlock(f, status),
    STATUS_CLOSE,
    "",
    encodeIssueMarker(marker),
    "",
  ].join("\n");
}

/** An existing issue's body with its status block and marker rewritten; text outside them is kept. */
export function updatedIssueBody(current: string, f: Finding, marker: IssueMarker, status: IssueStatus): string {
  return replaceMarkerLine(replaceStatusBlock(current, statusBlock(f, status)), encodeIssueMarker(marker));
}

/** An existing issue's body with only its marker rewritten (no finding at hand). */
export function remarkedIssueBody(current: string, marker: IssueMarker): string {
  return replaceMarkerLine(current, encodeIssueMarker(marker));
}

export type StateComment =
  | { kind: "opened"; sha: string }
  | { kind: "reopened"; sha: string; mergedPr?: number }
  | { kind: "closed-not-reported"; sha: string }
  | { kind: "closed-below-threshold"; severity: Severity }
  | { kind: "pr-opened"; pr: number }
  | { kind: "attempt"; outcome: AttemptOutcome; pr?: number; note?: string };

/** One comment per state change; each links the run. */
export function stateComment(c: StateComment, runUrl: string | undefined): string {
  const run = runLink(runUrl);
  const sha = (s: string) => `\`${/^[0-9a-f]{7,64}$/.test(s) ? s.slice(0, 12) : "unknown"}\``;
  switch (c.kind) {
    case "opened":
      return `Opened: Mend reports this vulnerability at ${sha(c.sha)}${run}.`;
    case "reopened":
      return c.mergedPr !== undefined
        ? `Reopened: Mend still reports this vulnerability at ${sha(c.sha)}, after PR #${c.mergedPr} was merged. Recorded as \`not-fixed-after-merge\`${run}.`
        : `Reopened: Mend reports this vulnerability again at ${sha(c.sha)}${run}.`;
    case "closed-not-reported":
      return `Closed: Mend no longer reports this vulnerability at ${sha(c.sha)}${run}.`;
    case "closed-below-threshold":
      return `Closed: the severity is now \`${c.severity}\`, below vuln-bot's threshold${run}.`;
    case "pr-opened":
      return `PR #${c.pr} was opened to fix this vulnerability${run}.`;
    case "attempt": {
      const pr = c.pr !== undefined ? ` (PR #${c.pr})` : "";
      const note = c.note !== undefined && c.note.trim() !== "" ? `\n\n${inert(c.note)}` : "";
      return `Attempt recorded${pr}: \`${c.outcome}\`, ${OUTCOME_TEXT[c.outcome]}${run}.${note}\n\nvuln-bot tries again when Mend's fix text changes, or when the label \`${RETRY_LABEL}\` is added.`;
    }
  }
}

/**
 * The PR body: the table, the agent's notes made inert, one `Fixes #N` line
 * per fixed ID with an issue, and the marker as the last line.
 */
export function prBody(results: readonly FixResultEntry[], findings: readonly Finding[], issueNumbers: Readonly<Record<string, number>>, marker: PrMarker): string {
  const byId = new Map(findings.map((f) => [f.id, f]));
  const fixed = results.filter((r) => r.status === "fixed");
  const issue = (id: string) => (Object.hasOwn(issueNumbers, id) ? `#${issueNumbers[id]}` : "");
  const rows = fixed.map((r) => {
    const f = byId.get(r.id);
    return `| ${cell(r.id)} | ${f?.severity ?? ""} | ${cell(f?.libraries.map((l) => l.file).join(", ") ?? "")} | ${cell(r.from)} | ${cell(r.to)} | ${issue(r.id)} |`;
  });
  const notes = results.map((r) => `- ${cell(r.id)} (${r.status}): ${r.note.trim() === "" ? "no note" : inert(r.note, { indent: 2, inline: true })}`);
  const fixes = fixed.filter((r) => Object.hasOwn(issueNumbers, r.id)).map((r) => `Fixes #${issueNumbers[r.id]}`);
  return [
    "vuln-bot updates dependencies to fix vulnerabilities that Mend reports on the default branch. A person reviews and merges this PR; the PR's own Mend run and CI check the change.",
    "",
    "| ID | Severity | Library | From | To | Issue |",
    "| --- | --- | --- | --- | --- | --- |",
    ...rows,
    "",
    "### Notes from the agent",
    "",
    ...notes,
    "",
    ...fixes,
    "",
    encodePrMarker(marker),
    "",
  ].join("\n");
}

export interface SummaryRow {
  id: string;
  severity: string;
  issue?: number;
  action: string;
  outcome: string;
  reason: string;
}

export interface SummaryParts {
  title: string;
  /** Free text shown above the table (for example why a scan is unusable). */
  message?: string;
  rows: readonly SummaryRow[];
  conflicting?: readonly number[];
  obsolete?: readonly number[];
  unknownMergeState?: readonly number[];
}

/**
 * The job summary. Cells go through tableCell and free text through
 * safeSummary; the table itself is written here, so it stays a table.
 */
export function jobSummary(p: SummaryParts): string {
  const out = [`### ${p.title}`, ""];
  if (p.message !== undefined && p.message.trim() !== "") out.push(neutralizeMarkers(breakIssueRefs(safeSummary(p.message))), "");
  if (p.rows.length > 0) {
    out.push("| ID | Severity | Issue | Action | Outcome | Reason |", "| --- | --- | --- | --- | --- | --- |");
    for (const r of p.rows) {
      out.push(`| ${cell(r.id)} | ${cell(r.severity)} | ${r.issue !== undefined ? `#${r.issue}` : ""} | ${cell(r.action)} | ${cell(r.outcome)} | ${cell(r.reason)} |`);
    }
    out.push("");
  } else {
    out.push("Nothing to do.", "");
  }
  const list = (what: string, prs: readonly number[] | undefined) => {
    if (prs !== undefined && prs.length > 0) out.push(`${what}: ${prs.map((n) => `#${n}`).join(", ")}`, "");
  };
  list("Bot PRs that conflict with the default branch (merge it in by hand)", p.conflicting);
  list("Bot PRs whose merge state GitHub has not computed yet", p.unknownMergeState);
  list("Open bot PRs whose vulnerabilities are no longer reported (close them by hand)", p.obsolete);
  return out.join("\n");
}
