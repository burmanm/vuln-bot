/**
 * Pure Markdown rendering (item 9). Every piece of text from Mend or the
 * agent goes through markdown.ts, so mentions, HTML, links and `#N`
 * references stay text (design: "Non-Functional Requirements / Security").
 * Only text written here, and the run URL the workflow passes, is live.
 */
import { breakIssueRefs, codeSpan, safeLine, safeSummary, safeText, tableCell } from "./markdown.ts";
import { ciMarker, encodeIssueMarker, encodePrMarker, neutralizeMarkers, replaceMarkerLine, replaceStatusBlock, STATUS_CLOSE, STATUS_OPEN } from "./markers.ts";
import { type AttemptOutcome, type Finding, type FixResultEntry, type ImageInfo, type IssueMarker, isImageId, type PrMarker, type Severity, type Tracker } from "./schemas.ts";

export const RETRY_LABEL = "vuln-bot/retry-update";

/** Why an ID with a fix is not fix work (S-4). */
export const MANUAL_FIX = "the fix is a change under .github/, which vuln-bot leaves to a person";

/** Who reports these findings, in a fixed order. */
export function reporters(findings: readonly Finding[], images = "the image scan"): string[] {
  return [
    ...(findings.some((f) => f.image === undefined && f.dependabot?.alone !== true) ? ["Mend"] : []),
    ...(findings.some((f) => f.dependabot !== undefined) ? ["Dependabot"] : []),
    ...(findings.some((f) => f.image !== undefined) ? [images] : []),
  ];
}

/** What the status block says about the bot's work on an issue. */
export type IssueStatus =
  | { kind: "no-fix" }
  | { kind: "fixable" }
  | { kind: "pr-open"; pr: number }
  | { kind: "attempt"; outcome: AttemptOutcome; pr?: number; retrying: boolean; note?: string }
  | { kind: "dismissed" };

/** Set when the text goes into a code scanning alert (T-1): `prBase` is the URL before a PR's number. */
export interface AlertText {
  prBase: string;
}

const OUTCOME_TEXT: Record<AttemptOutcome, string> = {
  "pr-opened": "a PR was opened",
  "not-fixed": "the agent could not fix it",
  "timed-out": "the agent's session timed out or was stopped",
  refused: "the publish job refused the agent's change or could not push it; the run's summary gives the reason",
  declined: "the PR was closed without merging",
  "not-fixed-after-merge": "the PR was merged, but the vulnerability is still reported",
};

/** The same for an image finding (I-3). */
const outcomeText = (o: AttemptOutcome, image: boolean): string => (image && o === "not-fixed-after-merge" ? "the PR was merged, but the repository still ships this image version" : OUTCOME_TEXT[o]);
const retryText = (image: boolean, alert = false): string => `vuln-bot tries again when ${image ? "there is a newer release to update to" : "the fix text changes"}, or when ${alert ? "its workflow is run by hand with this ID in `ids` and `retry` on" : `the label \`${RETRY_LABEL}\` is added`}.`;

/** Rows of an image's vulnerability table; the body has a size limit, and one image can have hundreds. */
const MAX_IMAGE_ROWS = 50;
/** Links to Dependabot alerts; one ID has an alert per manifest. */
const MAX_ALERT_LINKS = 5;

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

function statusLine(s: IssueStatus, image: boolean, manual = false, alert?: AlertText): string {
  const prText = (n: number) => (alert === undefined ? `PR #${n}` : `[PR ${n}](${alert.prBase}${n})`);
  if (manual && s.kind !== "pr-open") return `No PR will come: ${MANUAL_FIX}.`;
  switch (s.kind) {
    case "no-fix":
      return image ? "There is no update vuln-bot can make for this image version now. It looks again every night." : "No fix is available yet. vuln-bot will try once one is listed.";
    case "fixable":
      return "A fix is available. vuln-bot will try it in its next full run.";
    case "pr-open":
      return `${prText(s.pr)} is open for this vulnerability.`;
    case "dismissed":
      return "This alert was dismissed, so vuln-bot makes no PR for it. Reopen the alert to change that.";
    case "attempt": {
      const pr = s.pr !== undefined ? ` (${prText(s.pr)})` : "";
      const note = s.note !== undefined && s.note.trim() !== "" ? ` Reason: ${inertLine(s.note)}` : "";
      const why = `Last attempt${pr}: ${s.outcome}, ${outcomeText(s.outcome, image)}.${note}`;
      return s.retrying
        ? `${why} vuln-bot will try again.`
        : `${why} ${retryText(image, alert !== undefined)}`;
    }
  }
}

/**
 * The bot-owned part of the issue body, without its delimiters. It lists the
 * libraries but not their dependency files: Mend attributes a library to a
 * different set of build files from one scan of the same commit to the next,
 * and every difference here rewrites the issue (item 9).
 */
export function statusBlock(f: Finding, status: IssueStatus, alert?: AlertText): string {
  if (f.image !== undefined) return imageStatusBlock(f, f.image, status, alert);
  const rows = f.libraries.map((l) => `| ${cell(l.file)} |`);
  return [
    "### Status",
    "",
    `- **Severity:** ${f.severity} (score ${Number.isFinite(f.score) ? f.score : 0})`,
    ...(f.dependabot?.alone === true ? [`- **Advisory:** ${f.url === "" ? "no link" : codeSpan(f.url)}`] : [`- **Mend:** ${f.url === "" ? "no link" : codeSpan(f.url)}`]),
    ...(f.dependabot !== undefined ? [`- **Dependabot:** ${alertLinks(f.dependabot.alerts)}`] : []),
    `- **Fix:** ${f.fix.available || f.fix.manual === true ? codeSpan(f.fix.text) : "none listed"}${f.fix.available && f.fix.url !== "" ? ` (${codeSpan(f.fix.url)})` : ""}`,
    `- **vuln-bot:** ${statusLine(status, false, f.fix.manual === true, alert)}`,
    "",
    "| Library |",
    "| --- |",
    ...rows,
  ].join("\n");
}

function alertLinks(urls: readonly string[]): string {
  if (urls.length === 0) return "no link";
  const more = urls.length - MAX_ALERT_LINKS;
  return `${urls.slice(0, MAX_ALERT_LINKS).map((u) => codeSpan(u)).join(", ")}${more > 0 ? ` and ${more} more` : ""}`;
}

function imageStatusBlock(f: Finding, image: ImageInfo, status: IssueStatus, alert?: AlertText): string {
  const all = image.vulnerabilities;
  const t = image.target;
  const update =
    t === undefined
      ? `none: ${inertLine(image.noTarget ?? "no reason was recorded")}`
      : `${codeSpan(t.to)} (${t.level} release${t.chart !== undefined ? `, with chart ${codeSpan(t.chart.dependency)} ${codeSpan(t.chart.from)} to ${codeSpan(t.chart.to)}` : ""}). Its scan clears ${t.clears.length} of the ${all.length} below and adds none; ${t.remaining} remain.`;
  return [
    "### Status",
    "",
    `- **Image:** ${codeSpan(image.ref)} (${codeSpan(image.digest)})`,
    `- **Severity:** ${f.severity} (score ${f.score}); ${all.length} vulnerabilities at or above the threshold`,
    `- **Component:** ${image.component === undefined ? "none declared" : codeSpan(image.component)}`,
    `- **Update:** ${update}`,
    `- **vuln-bot:** ${statusLine(status, true, false, alert)}`,
    "",
    "| Vulnerability | Severity | Package | Version | Fixed in package version |",
    "| --- | --- | --- | --- | --- |",
    ...all.slice(0, MAX_IMAGE_ROWS).map((v) => `| ${cell(v.id)} | ${v.severity} | ${cell(v.package)} | ${cell(v.version)} | ${cell(v.fixed)} |`),
    ...(all.length > MAX_IMAGE_ROWS ? ["", `${all.length - MAX_IMAGE_ROWS} more are in the run record.`] : []),
  ].join("\n");
}

/** A new issue's body: the text, the status block, and the marker as the last line. */
export function issueBody(f: Finding, marker: IssueMarker, status: IssueStatus): string {
  const description = f.description.trim() === "" ? "" : `${inert(f.description)}\n\n`;
  return [
    f.image !== undefined
      ? `The default branch ships ${codeSpan(f.image.ref)}, in which osv-scanner finds the vulnerabilities below. vuln-bot keeps this issue open while the repository ships this version and it has them.`
      : `${reporters([f]).join(" and ")} ${f.dependabot?.alone === false ? "report" : "reports"} **${inertLine(f.id)}** in this repository's dependencies on the default branch. vuln-bot keeps this issue open while it is reported.`,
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

/** A code scanning alert's text: what the ID is, and the status block (T-1). */
export function alertHelp(f: Finding, status: IssueStatus, alert: AlertText): string {
  const what =
    f.image !== undefined
      ? `The default branch ships ${codeSpan(f.image.ref)}, in which osv-scanner finds the vulnerabilities below. The alert closes when the repository no longer ships this version, or its scan is clean.`
      : `${reporters([f]).join(" and ")} ${f.dependabot?.alone === false ? "report" : "reports"} **${inertLine(f.id)}** in this repository's dependencies on the default branch. The alert closes when it is no longer reported.`;
  return [what, "", ...(f.description.trim() === "" ? [] : [inert(f.description), ""]), statusBlock(f, status, alert), ""].join("\n");
}

export type StateComment =
  | { kind: "opened"; sha: string }
  | { kind: "reopened"; sha: string; mergedPr?: number }
  | { kind: "closed-not-reported"; sha: string }
  | { kind: "closed-below-threshold"; severity: Severity }
  | { kind: "pr-opened"; pr: number }
  | { kind: "attempt"; outcome: AttemptOutcome; pr?: number; note?: string };

/** One comment per state change; each links the run. `image`: the issue is about a shipped image version. */
export function stateComment(c: StateComment, runUrl: string | undefined, image = false): string {
  const reports = image ? "the image scan finds vulnerabilities in this shipped image version" : "this vulnerability is reported";
  const run = runLink(runUrl);
  const sha = (s: string) => `\`${/^[0-9a-f]{7,64}$/.test(s) ? s.slice(0, 12) : "unknown"}\``;
  switch (c.kind) {
    case "opened":
      return `Opened: ${reports} at ${sha(c.sha)}${run}.`;
    case "reopened":
      return c.mergedPr !== undefined
        ? `Reopened: ${image ? reports : "this vulnerability is still reported"} at ${sha(c.sha)}, after PR #${c.mergedPr} was merged. Recorded as \`not-fixed-after-merge\`${run}.`
        : `Reopened: ${reports} again at ${sha(c.sha)}${run}.`;
    case "closed-not-reported":
      return `Closed: ${image ? "the repository no longer ships this image version, or its scan is clean," : "this vulnerability is no longer reported"} at ${sha(c.sha)}${run}.`;
    case "closed-below-threshold":
      return `Closed: the severity is now \`${c.severity}\`, below vuln-bot's threshold${run}.`;
    case "pr-opened":
      return `PR #${c.pr} was opened to ${image ? "update this image" : "fix this vulnerability"}${run}.`;
    case "attempt": {
      const pr = c.pr !== undefined ? ` (PR #${c.pr})` : "";
      const note = c.note !== undefined && c.note.trim() !== "" ? `\n\n${inert(c.note)}` : "";
      return `Attempt recorded${pr}: \`${c.outcome}\`, ${outcomeText(c.outcome, image)}${run}.${note}\n\n${retryText(image)}`;
    }
  }
}

/**
 * The PR body: the table, the agent's notes made inert, one `Fixes #N` line
 * per fixed ID with an issue, and the marker as the last line. With
 * `alertUrls` (T-1) the table links the alerts instead, and nothing is closed
 * by the merge.
 */
export function prBody(results: readonly FixResultEntry[], findings: readonly Finding[], issueNumbers: Readonly<Record<string, number>>, marker: PrMarker, alertUrls?: Readonly<Record<string, string>>): string {
  const byId = new Map(findings.map((f) => [f.id, f]));
  const fixed = results.filter((r) => r.status === "fixed");
  const issue = (id: string) => {
    if (alertUrls !== undefined) return Object.hasOwn(alertUrls, id) ? `[alert](${alertUrls[id]})` : "";
    return Object.hasOwn(issueNumbers, id) ? `#${issueNumbers[id]}` : "";
  };
  const rows = fixed.map((r) => {
    const f = byId.get(r.id);
    return `| ${cell(r.id)} | ${f?.severity ?? ""} | ${cell(f?.image?.repository ?? f?.libraries.map((l) => l.file).join(", ") ?? "")} | ${cell(r.from)} | ${cell(r.to)} | ${issue(r.id)} |`;
  });
  const notes = results.map((r) => `- ${cell(r.id)} (${r.status}): ${r.note.trim() === "" ? "no note" : inert(r.note, { indent: 2, inline: true })}`);
  const fixes =
    alertUrls !== undefined
      ? ["The alerts close when a scan of the default branch no longer finds these IDs."]
      : fixed.filter((r) => Object.hasOwn(issueNumbers, r.id)).map((r) => `Fixes #${issueNumbers[r.id]}`);
  const images = fixed.flatMap((r) => {
    const image = byId.get(r.id)?.image;
    const t = image?.target;
    if (image === undefined || t === undefined) return [];
    const chart = t.chart !== undefined ? `${t.chart.dependency} ${t.chart.from} to ${t.chart.to}` : "";
    return [`| ${cell(image.component ?? "")} | ${cell(`${image.repository}:${t.to}`)} | ${cell(chart)} | ${t.clears.length} | ${t.remaining} | ${cell(t.digest)} |`];
  });
  const taken = [...new Set(fixed.flatMap((r) => byId.get(r.id)?.dependabot?.update?.prs ?? []))].sort((a, b) => a - b);
  const plainWork = results.some((r) => isImageId(r.id)) || taken.length > 0;
  return [
    `vuln-bot updates dependencies to fix vulnerabilities that ${reporters(findings.filter((f) => results.some((r) => r.id === f.id))).join(" or ") || "the scan"} reports on the default branch. A person reviews and merges this PR; the PR's own Mend run and CI check the change.`,
    "",
    `| ID | Severity | Library | From | To | ${alertUrls !== undefined ? "Alert" : "Issue"} |`,
    "| --- | --- | --- | --- | --- | --- |",
    ...rows,
    "",
    ...(images.length > 0
      ? ["### Image updates", "", "vuln-bot chose these versions by scanning them, and scanned the digests shown. The counts are High and Critical IDs, or the configured threshold.", "", "| Component | Image | Chart | Cleared | Remaining | Scanned digest |", "| --- | --- | --- | --- | --- | --- |", ...images, ""]
      : []),
    ...(taken.length > 0 ? [`This includes Dependabot's changes from ${taken.map((n) => `#${n}`).join(", ")}, which Dependabot can close once this is merged.`, ""] : []),
    plainWork ? "### Notes" : "### Notes from the agent",
    "",
    ...notes,
    "",
    ...fixes,
    "",
    encodePrMarker(marker),
    "",
  ].join("\n");
}

/** The comment a correction leaves on the PR (C-4). `pushed`: the branch has a new commit. */
export function ciComment(o: { failures: ReadonlyArray<{ workflow: string; job: string }>; pushed: boolean; undone: readonly FixResultEntry[]; notes: readonly FixResultEntry[]; why?: string; run: string; runUrl?: string }): string {
  const list = (entries: readonly FixResultEntry[]) => entries.map((r) => `- ${cell(r.id)} (${r.status}): ${r.note.trim() === "" ? "no note" : inert(r.note, { indent: 2, inline: true })}`);
  const jobs = o.failures.map((f) => `${cell(f.workflow)}: ${cell(f.job)}`).join(", ");
  return [
    `CI failed on this PR (${jobs}), and vuln-bot gave the logs to its agent${runLink(o.runUrl)}.`,
    "",
    ...(o.pushed
      ? [
          o.undone.length > 0 ? "It pushed a commit that undoes the updates below, and they are no longer part of this PR." : "It pushed a commit that corrects the change.",
          ...(o.undone.length > 0 ? ["", ...list(o.undone)] : ["", ...list(o.notes)]),
          "",
          "CI runs again on it. vuln-bot corrects a PR once: if CI still fails, it is for a person to look at.",
        ]
      : [`Nothing was pushed${o.why !== undefined ? `: ${inert(o.why, { inline: true })}` : "."}`, ...(o.notes.length > 0 ? ["", ...list(o.notes)] : []), "", "vuln-bot corrects a PR once, so this is for a person to look at. To try once more, run the workflow by hand with this PR's number and retry on."]),
    "",
    ciMarker(o.run),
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
  /** Leave it out for text alone; an empty list says that there is nothing to do. */
  rows?: readonly SummaryRow[];
  /** `alerts`: the rows' numbers are code scanning alerts, not issues. */
  tracker?: Tracker;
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
  if (p.rows !== undefined && p.rows.length > 0) {
    const alerts = p.tracker === "alerts";
    out.push(`| ID | Severity | ${alerts ? "Alert" : "Issue"} | Action | Outcome | Reason |`, "| --- | --- | --- | --- | --- | --- |");
    for (const r of p.rows) {
      out.push(`| ${cell(r.id)} | ${cell(r.severity)} | ${r.issue !== undefined ? `${alerts ? "" : "#"}${r.issue}` : ""} | ${cell(r.action)} | ${cell(r.outcome)} | ${cell(r.reason)} |`);
    }
    out.push("");
  } else if (p.rows !== undefined) {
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
