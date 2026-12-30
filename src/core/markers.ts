/**
 * Hidden markers, the status block, branch names and titles (design: "Data
 * contracts", item 7).
 *
 *   <!-- vuln-bot:issue {"v":1,"id":"CVE-…","lastAttempt":{…}} -->   last line of a bot issue
 *   <!-- vuln-bot:pr {"v":1,"ids":["CVE-…"],"scanSha":"…","run":"…"} -->   last line of a bot PR
 *   <!-- vuln-bot:ci {"v":1,"run":"…"} -->   last line of the comment on a PR after its correction (C-4)
 *
 * The parsing rules follow review-bot's src/core/marker.ts (commit 7fcb9d0):
 * the marker is read only from its fixed place (the body's last non-empty
 * line), the line length is bounded, the content is validated, and the
 * parser never throws. A body with more than one marker line is ambiguous
 * and is read as having none. The JSON is written with `<`, `>` and `-` as
 * `\u003c`, `\u003e` and `\u002d`, so text from Mend cannot end the comment.
 */
import { createHash } from "node:crypto";
import { Value } from "typebox/value";
import { canonicalId, type Finding, IssueMarker, PrMarker } from "./schemas.ts";

export const MARKER_PREFIX = "vuln-bot";
export const STATUS_OPEN = "<!-- vuln-bot:status -->";
export const STATUS_CLOSE = "<!-- /vuln-bot:status -->";
export const TITLE_PREFIX = "[vuln-bot]";
export const BRANCH_PREFIX = "vuln-bot/";

/** Longest marker line, in characters (design: at most 4 KB). */
export const MAX_MARKER_LINE = 4096;
/** Longest fix text stored as is in a marker, once escaped; longer text is stored as its digest. */
const MAX_STORED_FIX_TEXT = 2000;

export class MarkerError extends Error {
  override name = "MarkerError";
}

function escapeJson(value: unknown): string {
  return JSON.stringify(value).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/-/g, "\\u002d");
}

/**
 * The fix text as an issue marker stores it: the text itself, or its sha256
 * when it would not fit in the marker line. Compare recorded and current
 * fix texts through this function.
 */
export function fixTextKey(text: string): string {
  if (escapeJson(text).length <= MAX_STORED_FIX_TEXT) return text;
  return `sha256:${createHash("sha256").update(text).digest("hex")}`;
}

function encode(kind: "issue" | "pr", value: unknown): string {
  const line = `<!-- ${MARKER_PREFIX}:${kind} ${escapeJson(value)} -->`;
  if (line.length > MAX_MARKER_LINE) throw new MarkerError(`the ${kind} marker is longer than ${MAX_MARKER_LINE} characters`);
  return line;
}

/** Throws MarkerError when the marker does not match its schema or is too long (a bug on our side). */
export function encodeIssueMarker(m: IssueMarker): string {
  if (!Value.Check(IssueMarker, m)) throw new MarkerError("invalid issue marker");
  return encode("issue", m);
}

export function encodePrMarker(m: PrMarker): string {
  if (!Value.Check(PrMarker, m)) throw new MarkerError("invalid PR marker");
  return encode("pr", m);
}

/** On the comment that a correction leaves on the PR, whatever came of it: there is one round per PR (C-4). */
export const ciMarker = (run: string): string => `<!-- ${MARKER_PREFIX}:ci ${escapeJson({ v: 1, run })} -->`;

export const isCiComment = (body: string): boolean => new RegExp(`^<!-- ${MARKER_PREFIX}:ci \\{[^\\n]*\\} -->$`).test(lastLine(body) ?? "");

/** A line that is, or tries to be, a marker of this bot. Status block lines are not markers. */
const MARKER_LINE = /^\s*<!--\s*vuln-bot:(?!status\b)/;

function lastLine(body: string): string | undefined {
  const lines = body.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) if (lines[i]!.trim() !== "") return lines[i]!.trim();
  return undefined;
}

function decode(body: unknown, kind: "issue" | "pr"): unknown {
  if (typeof body !== "string") return undefined;
  if (body.split(/\r?\n/).filter((l) => MARKER_LINE.test(l)).length !== 1) return undefined;
  const line = lastLine(body);
  if (line === undefined || line.length > MAX_MARKER_LINE) return undefined;
  const m = new RegExp(`^<!-- ${MARKER_PREFIX}:${kind} (\\{[^\\n]*\\}) -->$`).exec(line);
  if (!m) return undefined;
  try {
    return JSON.parse(m[1]!);
  } catch {
    return undefined;
  }
}

export function decodeIssueMarker(body: unknown): IssueMarker | undefined {
  const value = decode(body, "issue");
  return Value.Check(IssueMarker, value) ? value : undefined;
}

export function decodePrMarker(body: unknown): PrMarker | undefined {
  const value = decode(body, "pr");
  return Value.Check(PrMarker, value) ? value : undefined;
}

/** Break anything marker-like in untrusted text, so it cannot forge or hide a marker. */
export function neutralizeMarkers(text: string): string {
  return text.replace(/<!--/g, "&lt;!--");
}

/**
 * The body with its status block replaced by `block`, or the block added
 * before the marker line when it is missing. Text outside the block is kept.
 */
export function replaceStatusBlock(body: string, block: string): string {
  const wrapped = `${STATUS_OPEN}\n${block.trim()}\n${STATUS_CLOSE}`;
  const lines = body.split("\n");
  const open = lines.findIndex((l) => l.trim() === STATUS_OPEN);
  const close = lines.findIndex((l) => l.trim() === STATUS_CLOSE);
  const once = (marker: string) => lines.filter((l) => l.trim() === marker).length === 1;
  if (open >= 0 && close > open && once(STATUS_OPEN) && once(STATUS_CLOSE)) {
    return [...lines.slice(0, open), wrapped, ...lines.slice(close + 1)].join("\n");
  }
  let end = lines.length;
  while (end > 0 && lines[end - 1]!.trim() === "") end--;
  if (end > 0 && MARKER_LINE.test(lines[end - 1]!)) {
    return [...lines.slice(0, end - 1), wrapped, "", ...lines.slice(end - 1)].join("\n");
  }
  return `${body.trimEnd()}\n\n${wrapped}\n`;
}

/** The body with its last line (the marker) replaced, or the marker appended when the last line is not one. */
export function replaceMarkerLine(body: string, markerLine: string): string {
  const lines = body.trimEnd().split("\n");
  if (lines.length > 0 && MARKER_LINE.test(lines.at(-1)!)) lines[lines.length - 1] = markerLine;
  else lines.push("", markerLine);
  return `${lines.join("\n")}\n`;
}

/** The fix branch: `vuln-bot/<first 12 hex of sha256(sorted canonical IDs joined by \n)>-<run id>`. */
export function branchName(ids: readonly string[], runId: string): string {
  if (!/^[A-Za-z0-9._-]+$/.test(runId)) throw new MarkerError(`invalid run id for a branch name: ${JSON.stringify(runId)}`);
  const key = [...new Set(ids.map(canonicalId))].sort().join("\n");
  return `${BRANCH_PREFIX}${createHash("sha256").update(key).digest("hex").slice(0, 12)}-${runId}`;
}

/** `[vuln-bot] <id> (<severity>) in <first file>[ and <n> more]`. */
export function issueTitle(f: Pick<Finding, "id" | "severity" | "libraries" | "image">): string {
  if (f.image !== undefined) return `${TITLE_PREFIX} ${f.id} (${f.severity}) in ${f.image.repository}`;
  const first = f.libraries[0]?.file ?? "an unknown library";
  const more = f.libraries.length > 1 ? ` and ${f.libraries.length - 1} more` : "";
  return `${TITLE_PREFIX} ${f.id} (${f.severity}) in ${first.replace(/[\r\n]+/g, " ")}${more}`;
}

/** The ID in a bot issue title's `[vuln-bot] <ID> ` prefix. */
export function titleId(title: string): string | undefined {
  const m = /^\[vuln-bot\] (\S+) /.exec(title);
  return m ? canonicalId(m[1]!) : undefined;
}
