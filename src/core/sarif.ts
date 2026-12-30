/**
 * The findings as a SARIF file, for GitHub code scanning (design: "Code
 * scanning alerts as the tracker"). One rule and one result per ID.
 *
 * GitHub matches a result to an existing alert by its rule, its path and
 * `primaryLocationLineHash`. All three come from the ID alone (T-3): were one
 * to change between scans, the alert would close and a new one open, and a
 * dismissal would be lost. Mend's build files do change between scans of the
 * same commit, so they are never the path.
 *
 * GitHub's limits are on the number of characters in the short and the full
 * description (1024). Text from Mend and the agent is made inert in the help,
 * which is Markdown.
 */
import { createHash } from "node:crypto";
import { type AlertText, alertHelp, type IssueStatus, reporters } from "./render.ts";
import { canonicalId, type Finding, isImageId, type Severity } from "./schemas.ts";

/** The SARIF tool name, which GitHub's `tool_name` filter takes. */
export const SARIF_TOOL = "vuln-bot";
/** The analysis category: an upload replaces the last one of the same tool, category and branch. */
export const SARIF_CATEGORY = "vuln-bot";
/** The path of every library alert. It need not exist in the repository. */
export const LIBRARY_PATH = "dependencies";

const MAX_DESCRIPTION = 1000;

export interface TrackedFinding {
  finding: Finding;
  status: IssueStatus;
}

export interface Sarif {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: { driver: { name: string; rules: SarifRule[] } };
    automationDetails: { id: string };
    results: SarifResult[];
  }>;
}
export interface SarifRule {
  id: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string; markdown: string };
  defaultConfiguration: { level: SarifLevel };
  properties: { tags: string[]; "security-severity": string };
}
export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: { text: string };
  locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>;
  partialFingerprints: { primaryLocationLineHash: string };
}
type SarifLevel = "error" | "warning" | "note";

/** The scores GitHub shows as each severity: over 9.0 is critical, 7.0 to 8.9 high, and so on. */
const BANDS: Record<Severity, readonly [number, number]> = { low: [0.1, 3.9], medium: [4, 6.9], high: [7, 8.9], critical: [9.1, 10] };

/** The score, moved into the range of the finding's severity, so GitHub shows the severity the threshold used. */
export function securitySeverity(severity: Severity, score: number): string {
  const [low, high] = BANDS[severity];
  return Math.min(high, Math.max(low, Number.isFinite(score) ? score : 0)).toFixed(1);
}

const level = (s: Severity): SarifLevel => (s === "critical" || s === "high" ? "error" : s === "medium" ? "warning" : "note");

/** One plain line. SARIF messages can hold `[text](target)` links, so brackets become parentheses. */
function plain(s: string): string {
  const line = s.replace(/[\p{Cc}\p{Cf}\s]+/gu, " ").replace(/\[/g, "(").replace(/\]/g, ")").trim();
  return line.length <= MAX_DESCRIPTION ? line : `${line.slice(0, MAX_DESCRIPTION)}…`;
}

function where(f: Finding): string {
  if (f.image !== undefined) return f.image.repository;
  const first = f.libraries[0]?.file ?? "an unknown library";
  return f.libraries.length > 1 ? `${first} and ${f.libraries.length - 1} more` : first;
}

/** A relative URI: a registry's port must not read as a scheme. */
function path(f: Finding): string {
  return f.image === undefined ? LIBRARY_PATH : f.image.repository.split("/").map(encodeURIComponent).join("/");
}

function message(f: Finding): string {
  if (f.image !== undefined) return `The shipped image ${f.image.ref} has ${f.image.vulnerabilities.length} vulnerabilities at or above the threshold.${f.image.target !== undefined ? ` An update to ${f.image.target.to} clears ${f.image.target.clears.length} of them.` : ""}`;
  return `${reporters([f]).join(" and ")} ${f.dependabot?.alone === false ? "report" : "reports"} ${f.id} in ${where(f)}.${f.fix.text !== "" ? ` Listed fix: ${f.fix.text}.` : ""}`;
}

/** The whole tracked list, in ID order. An empty list is a valid file: it closes every alert. */
export function toSarif(tracked: readonly TrackedFinding[], alert: AlertText): Sarif {
  const sorted = tracked.map((t) => ({ ...t, id: canonicalId(t.finding.id) })).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: SARIF_TOOL,
            rules: sorted.map(({ id, finding: f, status }) => ({
              id,
              shortDescription: { text: plain(`${id} in ${where(f)}`) },
              fullDescription: { text: plain(f.description) || id },
              help: { text: plain(message(f)), markdown: alertHelp(f, status, alert) },
              defaultConfiguration: { level: level(f.severity) },
              properties: { tags: ["security", isImageId(id) ? "image" : "dependency"], "security-severity": securitySeverity(f.severity, f.score) },
            })),
          },
        },
        automationDetails: { id: `${SARIF_CATEGORY}/` },
        results: sorted.map(({ id, finding: f }, ruleIndex) => ({
          ruleId: id,
          ruleIndex,
          level: level(f.severity),
          message: { text: plain(message(f)) },
          locations: [{ physicalLocation: { artifactLocation: { uri: path(f) }, region: { startLine: 1 } } }],
          partialFingerprints: { primaryLocationLineHash: `${createHash("sha256").update(id).digest("hex").slice(0, 16)}:1` },
        })),
      },
    ],
  };
}
