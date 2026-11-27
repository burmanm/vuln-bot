/**
 * Data contracts (design: "Data contracts", item 6). Only the markers stored
 * on GitHub carry a version field (`v`): the files handed between jobs are
 * written and read by the same vuln-bot commit within one run.
 */
import { Type, type Static } from "typebox";
import { Value } from "typebox/value";

export const SEVERITIES = ["low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const Severity = Type.Enum(SEVERITIES);

export const MODES = ["dry-run", "issues", "full"] as const;
export type Mode = (typeof MODES)[number];
export const Mode = Type.Enum(MODES);

/** The attempt outcomes. All but `pr-opened` block further attempts until the fix text changes or the retry label is added (U-11). */
export const ATTEMPT_OUTCOMES = ["pr-opened", "not-fixed", "timed-out", "refused", "declined", "not-fixed-after-merge"] as const;
export type AttemptOutcome = (typeof ATTEMPT_OUTCOMES)[number];
export const AttemptOutcome = Type.Enum(ATTEMPT_OUTCOMES);

/** True when `severity` is at or above `threshold`. */
export function atLeast(severity: Severity, threshold: Severity): boolean {
  return SEVERITIES.indexOf(severity) >= SEVERITIES.indexOf(threshold);
}

/** A vulnerability ID trimmed and in upper case. */
export function canonicalId(id: string): string {
  return id.trim().toUpperCase();
}

export const Library = Type.Object(
  {
    /** File name with a version, for example `guava-33.4.8-jre.jar`. */
    file: Type.String(),
    sha1: Type.String(),
    /** Build files that bring the library in, relative to the checkout. */
    dependencyFiles: Type.Array(Type.String()),
  },
  { additionalProperties: false },
);
export type Library = Static<typeof Library>;

export const Fix = Type.Object(
  {
    available: Type.Boolean(),
    /** Every fix token, trimmed, deduplicated, sorted and joined with ", ". */
    text: Type.String(),
    url: Type.String(),
  },
  { additionalProperties: false },
);
export type Fix = Static<typeof Fix>;

export const Finding = Type.Object(
  {
    id: Type.String({ minLength: 1 }),
    severity: Severity,
    score: Type.Number(),
    url: Type.String(),
    description: Type.String(),
    published: Type.String(),
    libraries: Type.Array(Library),
    fix: Fix,
  },
  { additionalProperties: false },
);
export type Finding = Static<typeof Finding>;

export interface UsableScan {
  usable: true;
  sha: string;
  /** sha256 of the report file, hex. */
  reportDigest: string;
  /** Top-level entries (project trees) in the report, for the record (Alternative R). */
  trees: number;
  findings: Finding[];
}
export interface UnusableScan {
  usable: false;
  reason: string;
}
export type ScanResult = UsableScan | UnusableScan;

const RunId = Type.String({ minLength: 1, maxLength: 200 });
const Sha = Type.String({ pattern: "^[0-9a-f]{40}$" });

export const LastAttempt = Type.Object(
  {
    outcome: AttemptOutcome,
    /** The fix text the attempt was made for, as `fixTextKey` stores it. */
    fixText: Type.String({ maxLength: 2100 }),
    pr: Type.Optional(Type.Integer({ minimum: 1 })),
    run: RunId,
    /** ISO 8601 time the attempt was recorded. */
    at: Type.String({ maxLength: 40 }),
  },
  { additionalProperties: false },
);
export type LastAttempt = Static<typeof LastAttempt>;

export const IssueMarker = Type.Object(
  {
    v: Type.Literal(1),
    id: Type.String({ minLength: 1, maxLength: 200 }),
    lastAttempt: Type.Optional(LastAttempt),
  },
  { additionalProperties: false },
);
export type IssueMarker = Static<typeof IssueMarker>;

export const PrMarker = Type.Object(
  {
    v: Type.Literal(1),
    ids: Type.Array(Type.String({ minLength: 1, maxLength: 200 }), { minItems: 1, maxItems: 100 }),
    scanSha: Sha,
    run: RunId,
  },
  { additionalProperties: false },
);
export type PrMarker = Static<typeof PrMarker>;

/** `plan.json`: written by the plan stage, read by fix and publish. */
export const Plan = Type.Object(
  {
    run: Type.String(),
    mode: Mode,
    scanSha: Sha,
    fix: Type.Object({ ids: Type.Array(Type.String()), findings: Type.Array(Finding) }, { additionalProperties: false }),
    issueNumbers: Type.Record(Type.String(), Type.Integer({ minimum: 1 })),
    retryLabelSeen: Type.Array(Type.String()),
  },
  { additionalProperties: false },
);
export type Plan = Static<typeof Plan>;

export const ENDED_BY = ["finished", "cancelled", "terminated", "killed", "error"] as const;
export type EndedBy = (typeof ENDED_BY)[number];
export const ERROR_KINDS = ["config", "provider", "agent"] as const;
export type ErrorKind = (typeof ERROR_KINDS)[number];

/** `session.json`: written by plain code in the fix stage, never by the agent. */
export const Session = Type.Object(
  {
    started: Type.Boolean(),
    treeChanged: Type.Boolean(),
    endedBy: Type.Enum(ENDED_BY),
    errorKind: Type.Optional(Type.Enum(ERROR_KINDS)),
    stopReason: Type.Optional(Type.String()),
    wallMs: Type.Number({ minimum: 0 }),
    toolCalls: Type.Integer({ minimum: 0 }),
  },
  { additionalProperties: false },
);
export type Session = Static<typeof Session>;

export const FixResultEntry = Type.Object(
  {
    id: Type.String({ minLength: 1 }),
    status: Type.Enum(["fixed", "not-fixed"] as const),
    from: Type.String(),
    to: Type.String(),
    files: Type.Array(Type.String()),
    note: Type.String(),
  },
  { additionalProperties: false },
);
export type FixResultEntry = Static<typeof FixResultEntry>;

/** `result.json`: the agent's final JSON block, parsed by plain code in the fix stage. */
export const FixResult = Type.Object({ results: Type.Array(FixResultEntry) }, { additionalProperties: false });
export type FixResult = Static<typeof FixResult>;

/** The first few schema errors as one line, for records and correction prompts. */
export function schemaErrors(schema: Parameters<typeof Value.Errors>[0], value: unknown): string {
  return [...Value.Errors(schema, value)]
    .slice(0, 5)
    .map((e) => `${e.instancePath || "/"}: ${e.message}`)
    .join("; ");
}
