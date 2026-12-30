/**
 * Data contracts (design: "Data contracts", item 6). Only the markers stored
 * on GitHub carry a version field (`v`): the files handed between jobs are
 * written and read by the same vuln-bot commit within one run.
 */
import { Type, type Static, type TSchema } from "typebox";
import { Value } from "typebox/value";

export const SEVERITIES = ["low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const Severity = Type.Enum(SEVERITIES);

export const MODES = ["dry-run", "issues", "full"] as const;
export type Mode = (typeof MODES)[number];
export const Mode = Type.Enum(MODES);

/** Where findings are tracked: GitHub issues, or code scanning alerts in the Security tab (T-1). */
export const TRACKERS = ["issues", "alerts"] as const;
export type Tracker = (typeof TRACKERS)[number];
export const Tracker = Type.Enum(TRACKERS);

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
    /** There is a fix, but only a person may make it: it is under `.github/` (S-4). `available` is then false. */
    manual: Type.Optional(Type.Boolean()),
  },
  { additionalProperties: false },
);
export type Fix = Static<typeof Fix>;

/** Findings from the image scan have IDs of this form: `IMAGE:GRAFANA:12.4.14` (I-3). */
export const IMAGE_ID_PREFIX = "IMAGE:";

export const isImageId = (id: string): boolean => canonicalId(id).startsWith(IMAGE_ID_PREFIX);

/** Where a tag is pinned: a scalar at a dotted `path` in a YAML file, or a line that is a whole image reference in a text file. */
export const TagLocation = Type.Object({ file: Type.String({ minLength: 1 }), path: Type.Optional(Type.String({ minLength: 1 })) }, { additionalProperties: false });
export type TagLocation = Static<typeof TagLocation>;

export const ChartLocation = Type.Object({ file: Type.String({ minLength: 1 }), dependency: Type.String({ minLength: 1 }) }, { additionalProperties: false });
export type ChartLocation = Static<typeof ChartLocation>;

/** The new version plain code chose for an image, by scanning it (I-4, I-7). */
export const ImageTarget = Type.Object(
  {
    from: Type.String({ minLength: 1 }),
    to: Type.String({ minLength: 1 }),
    level: Type.Enum(["patch", "minor"] as const),
    via: Type.Enum(["tag", "chart"] as const),
    /** Who edits: plain code, or the agent (always the agent for `chart`). */
    edit: Type.Enum(["plain", "agent"] as const),
    tags: Type.Array(TagLocation),
    chart: Type.Optional(Type.Object({ file: Type.String(), dependency: Type.String(), from: Type.String(), to: Type.String() }, { additionalProperties: false })),
    /** The digest that was scanned. */
    digest: Type.String(),
    /** IDs at or above the threshold that the new version no longer has, and those it still has. */
    clears: Type.Array(Type.String()),
    remaining: Type.Integer({ minimum: 0 }),
  },
  { additionalProperties: false },
);
export type ImageTarget = Static<typeof ImageTarget>;

export const ImageVulnerability = Type.Object(
  { id: Type.String({ minLength: 1 }), severity: Severity, score: Type.Number(), package: Type.String(), version: Type.String(), fixed: Type.String() },
  { additionalProperties: false },
);
export type ImageVulnerability = Static<typeof ImageVulnerability>;

/** One shipped image version, for a finding from the image scan (I-3). */
export const ImageInfo = Type.Object(
  {
    /** The reference as the repository lists it. */
    ref: Type.String({ minLength: 1 }),
    repository: Type.String({ minLength: 1 }),
    tag: Type.String({ minLength: 1 }),
    digest: Type.String(),
    component: Type.Optional(Type.String()),
    /** At or above the threshold, worst first. */
    vulnerabilities: Type.Array(ImageVulnerability),
    target: Type.Optional(ImageTarget),
    /** Why there is no target. */
    noTarget: Type.Optional(Type.String()),
  },
  { additionalProperties: false },
);
export type ImageInfo = Static<typeof ImageInfo>;

/** A command of the repository that must pass on a change (W-1). Operator configuration only. */
export const CheckConfig = Type.Object(
  {
    name: Type.String({ minLength: 1, maxLength: 60, pattern: "^[^\\r\\n`]+$" }),
    /** Run with bash. It must install what it needs: the installed packages may be another commit's. */
    run: Type.String({ minLength: 1 }),
    /** Where it runs; the root by default. */
    directory: Type.Optional(Type.String({ minLength: 1 })),
    /** The files and directories that make it run when they change; its directory by default. */
    paths: Type.Optional(Type.Array(Type.String({ minLength: 1 }), { minItems: 1 })),
    /** Default 10. */
    minutes: Type.Optional(Type.Number({ exclusiveMinimum: 0, maximum: 60 })),
  },
  { additionalProperties: false },
);
export type CheckConfig = Static<typeof CheckConfig>;

/** One Dependabot alert as a check: the package's versions in this range are vulnerable in this manifest. */
export const VulnerableRange = Type.Object({ package: Type.String({ minLength: 1 }), manifest: Type.String({ minLength: 1 }), range: Type.String({ minLength: 1 }) }, { additionalProperties: false });
export type VulnerableRange = Static<typeof VulnerableRange>;

/** Dependabot's own change for an ID, checked on the scanned commit (V-1, V-2). */
export const DependabotUpdate = Type.Object(
  {
    prs: Type.Array(Type.Integer({ minimum: 1 }), { minItems: 1 }),
    /** The vulnerable versions before, and every version of the packages after. */
    from: Type.String(),
    to: Type.String({ minLength: 1 }),
    files: Type.Array(Type.String()),
  },
  { additionalProperties: false },
);
export type DependabotUpdate = Static<typeof DependabotUpdate>;

/**
 * Dependabot's part of a finding (S-3): `alerts` are the alerts' URLs, and
 * `alone` is true when Mend does not report the ID.
 */
export const DependabotInfo = Type.Object(
  {
    alerts: Type.Array(Type.String()),
    alone: Type.Boolean(),
    /** What must be gone for the ID to be fixed. Missing when the alerts do not say, or Mend names a library they do not. */
    vulnerable: Type.Optional(Type.Array(VulnerableRange)),
    /** Set when plain code makes the change from Dependabot's PRs. */
    update: Type.Optional(DependabotUpdate),
    /** Why Dependabot could not make the change, in its own words (V-4). */
    error: Type.Optional(Type.String()),
  },
  { additionalProperties: false },
);
export type DependabotInfo = Static<typeof DependabotInfo>;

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
    /** Set when the finding is a shipped image version rather than a Mend vulnerability. */
    image: Type.Optional(ImageInfo),
    /** Set when Dependabot reports the ID. */
    dependabot: Type.Optional(DependabotInfo),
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

// ---- the repository's image configuration (`vulnBot.images`, I-8) ------------------------------

export const UPDATE_WAYS = ["tag", "chart", "none"] as const;
export type UpdateWay = (typeof UPDATE_WAYS)[number];

export const ImageComponent = Type.Object(
  {
    images: Type.Array(Type.String({ minLength: 1 }), { minItems: 1 }),
    tags: Type.Optional(Type.Array(TagLocation, { minItems: 1 })),
    chart: Type.Optional(ChartLocation),
    patch: Type.Enum(UPDATE_WAYS),
    minor: Type.Enum(UPDATE_WAYS),
    edit: Type.Optional(Type.Enum(["plain", "agent"] as const)),
    tagPattern: Type.Optional(Type.String({ minLength: 1 })),
    note: Type.Optional(Type.String()),
  },
  { additionalProperties: false },
);
export type ImageComponent = Static<typeof ImageComponent>;

export const ImagesConfig = Type.Object(
  { severity: Type.Optional(Severity), skip: Type.Optional(Type.Array(Type.String({ minLength: 1 }))), components: Type.Optional(Type.Record(Type.String(), ImageComponent)) },
  { additionalProperties: false },
);
export type ImagesConfig = Static<typeof ImagesConfig>;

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

/** An attempt as `attempts.json` keeps it (T-6): with alerts there is no issue comment for the reason. */
export const Attempt = Type.Object({ ...LastAttempt.properties, note: Type.Optional(Type.String()) }, { additionalProperties: false });
export type Attempt = Static<typeof Attempt>;

/** `attempts.json` on the branch `vuln-bot-state`: the last attempt per ID (T-6). */
export const AttemptsFile = Type.Object({ v: Type.Literal(1), attempts: Type.Record(Type.String(), Attempt) }, { additionalProperties: false });
export type AttemptsFile = Static<typeof AttemptsFile>;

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

/** One failed CI job of a bot PR, with the part of its log that shows why (C-2). */
export const CiFailure = Type.Object(
  { workflow: Type.String(), job: Type.String(), step: Type.Optional(Type.String()), log: Type.String() },
  { additionalProperties: false },
);
export type CiFailure = Static<typeof CiFailure>;

/** Set when the run corrects a bot PR whose CI failed (C-3): `scanSha` is then the PR's head. */
export const CiWork = Type.Object(
  {
    pr: Type.Integer({ minimum: 1 }),
    /** The scanned commit the PR was made on. */
    baseSha: Sha,
    /** What was reported when the PR was opened. */
    results: Type.Array(FixResultEntry),
    failures: Type.Array(CiFailure, { minItems: 1 }),
  },
  { additionalProperties: false },
);
export type CiWork = Static<typeof CiWork>;

/** `plan.json`: written by the plan stage, read by fix and publish. */
export const Plan = Type.Object(
  {
    run: Type.String(),
    mode: Mode,
    scanSha: Sha,
    tracker: Tracker,
    fix: Type.Object({ ids: Type.Array(Type.String()), findings: Type.Array(Finding) }, { additionalProperties: false }),
    /** The Dependabot updates of the fix work as one patch, for the fix stage to apply (V-1). */
    dependabotPatch: Type.Optional(Type.String()),
    issueNumbers: Type.Record(Type.String(), Type.Integer({ minimum: 1 })),
    /** Code scanning alert per ID, with the `alerts` tracker. */
    alertNumbers: Type.Optional(Type.Record(Type.String(), Type.Integer({ minimum: 1 }))),
    retryLabelSeen: Type.Array(Type.String()),
    ci: Type.Optional(CiWork),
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
    /** false: plain code did all the work and no agent was needed (I-14). */
    agent: Type.Optional(Type.Boolean()),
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

/** `result.json`: the agent's final JSON block, parsed by plain code in the fix stage. */
export const FixResult = Type.Object({ results: Type.Array(FixResultEntry) }, { additionalProperties: false });
export type FixResult = Static<typeof FixResult>;

/** The first few schema errors as one line, for records and correction prompts. */
export function schemaErrors(schema: TSchema, value: unknown): string {
  return [...Value.Errors(schema, value)]
    .slice(0, 5)
    .map((e) => `${e.instancePath || "/"}: ${e.message}`)
    .join("; ");
}
