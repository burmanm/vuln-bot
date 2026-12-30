/**
 * Configuration (item 19): the command-line options of a stage, and the
 * agent directories.
 *
 * The action's own `agent/` directory is the default. A repository agent
 * directory given with `--agent-dir` is merged over it: `settings.json`
 * keys under `vulnBot` key by key (and `vulnBot.limits` key by key), and
 * `acp.json` agents by name. In `acp.json`, `${ACTION_ROOT}` in `command`
 * and `args` becomes the vuln-bot install root, and a `command` of `node`
 * becomes this Node. An invalid value is a usage error (exit code 2).
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { Value } from "typebox/value";
import type { CiConfig } from "./core/ci.ts";
import { BRANCH_PREFIX } from "./core/markers.ts";
import { BOT_LABEL } from "./core/planner.ts";
import { canonicalId, CheckConfig, ImagesConfig, type Mode, MODES, schemaErrors, SEVERITIES, type Severity, type Tracker, TRACKERS } from "./core/schemas.ts";

/** The vuln-bot install root (the directory holding package.json and node_modules). */
export const ACTION_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
/** The default agent directory, shipped with the action (item 37). */
export const DEFAULT_AGENT_DIR = join(ACTION_ROOT, "agent");

export const STAGES = ["plan", "fix", "publish"] as const;
export type Stage = (typeof STAGES)[number];

export class UsageError extends Error {
  override name = "UsageError";
}

/** The option table: every option a stage takes, all strings. */
export const OPTIONS = {
  mode: { type: "string" },
  severity: { type: "string" },
  ids: { type: "string" },
  retry: { type: "string" },
  pr: { type: "string" },
  repo: { type: "string" },
  "on-default-branch": { type: "string" },
  sha: { type: "string" },
  "run-url": { type: "string" },
  deadline: { type: "string" },
  checkout: { type: "string" },
  report: { type: "string" },
  images: { type: "string" },
  plan: { type: "string" },
  "fix-dir": { type: "string" },
  "runs-dir": { type: "string" },
  "agent-dir": { type: "string" },
} as const;
export type OptionName = keyof typeof OPTIONS;

/** Options the launcher makes absolute against its working directory. */
export const PATH_OPTIONS = ["checkout", "report", "images", "plan", "fix-dir", "runs-dir", "agent-dir"] as const satisfies readonly OptionName[];

export const OPTIONS_USAGE = `Options (empty values count as unset):
  --mode dry-run|issues|full      default dry-run
  --severity low|medium|high|critical
                                  lowest severity that gets an issue; default high
  --ids ID[,ID…]                  limit the run to these vulnerability IDs
  --retry true|false              try the --ids again whatever their last attempt was (plan, alerts tracker)
  --pr NUMBER|vuln-bot/BRANCH     work on the failed CI of this bot PR instead of a scan (plan, publish)
  --repo owner/name               the repository (default GITHUB_REPOSITORY)
  --on-default-branch true|false  false forces dry-run (plan)
  --sha SHA                       the scanned commit
  --run-url URL                   the run, linked from comments
  --deadline EPOCH_SECONDS        the fix job's deadline (fix)
  --checkout DIR                  the checkout (default the working directory)
  --report FILE                   mend-results.json (plan)
  --images FILE                   the images the repository ships, one reference per line (plan)
  --plan FILE                     plan.json (written by plan, read by fix and publish)
  --fix-dir DIR                   the fix stage's files (fix, publish)
  --runs-dir DIR                  where run records go
  --agent-dir DIR                 the repository's agent directory, merged over the default

The GitHub token is read from VULN_BOT_TOKEN, never from an argument.`;

export interface Options {
  mode: Mode;
  severity: Severity;
  ids?: string[];
  /** Ignore the last attempt of `ids` (T-8). */
  retry: boolean;
  /** The bot PR whose failed CI this run is about, by number or branch (C-3). */
  pr?: number | string;
  repo?: string;
  onDefaultBranch: boolean;
  sha?: string;
  runUrl?: string;
  /** Epoch milliseconds. */
  deadline?: number;
  checkout: string;
  report?: string;
  images?: string;
  plan?: string;
  fixDir?: string;
  runsDir?: string;
  agentDir?: string;
}

/** The raw option values, empty ones dropped. Throws UsageError. */
export function parseRawOptions(argv: readonly string[]): Partial<Record<OptionName, string>> {
  let values: Record<string, unknown>;
  try {
    ({ values } = parseArgs({ args: [...argv], options: OPTIONS, strict: true, allowPositionals: false }));
  } catch (e) {
    throw new UsageError(e instanceof Error ? e.message : String(e));
  }
  const out: Partial<Record<OptionName, string>> = {};
  for (const [k, v] of Object.entries(values)) if (typeof v === "string" && v.trim() !== "") out[k as OptionName] = v.trim();
  return out;
}

/** A stage's options, validated. Throws UsageError. */
export function parseOptions(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Options {
  const raw = parseRawOptions(argv);
  const mode = (raw.mode ?? "dry-run") as Mode;
  if (!MODES.includes(mode)) throw new UsageError(`--mode must be one of ${MODES.join(", ")}: ${raw.mode}`);
  const severity = (raw.severity ?? "high").toLowerCase() as Severity;
  if (!SEVERITIES.includes(severity)) throw new UsageError(`--severity must be one of ${SEVERITIES.join(", ")}: ${raw.severity}`);
  const opts: Options = { mode, severity, retry: false, onDefaultBranch: true, checkout: raw.checkout ?? process.cwd() };
  if (raw.ids !== undefined) {
    const ids = raw.ids
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter((s) => s !== "");
    for (const id of ids) if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/.test(id)) throw new UsageError(`--ids: invalid ID ${JSON.stringify(id)}`);
    if (ids.length > 0) opts.ids = [...new Set(ids.map(canonicalId))];
  }
  if (raw.retry !== undefined) {
    if (!["true", "false"].includes(raw.retry)) throw new UsageError(`--retry must be true or false: ${raw.retry}`);
    opts.retry = raw.retry === "true";
    if (opts.retry && opts.ids === undefined && raw.pr === undefined) throw new UsageError("--retry needs --ids, the IDs to try again");
  }
  if (raw.pr !== undefined) {
    if (/^[1-9]\d{0,9}$/.test(raw.pr)) opts.pr = Number(raw.pr);
    else if (new RegExp(`^${BRANCH_PREFIX}[A-Za-z0-9._-]{1,200}$`).test(raw.pr)) opts.pr = raw.pr;
    else throw new UsageError(`--pr must be a PR number or a ${BRANCH_PREFIX} branch: ${JSON.stringify(raw.pr)}`);
  }
  const repo = raw.repo ?? env.GITHUB_REPOSITORY;
  if (repo !== undefined && repo !== "") {
    if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(repo)) throw new UsageError(`--repo must be owner/name: ${repo}`);
    opts.repo = repo;
  }
  if (raw["on-default-branch"] !== undefined) {
    if (!["true", "false"].includes(raw["on-default-branch"])) throw new UsageError(`--on-default-branch must be true or false: ${raw["on-default-branch"]}`);
    opts.onDefaultBranch = raw["on-default-branch"] === "true";
  }
  if (raw.sha !== undefined) {
    if (!/^[0-9a-f]{40}$/.test(raw.sha)) throw new UsageError(`--sha must be a 40-character hex commit: ${raw.sha}`);
    opts.sha = raw.sha;
  }
  if (raw["run-url"] !== undefined) {
    if (!/^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9._/-]+$/.test(raw["run-url"])) throw new UsageError(`--run-url must be an https URL: ${raw["run-url"]}`);
    opts.runUrl = raw["run-url"];
  }
  if (raw.deadline !== undefined) {
    if (!/^\d{9,11}$/.test(raw.deadline)) throw new UsageError(`--deadline must be epoch seconds: ${raw.deadline}`);
    opts.deadline = Number(raw.deadline) * 1000;
  }
  if (raw.report !== undefined) opts.report = raw.report;
  if (raw.images !== undefined) opts.images = raw.images;
  if (raw.plan !== undefined) opts.plan = raw.plan;
  if (raw["fix-dir"] !== undefined) opts.fixDir = raw["fix-dir"];
  if (raw["runs-dir"] !== undefined) opts.runsDir = raw["runs-dir"];
  if (raw["agent-dir"] !== undefined) opts.agentDir = raw["agent-dir"];
  return opts;
}

// ---- agent directories ---------------------------------------------------------------------------

/** How to start one ACP agent. Operator configuration only. */
export interface AcpAgentConfig {
  command: string;
  args?: string[];
  /** Merged over the inherited environment. */
  env?: Record<string, string>;
  /** Selected with `session/set_model` when set. */
  model?: string;
}

export interface Settings {
  fixer: string;
  commitPrefix: string;
  reviewers: string[];
  /** Labels for the issues vuln-bot opens, next to its own (S-2). */
  issueLabels: string[];
  /** Issues, or code scanning alerts (T-1). */
  tracker: Tracker;
  /** Read the repository's open Dependabot alerts next to the Mend report (S-3). */
  dependabot: boolean;
  limits: { sessionMinutes: number; idleMinutes: number };
  /** Commands that must pass on a change before it becomes a PR (W-1). */
  checks: CheckConfig[];
  /** CI jobs whose failure on a bot PR goes back to the agent, by workflow name (C-1). */
  ci?: CiConfig;
  /** The images the repository ships and how each is updated (I-8). */
  images?: ImagesConfig;
}

export interface AgentConfig {
  settings: Settings;
  agents: Record<string, AcpAgentConfig>;
  /** The agent the fix stage starts (`settings.fixer`). */
  fixer: AcpAgentConfig;
}

export const DEFAULT_SETTINGS: Settings = { fixer: "bob", commitPrefix: "chore(deps):", reviewers: [], issueLabels: [], tracker: "issues", dependabot: false, checks: [], limits: { sessionMinutes: 45, idleMinutes: 20 } };

const AGENT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

function readJson(file: string): unknown {
  if (!existsSync(file)) return undefined;
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch (e) {
    throw new UsageError(`cannot read ${file}: ${e instanceof Error ? e.message : String(e)}`);
  }
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function vulnBotSettings(dir: string): Record<string, unknown> {
  const file = join(dir, "settings.json");
  const data = readJson(file);
  if (data === undefined) return {};
  if (!isObject(data)) throw new UsageError(`${file} is not a JSON object`);
  const v = data.vulnBot;
  if (v === undefined) return {};
  if (!isObject(v)) throw new UsageError(`${file}: vulnBot is not an object`);
  return v;
}

function acpAgents(dir: string, root: string): Record<string, AcpAgentConfig> {
  const file = join(dir, "acp.json");
  const data = readJson(file);
  if (data === undefined) return {};
  if (!isObject(data) || (data.agents !== undefined && !isObject(data.agents))) throw new UsageError(`${file} must be {"agents": {<name>: {...}}}`);
  const out: Record<string, AcpAgentConfig> = {};
  const strings = (v: unknown) => Array.isArray(v) && v.every((x) => typeof x === "string");
  const place = (s: string) => s.replaceAll("${ACTION_ROOT}", root);
  for (const [name, raw] of Object.entries((data.agents ?? {}) as Record<string, unknown>)) {
    const a = raw as Record<string, unknown>;
    const env = a?.env;
    if (
      !AGENT_NAME.test(name) ||
      !isObject(a) ||
      typeof a.command !== "string" ||
      a.command === "" ||
      (a.args !== undefined && !strings(a.args)) ||
      (env !== undefined && (!isObject(env) || !Object.values(env).every((v) => typeof v === "string"))) ||
      (a.model !== undefined && typeof a.model !== "string")
    ) {
      throw new UsageError(`${file}: agent "${name}" needs a name of letters, digits, ".", "_", "-", a "command" string, and optional "args" (strings), "env" (string values), "model" (string)`);
    }
    const command = place(a.command);
    out[name] = {
      command: command === "node" ? process.execPath : command,
      ...(a.args !== undefined ? { args: (a.args as string[]).map(place) } : {}),
      ...(env !== undefined ? { env: env as Record<string, string> } : {}),
      ...(typeof a.model === "string" ? { model: a.model } : {}),
    };
  }
  return out;
}

/** A path inside the checkout, never under `.github/` (which no patch may touch) or `.git`. */
const safePath = (p: string): boolean => !p.startsWith("/") && !p.includes("\\") && !p.split("/").some((part) => part === "" || part === "." || part === ".." || part === ".git") && !/^\.github(\/|$)/i.test(p);

function validImages(v: unknown): ImagesConfig {
  if (!Value.Check(ImagesConfig, v)) throw new UsageError(`vulnBot.images is not valid: ${schemaErrors(ImagesConfig, v)}`);
  const owner = new Map<string, string>();
  for (const [name, c] of Object.entries(v.components ?? {})) {
    const bad = (why: string) => new UsageError(`vulnBot.images.components.${name}: ${why}`);
    const ways = [c.patch, c.minor];
    if (ways.includes("tag") && c.tags === undefined) throw bad(`"tag" needs "tags", the places where the tag is pinned`);
    if (ways.includes("chart") && c.chart === undefined) throw bad(`"chart" needs "chart", the dependency in Chart.yaml`);
    for (const file of [...(c.tags ?? []).map((t) => t.file), ...(c.chart !== undefined ? [c.chart.file] : [])]) if (!safePath(file)) throw bad(`${JSON.stringify(file)} is not a path inside the repository that a patch may change`);
    if (c.tagPattern !== undefined) {
      let groups: string;
      try {
        groups = new RegExp(c.tagPattern).source;
      } catch (e) {
        throw bad(`tagPattern is not a regular expression: ${e instanceof Error ? e.message : String(e)}`);
      }
      if (!groups.includes("(?<major>") || !groups.includes("(?<minor>")) throw bad("tagPattern needs the named groups major and minor");
    }
    for (const image of c.images) {
      if (owner.has(image)) throw bad(`${image} is already in the component ${owner.get(image)}`);
      owner.set(image, name);
    }
  }
  return v;
}

function validChecks(v: unknown): CheckConfig[] {
  if (!Array.isArray(v) || v.length > 20) throw new UsageError("vulnBot.checks must be a list of at most 20 checks");
  const names = new Set<string>();
  for (const c of v) {
    if (!Value.Check(CheckConfig, c)) throw new UsageError(`vulnBot.checks is not valid: ${schemaErrors(CheckConfig, c)}`);
    if (names.has(c.name)) throw new UsageError(`vulnBot.checks: ${JSON.stringify(c.name)} is listed twice`);
    names.add(c.name);
    for (const p of [...(c.directory !== undefined && c.directory !== "." ? [c.directory] : []), ...(c.paths ?? [])]) if (!safePath(p)) throw new UsageError(`vulnBot.checks: ${JSON.stringify(p)} is not a path inside the repository that a patch may change`);
  }
  return v as CheckConfig[];
}

function validCi(v: unknown): CiConfig {
  const line = (s: unknown): boolean => typeof s === "string" && s.trim() !== "" && s.length <= 200 && !/[\r\n]/.test(s);
  if (!isObject(v) || !Object.entries(v).every(([w, jobs]) => line(w) && Array.isArray(jobs) && jobs.length > 0 && jobs.length <= 50 && jobs.every(line))) throw new UsageError('vulnBot.ci must be {"<workflow name>": ["<job name>", ...]}');
  return v as CiConfig;
}

function validSettings(v: Record<string, unknown>): Settings {
  const s: Settings = { ...DEFAULT_SETTINGS, limits: { ...DEFAULT_SETTINGS.limits } };
  if (v.fixer !== undefined) {
    if (typeof v.fixer !== "string" || !AGENT_NAME.test(v.fixer)) throw new UsageError(`vulnBot.fixer must be an agent name: ${JSON.stringify(v.fixer)}`);
    s.fixer = v.fixer;
  }
  if (v.commitPrefix !== undefined) {
    if (typeof v.commitPrefix !== "string" || /[\r\n]/.test(v.commitPrefix) || v.commitPrefix.length > 50) throw new UsageError("vulnBot.commitPrefix must be one short line");
    s.commitPrefix = v.commitPrefix;
  }
  if (v.reviewers !== undefined) {
    if (!Array.isArray(v.reviewers) || !v.reviewers.every((r) => typeof r === "string" && /^[A-Za-z0-9-]{1,39}$/.test(r))) throw new UsageError("vulnBot.reviewers must be a list of GitHub logins");
    s.reviewers = v.reviewers as string[];
  }
  if (v.issueLabels !== undefined) {
    // GitHub's limit is 50 characters. vuln-bot's own labels steer it, so a setting must not put them on every issue.
    const valid = (l: unknown): l is string => typeof l === "string" && l.trim() === l && l !== "" && l.length <= 50 && !/[\r\n,]/.test(l) && !l.toLowerCase().startsWith(BOT_LABEL);
    if (!Array.isArray(v.issueLabels) || v.issueLabels.length > 10 || !v.issueLabels.every(valid)) throw new UsageError(`vulnBot.issueLabels must be a list of at most 10 label names, none starting with ${BOT_LABEL}`);
    s.issueLabels = [...new Set(v.issueLabels)];
  }
  if (v.tracker !== undefined) {
    if (!TRACKERS.includes(v.tracker as Tracker)) throw new UsageError(`vulnBot.tracker must be one of ${TRACKERS.join(", ")}`);
    s.tracker = v.tracker as Tracker;
  }
  if (v.dependabot !== undefined) {
    if (typeof v.dependabot !== "boolean") throw new UsageError("vulnBot.dependabot must be true or false");
    s.dependabot = v.dependabot;
  }
  if (v.checks !== undefined) s.checks = validChecks(v.checks);
  if (v.ci !== undefined) s.ci = validCi(v.ci);
  if (v.images !== undefined) s.images = validImages(v.images);
  const limits = v.limits;
  if (limits !== undefined) {
    if (!isObject(limits)) throw new UsageError("vulnBot.limits must be an object");
    for (const k of ["sessionMinutes", "idleMinutes"] as const) {
      const n = limits[k];
      if (n === undefined) continue;
      if (typeof n !== "number" || !(n > 0) || n > 24 * 60) throw new UsageError(`vulnBot.limits.${k} must be a positive number of minutes`);
      s.limits[k] = n;
    }
  }
  return s;
}

/** The action's agent directory with the repository's merged over it. Throws UsageError. */
export function readAgentConfig(repoAgentDir?: string, o: { defaultDir?: string; root?: string } = {}): AgentConfig {
  const root = o.root ?? ACTION_ROOT;
  const dirs = [o.defaultDir ?? DEFAULT_AGENT_DIR, ...(repoAgentDir !== undefined ? [repoAgentDir] : [])];
  if (repoAgentDir !== undefined && !existsSync(repoAgentDir)) throw new UsageError(`--agent-dir ${repoAgentDir} does not exist`);
  let merged: Record<string, unknown> = {};
  let agents: Record<string, AcpAgentConfig> = {};
  for (const dir of dirs) {
    const v = vulnBotSettings(dir);
    const limits = isObject(merged.limits) && isObject(v.limits) ? { ...merged.limits, ...v.limits } : (v.limits ?? merged.limits);
    merged = { ...merged, ...v, ...(limits !== undefined ? { limits } : {}) };
    agents = { ...agents, ...acpAgents(dir, root) };
  }
  const settings = validSettings(merged);
  const fixer = Object.hasOwn(agents, settings.fixer) ? agents[settings.fixer] : undefined;
  if (fixer === undefined) {
    const known = Object.keys(agents);
    throw new UsageError(`vulnBot.fixer "${settings.fixer}" is not an agent in acp.json${known.length ? ` (configured: ${known.join(", ")})` : "; none is configured"}`);
  }
  return { settings, agents, fixer };
}
