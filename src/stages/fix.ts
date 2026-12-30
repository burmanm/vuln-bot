/**
 * The fix stage (item 29), in the fix job: plain code applies the changes
 * Dependabot has already made (V-1) and updates the image tags it can (I-9),
 * one ACP session with the agent covers the rest, if any, then
 * plain code writes what happened. A failed session does not lose plain
 * code's edits: the patch then holds those alone.
 *
 * 1. `plan.json` must read, and the checkout's HEAD must be the scanned
 *    commit; for Mend findings, the repository must have a build the prompt
 *    knows; the agent configuration must be valid. Otherwise a `config` error is written as `session.json` and
 *    the agent is not started: the publish stage records nothing, and the
 *    IDs are tried again the next night.
 * 2. The session limit is the smaller of `vulnBot.limits.sessionMinutes`
 *    and the time left before `--deadline`.
 * 3. Into `--fix-dir`: `session.json`, `result.json` (when a result was
 *    extracted), `patch.diff`, the redacted `transcript.jsonl`, and the
 *    record. Everything here is untrusted to the publish job.
 *
 * It exits 0 whenever it wrote `session.json`, so the publish stage can
 * record the outcome, and 1 only when it could not write its files.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Value } from "typebox/value";
import { DEFAULT_LIMITS, type FixSessionResult, runFixSession } from "../agent/acp/fix-step.ts";
import { buildFixPrompt } from "../agent/prompt.ts";
import { extractResult } from "../agent/result.ts";
import { type AgentConfig, type Options, readAgentConfig } from "../config.ts";
import { type Finding, type FixResultEntry, Plan, schemaErrors, type Session } from "../core/schemas.ts";
import { detectEcosystems, ECOSYSTEM_NAMES } from "../ecosystems/index.ts";
import { appendSummary, redact, writeRecord } from "../record.ts";
import { versions } from "../versions.ts";
import { errorText, type StageContext } from "./context.ts";
import { checkRanges } from "./dependabot-updates.ts";
import { FIX_FILES } from "./fix-files.ts";
import { applyTagTarget, checkTarget } from "./image-edits.ts";
import { applyPatch, git, makePatch } from "./patch.ts";

export { FIX_FILES };

function configError(message: string): { session: Session; error: string } {
  return { session: { started: false, treeChanged: false, endedBy: "error", errorKind: "config", wallMs: 0, toolCalls: 0 }, error: message };
}

interface PlainEdits {
  entries: FixResultEntry[];
  files: string[];
  /** What is left for the agent. */
  left: Finding[];
  /** Why an image that plain code should have updated is left for the agent. */
  handedOver: Record<string, string>;
}

/** Apply Dependabot's changes (V-1), then every image target that needs no judgment (I-9). */
function plainEdits(checkout: string, plan: Plan): PlainEdits {
  const out: PlainEdits = { entries: [], files: [], left: [], handedOver: {} };
  // The plan stage tried this patch on the same commit.
  if (plan.dependabotPatch !== undefined) applyPatch(plan.dependabotPatch, checkout);
  for (const f of plan.fix.findings) {
    const update = f.dependabot?.update;
    if (update !== undefined) {
      if (plan.dependabotPatch === undefined) throw new Error(`the plan has no patch for ${f.id}`);
      out.files = [...new Set([...out.files, ...update.files])];
      out.entries.push({ id: f.id, status: "fixed", from: update.from, to: update.to, files: update.files, note: `vuln-bot applied the change of Dependabot's PR ${update.prs.join(", ")} without an agent, and checked that no vulnerable version is left in the lockfile or module file.` });
      continue;
    }
    const t = f.image?.target;
    if (f.image === undefined || t === undefined || t.edit !== "plain") {
      out.left.push(f);
      continue;
    }
    try {
      const files = applyTagTarget(checkout, f.image, t);
      out.files = [...new Set([...out.files, ...files])];
      out.entries.push({ id: f.id, status: "fixed", from: t.from, to: t.to, files, note: `vuln-bot set the tag without an agent. The scan of ${t.digest} clears ${t.clears.length} vulnerabilities; ${t.remaining} remain.` });
    } catch (e) {
      out.handedOver[f.id] = errorText(e);
      out.left.push(f);
    }
  }
  return out;
}

export async function runFixStage(o: Options, ctx: StageContext): Promise<number> {
  const { env, io } = ctx;
  const now = ctx.now ?? Date.now;
  if (o.fixDir === undefined) throw new Error("give --fix-dir");
  if (o.runsDir === undefined) throw new Error("give --runs-dir, where run records go");
  const fixDir = o.fixDir;
  const record: Record<string, unknown> = { job: "fix", startedAt: new Date(now()).toISOString(), versions: versions() };
  const write = (name: string, text: string) => writeFileSync(join(fixDir, name), text);

  let prepared: { plan: Plan; agent: AgentConfig } | { session: Session; error: string };
  try {
    mkdirSync(fixDir, { recursive: true });
    prepared = prepare(o);
  } catch (e) {
    io.stderr(`vuln-bot: cannot prepare the fix directory: ${errorText(e)}\n`);
    return 1;
  }

  let outcome: { session: Session; error?: string; run?: FixSessionResult };
  let plain: PlainEdits = { entries: [], files: [], left: [], handedOver: {} };
  let plainPatch = "";
  if (!("session" in prepared)) {
    record.ids = prepared.plan.fix.ids;
    try {
      plain = plainEdits(o.checkout, prepared.plan);
      if (plain.entries.length > 0) plainPatch = makePatch(o.checkout, prepared.plan.scanSha).patch;
    } catch (e) {
      prepared = configError(`plain code cannot make its updates: ${errorText(e)}`);
      plain = { entries: [], files: [], left: [], handedOver: {} };
    }
    record.plain = { entries: plain.entries, handedOver: plain.handedOver };
  }
  if ("session" in prepared) {
    outcome = prepared;
  } else if (plain.left.length === 0) {
    io.stderr(`vuln-bot: plain code made ${plain.entries.length} update(s); nothing is left for the agent\n`);
    outcome = { session: { started: false, agent: false, treeChanged: true, endedBy: "finished", wallMs: 0, toolCalls: 0 } };
  } else {
    const { plan, agent } = prepared;
    const ids = plain.left.map((f) => f.id);
    const ecosystems = detectEcosystems(o.checkout);
    record.ecosystems = ecosystems.map((e) => e.name);
    const prompt = buildFixPrompt(plain.left, ecosystems.map((e) => e.paragraph).join("\n\n"), o.repo ?? "this repository", plain.files);
    record.prompt = prompt;
    const sessionMs = Math.min(agent.settings.limits.sessionMinutes * 60_000, o.deadline !== undefined ? o.deadline - now() : Number.POSITIVE_INFINITY);
    record.limits = { sessionMs, idleMs: agent.settings.limits.idleMinutes * 60_000 };
    io.stderr(`vuln-bot: starting the agent for ${ids.join(", ")} (session limit ${Math.round(sessionMs / 60_000)} min)\n`);
    const run = await runFixSession({
      agent: agent.fixer,
      cwd: o.checkout,
      prompt,
      validate: (text) => {
        const r = extractResult(text);
        return "error" in r ? r.error : undefined;
      },
      limits: { ...DEFAULT_LIMITS, sessionMs: Math.max(0, sessionMs), idleMs: agent.settings.limits.idleMinutes * 60_000 },
      ...(ctx.signal ? { signal: ctx.signal } : {}),
      env,
      clientInfo: { name: "vuln-bot", version: versions().vulnBot },
    });
    outcome = { session: run.session, ...(run.error !== undefined ? { error: run.error } : {}), run };
  }

  try {
    let patch = plainPatch;
    const run = outcome.run;
    const extracted = run !== undefined ? extractResult(run.finalText) : undefined;
    if (extracted !== undefined && "error" in extracted) record.resultError = extracted.error;
    let results = extracted !== undefined && "results" in extracted ? extracted.results : undefined;
    if (results !== undefined) {
      // Plain code's own IDs are not the agent's to report, and an image update is checked, not believed.
      const findings = new Map(plain.left.map((f) => [f.id, f]));
      const mine = new Set(plain.entries.map((e) => e.id));
      results = results.filter((r) => !mine.has(r.id)).map((r) => {
        const image = findings.get(r.id)?.image;
        const wrong = r.status === "fixed" && image?.target !== undefined ? checkTarget(o.checkout, image, image.target) : undefined;
        return wrong === undefined ? r : { ...r, status: "not-fixed" as const, note: `The agent reported this as done, but ${wrong}. ${r.note}` };
      });
    }
    // Without plain edits the whole tree is the patch, whatever the agent said: the publish stage decides.
    const agentWork = plain.entries.length === 0 || (outcome.session.endedBy === "finished" && (results ?? []).some((r) => r.status === "fixed"));
    if (outcome.session.started) {
      try {
        const made = makePatch(o.checkout, (prepared as { plan: Plan }).plan.scanSha);
        if (agentWork) {
          patch = made.patch;
          plain.entries = plain.entries.map((e) => stillFixed(o.checkout, e, (prepared as { plan: Plan }).plan));
        }
        // Whether the agent changed anything, over plain code's edits.
        outcome.session.treeChanged = plain.entries.length > 0 ? made.patch !== plainPatch : made.treeChanged;
      } catch (e) {
        record.patchError = errorText(e);
      }
    }
    write(FIX_FILES.session, `${JSON.stringify(outcome.session, null, 2)}\n`);
    write(FIX_FILES.patch, patch);
    // After a session that did not finish, only plain code's entries count.
    const entries = [...plain.entries, ...(plain.entries.length === 0 || outcome.session.endedBy === "finished" ? (results ?? []) : [])];
    if (results !== undefined || plain.entries.length > 0) write(FIX_FILES.result, `${JSON.stringify({ results: entries }, null, 2)}\n`);
    if (run !== undefined) {
      write(FIX_FILES.transcript, redact(run.transcript, env).map((l) => `${l}\n`).join(""));
      record.permissions = run.permissions;
      record.agentInfo = run.agentInfo ?? null;
      record.finalText = run.finalText;
      record.stderr = run.stderr;
    }
    record.session = outcome.session;
    record.error = outcome.error ?? null;
    record.finishedAt = new Date(now()).toISOString();
    writeRecord(o.runsDir, "fix", record, env);
    // The record also travels with the fix artifact, for the publish job and for people.
    write(FIX_FILES.record, `${JSON.stringify(redact(record, env), null, 2)}\n`);
    appendSummary(
      {
        title: "vuln-bot fix",
        message: `${plain.entries.length > 0 ? `Plain code updated ${plain.entries.map((e) => e.id).join(", ")}. ` : ""}${outcome.session.agent === false ? "No agent was needed." : `The agent session ended: ${outcome.session.endedBy}${outcome.session.errorKind ? ` (${outcome.session.errorKind})` : ""}${outcome.error ? `: ${outcome.error}` : ""}. Tool calls: ${outcome.session.toolCalls}; wall time: ${Math.round(outcome.session.wallMs / 1000)} s; the tree ${outcome.session.treeChanged ? "changed" : "did not change"}.`}`,
        rows: [],
      },
      env,
    );
    io.stderr(`vuln-bot: the session ended: ${outcome.session.endedBy}${outcome.error ? ` (${outcome.error})` : ""}\n`);
    return 0;
  } catch (e) {
    io.stderr(`vuln-bot: cannot write the fix files: ${errorText(e)}\n`);
    return 1;
  }
}

/** The agent works on top of plain code's changes, and a package manager may undo one. */
function stillFixed(checkout: string, e: FixResultEntry, plan: Plan): FixResultEntry {
  const d = plan.fix.findings.find((f) => f.id === e.id)?.dependabot;
  if (d?.update === undefined || d.vulnerable === undefined) return e;
  const read = (path: string) => (existsSync(join(checkout, path)) ? readFileSync(join(checkout, path), "utf8") : undefined);
  const now = checkRanges(read, d.vulnerable);
  if (now !== undefined && now.vulnerable.length === 0) return e;
  return { ...e, status: "not-fixed", note: `vuln-bot applied Dependabot's change, but after the agent's work ${now === undefined ? "its versions cannot be read" : `${now.vulnerable.join(", ")} is back`}.` };
}

function prepare(o: Options): { plan: Plan; agent: AgentConfig } | { session: Session; error: string } {
  if (o.plan === undefined) return configError("no --plan");
  let plan: unknown;
  try {
    plan = JSON.parse(readFileSync(o.plan, "utf8"));
  } catch (e) {
    return configError(`cannot read plan.json: ${errorText(e)}`);
  }
  if (!Value.Check(Plan, plan)) return configError(`plan.json does not match its schema: ${schemaErrors(Plan, plan)}`);
  if (plan.fix.ids.length === 0) return configError("the plan has no fix work");
  let head: string;
  try {
    head = git(o.checkout, ["rev-parse", "HEAD"]).stdout.trim();
  } catch (e) {
    return configError(`cannot read the checkout's HEAD: ${errorText(e)}`);
  }
  if (head !== plan.scanSha) return configError(`the checkout is at ${head}, not the scanned commit ${plan.scanSha}`);
  if (plan.fix.findings.some((f) => f.image === undefined) && detectEcosystems(o.checkout).length === 0) return configError(`the repository has no build vuln-bot knows (${ECOSYSTEM_NAMES.join(", ")})`);
  let agent: AgentConfig;
  try {
    agent = readAgentConfig(o.agentDir);
  } catch (e) {
    return configError(`the agent configuration is invalid: ${errorText(e)}`);
  }
  return { plan, agent };
}
