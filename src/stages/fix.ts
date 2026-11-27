/**
 * The fix stage (item 29), in the fix job: one ACP session with the agent
 * over every fix-work ID, then plain code writes what happened.
 *
 * 1. `plan.json` must read, and the checkout's HEAD must be the scanned
 *    commit; the repository must be Gradle; the agent configuration must
 *    be valid. Otherwise a `config` error is written as `session.json` and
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
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Value } from "typebox/value";
import { DEFAULT_LIMITS, type FixSessionResult, runFixSession } from "../agent/acp/fix-step.ts";
import { buildFixPrompt } from "../agent/prompt.ts";
import { extractResult } from "../agent/result.ts";
import { type AgentConfig, type Options, readAgentConfig } from "../config.ts";
import { Plan, schemaErrors, type Session } from "../core/schemas.ts";
import { gradleParagraph, isGradle } from "../ecosystems/gradle.ts";
import { appendSummary, redact, writeRecord } from "../record.ts";
import { versions } from "../versions.ts";
import { errorText, type StageContext } from "./context.ts";
import { git, makePatch } from "./patch.ts";

export const FIX_FILES = { session: "session.json", result: "result.json", patch: "patch.diff", transcript: "transcript.jsonl" } as const;

function configError(message: string): { session: Session; error: string } {
  return { session: { started: false, treeChanged: false, endedBy: "error", errorKind: "config", wallMs: 0, toolCalls: 0 }, error: message };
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
  let prompt: string | undefined;
  if ("session" in prepared) {
    outcome = prepared;
  } else {
    const { plan, agent } = prepared;
    record.ids = plan.fix.ids;
    prompt = buildFixPrompt(plan.fix.findings, gradleParagraph, o.repo ?? "this repository");
    record.prompt = prompt;
    const sessionMs = Math.min(agent.settings.limits.sessionMinutes * 60_000, o.deadline !== undefined ? o.deadline - now() : Number.POSITIVE_INFINITY);
    record.limits = { sessionMs, idleMs: agent.settings.limits.idleMinutes * 60_000 };
    io.stderr(`vuln-bot: starting the agent for ${plan.fix.ids.join(", ")} (session limit ${Math.round(sessionMs / 60_000)} min)\n`);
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
    let patch = "";
    if (outcome.session.started) {
      try {
        const made = makePatch(o.checkout, (prepared as { plan: Plan }).plan.scanSha);
        patch = made.patch;
        outcome.session.treeChanged = made.treeChanged;
      } catch (e) {
        record.patchError = errorText(e);
      }
    }
    write(FIX_FILES.session, `${JSON.stringify(outcome.session, null, 2)}\n`);
    write(FIX_FILES.patch, patch);
    const run = outcome.run;
    if (run !== undefined) {
      write(FIX_FILES.transcript, redact(run.transcript, env).map((l) => `${l}\n`).join(""));
      const result = extractResult(run.finalText);
      if ("error" in result) record.resultError = result.error;
      else write(FIX_FILES.result, `${JSON.stringify(result, null, 2)}\n`);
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
    write("record.json", `${JSON.stringify(redact(record, env), null, 2)}\n`);
    appendSummary(
      {
        title: "vuln-bot fix",
        message: `The agent session ended: ${outcome.session.endedBy}${outcome.session.errorKind ? ` (${outcome.session.errorKind})` : ""}${outcome.error ? `: ${outcome.error}` : ""}. Tool calls: ${outcome.session.toolCalls}; wall time: ${Math.round(outcome.session.wallMs / 1000)} s; the tree ${outcome.session.treeChanged ? "changed" : "did not change"}.`,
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
  if (!isGradle(o.checkout)) return configError("the repository is not a Gradle build (no settings.gradle, settings.gradle.kts, build.gradle or build.gradle.kts at its root); v1 supports Gradle only");
  let agent: AgentConfig;
  try {
    agent = readAgentConfig(o.agentDir);
  } catch (e) {
    return configError(`the agent configuration is invalid: ${errorText(e)}`);
  }
  return { plan, agent };
}
