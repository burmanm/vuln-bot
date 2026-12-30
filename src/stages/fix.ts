/**
 * The fix stage (item 29), in the fix job: plain code applies the changes
 * Dependabot has already made (V-1) and updates the image tags it can (I-9),
 * one ACP session with the agent covers the rest, if any, then
 * plain code writes what happened. A failed session does not lose plain
 * code's edits: the patch then holds those alone. The repository's checks run
 * on each part of the change, and on the agent's work inside its session, so
 * that it can still correct it (W-1, W-2).
 *
 * With `plan.ci` the run corrects a bot PR whose CI failed (C-3): the
 * checkout is the PR's head, plain code has nothing to do, and the checks
 * cover the whole PR, against the commit it was made on.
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
import { buildCiPrompt, buildFixPrompt, checkFailurePrompt } from "../agent/prompt.ts";
import { extractResult } from "../agent/result.ts";
import { type AgentConfig, type Options, readAgentConfig } from "../config.ts";
import { type Finding, type FixResultEntry, Plan, schemaErrors, type Session } from "../core/schemas.ts";
import { detectEcosystems, ECOSYSTEM_NAMES } from "../ecosystems/index.ts";
import { appendSummary, redact, writeRecord } from "../record.ts";
import { versions } from "../versions.ts";
import { type CheckFailure, Checker, failedChecks, lastLines } from "./checks.ts";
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

/** How often the agent may go back to work after a failed check (W-2). */
const CHECK_ROUNDS = 1;

/** Apply Dependabot's changes (V-1), then every image target that needs no judgment (I-9). Each group is kept only when the checks pass. */
async function plainEdits(checkout: string, plan: Plan, checker: Checker, signal?: AbortSignal): Promise<PlainEdits> {
  const out: PlainEdits = { entries: [], files: [], left: [], handedOver: {} };
  const verify = (from: string, phase: string) => checker.verify(from, { phase, tidy: false, ...(signal ? { signal } : {}) });

  const taken = plan.fix.findings.filter((f) => f.dependabot?.update !== undefined);
  let update: string | undefined;
  if (taken.length > 0) {
    if (plan.dependabotPatch === undefined) throw new Error(`the plan has no patch for ${taken[0]!.id}`);
    // The plan stage tried this patch on the same commit.
    applyPatch(plan.dependabotPatch, checkout);
    const failures = await verify(plan.scanSha, "Dependabot's changes");
    if (failures.length > 0) {
      checker.restore(plan.scanSha);
      update = `Dependabot's change was applied, but then this failed: ${failedChecks(failures)}. The end of the output:\n\n${lastLines(failures, 2000)}`;
    }
  }

  const before = checker.snapshot();
  const images: FixResultEntry[] = [];
  for (const f of plan.fix.findings) {
    const d = f.dependabot;
    if (d?.update !== undefined) {
      const { update: made, ...rest } = d;
      if (update !== undefined) {
        // W-5: the agent looks for another way.
        out.handedOver[f.id] = update;
        out.left.push({ ...f, dependabot: { ...rest, error: update } });
        continue;
      }
      out.files = [...new Set([...out.files, ...made.files])];
      out.entries.push({ id: f.id, status: "fixed", from: made.from, to: made.to, files: made.files, note: `vuln-bot applied the change of Dependabot's PR ${made.prs.join(", ")} without an agent, and checked that no vulnerable version is left in the lockfile or module file.` });
      continue;
    }
    const t = f.image?.target;
    if (f.image === undefined || t === undefined || t.edit !== "plain") {
      out.left.push(f);
      continue;
    }
    try {
      const files = applyTagTarget(checkout, f.image, t);
      images.push({ id: f.id, status: "fixed", from: t.from, to: t.to, files, note: `vuln-bot set the tag without an agent. The scan of ${t.digest} clears ${t.clears.length} vulnerabilities; ${t.remaining} remain.` });
    } catch (e) {
      out.handedOver[f.id] = errorText(e);
      out.left.push(f);
    }
  }
  if (images.length > 0) {
    const failures = await verify(before, "image tags");
    if (failures.length > 0) {
      checker.restore(before);
      // vuln-bot chose these versions, so there is nothing for the agent to decide.
      out.entries.push(...images.map((e) => ({ ...e, ...failedNote(failures) })));
    } else {
      out.files = [...new Set([...out.files, ...images.flatMap((e) => e.files)])];
      out.entries.push(...images);
    }
  }
  return out;
}

/** The result of an ID whose change was dropped because of the checks. */
function failedNote(failures: readonly CheckFailure[]): { status: "not-fixed"; note: string } {
  return { status: "not-fixed", note: `The change was dropped, because these checks fail with it: ${failedChecks(failures)}. ${lastLines(failures)}`.trim() };
}

/** The agent's fixed IDs that still resolve a vulnerable version, where the alert says which versions those are (W-3). */
function stillVulnerable(checkout: string, results: readonly FixResultEntry[], findings: readonly Finding[]): CheckFailure[] {
  const byId = new Map(findings.map((f) => [f.id, f]));
  return results.flatMap((r) => {
    const ranges = byId.get(r.id)?.dependabot?.vulnerable;
    const now = r.status === "fixed" && ranges !== undefined ? checkRanges(reader(checkout), ranges) : undefined;
    return now === undefined || now.vulnerable.length === 0 ? [] : [{ name: `The vulnerable version of ${r.id} is gone`, why: "still there", output: `${[...new Set(ranges!.map((x) => `${x.package} in ${x.manifest}`))].join(", ")} still resolves ${now.vulnerable.join(", ")}.` }];
  });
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
  let checker: Checker | undefined;
  /** What failed after the agent's last answer. */
  let failures: CheckFailure[] = [];
  /** The tree before the agent started. */
  let before = "";
  if (!("session" in prepared)) {
    record.ids = prepared.plan.fix.ids;
    try {
      const { ci } = prepared.plan;
      checker = new Checker({ checkout: o.checkout, sha: ci?.baseSha ?? prepared.plan.scanSha, checks: prepared.agent.settings.checks, env, ...(o.deadline !== undefined ? { timeLeft: () => o.deadline! - now() } : {}) });
      if (ci !== undefined) plain.left = prepared.plan.fix.findings;
      else plain = await plainEdits(o.checkout, prepared.plan, checker, ctx.signal);
      before = ci?.baseSha ?? checker.snapshot();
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
    io.stderr(`vuln-bot: plain code made ${plain.entries.filter((e) => e.status === "fixed").length} update(s); nothing is left for the agent\n`);
    outcome = { session: { started: false, agent: false, treeChanged: plainPatch !== "", endedBy: "finished", wallMs: 0, toolCalls: 0 } };
  } else {
    const { plan, agent } = prepared;
    const ids = plain.left.map((f) => f.id);
    const checks = agent.settings.checks;
    const ecosystems = detectEcosystems(o.checkout);
    record.ecosystems = ecosystems.map((e) => e.name);
    const paragraph = ecosystems.map((e) => e.paragraph).join("\n\n");
    const repoName = o.repo ?? "this repository";
    const prompt = plan.ci !== undefined ? buildCiPrompt(plain.left, plan.ci, paragraph, repoName, checks) : buildFixPrompt(plain.left, paragraph, repoName, plain.files, checks);
    record.prompt = prompt;
    const sessionMs = Math.min(agent.settings.limits.sessionMinutes * 60_000, o.deadline !== undefined ? o.deadline - now() : Number.POSITIVE_INFINITY);
    record.limits = { sessionMs, idleMs: agent.settings.limits.idleMinutes * 60_000 };
    io.stderr(`vuln-bot: starting the agent for ${ids.join(", ")} (session limit ${Math.round(sessionMs / 60_000)} min)\n`);
    let rounds = 0;
    const run = await runFixSession({
      agent: agent.fixer,
      cwd: o.checkout,
      prompt,
      validate: (text) => {
        const r = extractResult(text);
        return "error" in r ? r.error : undefined;
      },
      check: async (text, signal) => {
        failures = [];
        const r = extractResult(text);
        if ("error" in r || !r.results.some((x) => x.status === "fixed")) return undefined;
        failures = await checker!.verify(before, { phase: `the agent's change, round ${rounds + 1}`, tidy: true, signal });
        failures.push(...stillVulnerable(o.checkout, r.results, plain.left));
        if (failures.length === 0 || rounds++ >= CHECK_ROUNDS) return undefined;
        io.stderr(`vuln-bot: failed on the agent's change, which goes back to it: ${failedChecks(failures)}\n`);
        return checkFailurePrompt(failures, ids);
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
    const dropped = outcome.session.endedBy === "finished" && failures.length > 0;
    if (results !== undefined) {
      // Plain code's own IDs are not the agent's to report, and an image update is checked, not believed.
      const findings = new Map(plain.left.map((f) => [f.id, f]));
      const mine = new Set(plain.entries.map((e) => e.id));
      results = results.filter((r) => !mine.has(r.id)).map((r) => {
        const image = findings.get(r.id)?.image;
        const wrong = r.status === "fixed" && image?.target !== undefined ? checkTarget(o.checkout, image, image.target) : undefined;
        if (dropped && r.status === "fixed") return { ...r, ...failedNote(failures) };
        return wrong === undefined ? r : { ...r, status: "not-fixed" as const, note: `The agent reported this as done, but ${wrong}. ${r.note}` };
      });
    }
    // Without plain edits the whole tree is the patch, whatever the agent said: the publish stage decides.
    const agentWork = !dropped && (plain.entries.length === 0 || (outcome.session.endedBy === "finished" && (results ?? []).some((r) => r.status === "fixed")));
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
    if (checker !== undefined) record.checks = checker.log;
    if (failures.length > 0) record.failedChecks = failures.map(({ name, why }) => ({ name, why }));
    record.session = outcome.session;
    record.error = outcome.error ?? null;
    record.finishedAt = new Date(now()).toISOString();
    writeRecord(o.runsDir, "fix", record, env);
    // The record also travels with the fix artifact, for the publish job and for people.
    write(FIX_FILES.record, `${JSON.stringify(redact(record, env), null, 2)}\n`);
    appendSummary(
      {
        title: "vuln-bot fix",
        message: `${plain.entries.length > 0 ? `Plain code updated ${plain.entries.filter((e) => e.status === "fixed").map((e) => e.id).join(", ") || "nothing"}. ` : ""}${outcome.session.agent === false ? "No agent was needed." : `The agent session ended: ${outcome.session.endedBy}${outcome.session.errorKind ? ` (${outcome.session.errorKind})` : ""}${outcome.error ? `: ${outcome.error}` : ""}. Tool calls: ${outcome.session.toolCalls}; wall time: ${Math.round(outcome.session.wallMs / 1000)} s; the tree ${outcome.session.treeChanged ? "changed" : "did not change"}.`}${checkSummary(checker?.log ?? [], dropped ? failures : [])}`,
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

function checkSummary(log: ReadonlyArray<Record<string, unknown>>, dropped: readonly CheckFailure[]): string {
  if (log.length === 0 && dropped.length === 0) return "";
  const ran = log.map((c) => `${String(c.name)} on ${c.on === "the change" ? String(c.phase) : String(c.on)}: ${c.ok === true ? "passed" : String(c.why)}`);
  return ` Checks: ${ran.join("; ") || "none ran"}.${dropped.length > 0 ? ` The agent's change was dropped: ${failedChecks(dropped)}.` : ""}`;
}

/** Reads files of the working tree, by their path in the repository. */
const reader = (checkout: string) => (path: string): string | undefined => (existsSync(join(checkout, path)) ? readFileSync(join(checkout, path), "utf8") : undefined);

/** The agent works on top of plain code's changes, and a package manager may undo one. */
function stillFixed(checkout: string, e: FixResultEntry, plan: Plan): FixResultEntry {
  const d = plan.fix.findings.find((f) => f.id === e.id)?.dependabot;
  if (e.status !== "fixed" || d?.update === undefined || d.vulnerable === undefined) return e;
  const now = checkRanges(reader(checkout), d.vulnerable);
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
  if (plan.ci !== undefined && git(o.checkout, ["cat-file", "-e", `${plan.ci.baseSha}^{commit}`], { allowFail: true }).status !== 0) return configError(`the checkout does not have ${plan.ci.baseSha}, the commit the PR was made on: it needs a larger fetch-depth`);
  if (plan.fix.findings.some((f) => f.image === undefined) && detectEcosystems(o.checkout).length === 0) return configError(`the repository has no build vuln-bot knows (${ECOSYSTEM_NAMES.join(", ")})`);
  let agent: AgentConfig;
  try {
    agent = readAgentConfig(o.agentDir);
  } catch (e) {
    return configError(`the agent configuration is invalid: ${errorText(e)}`);
  }
  return { plan, agent };
}
