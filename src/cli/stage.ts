/**
 * Running one stage from its arguments: shared by the `/vuln-bot` pi
 * command (CI) and `vuln-bot <stage>` (local debugging). Exit codes: 0 done,
 * 1 failed, 2 usage error. Every error is caught and becomes an exit code.
 */
import { OPTIONS_USAGE, parseOptions, type Stage, STAGES, UsageError } from "../config.ts";
import type { FetchLike } from "../github/client.ts";
import { errorText, type Io } from "../stages/context.ts";
import { runCorrectStage } from "../stages/correct.ts";
import { runFixStage } from "../stages/fix.ts";
import { runPlanStage } from "../stages/plan.ts";
import { runCiPlanStage } from "../stages/plan-ci.ts";
import { runPublishStage } from "../stages/publish.ts";

export const STAGE_USAGE = `Stages:
  plan      read the Mend report and the bot's issues; write issues and plan.json
  fix       run the ACP agent for the plan's fix work; write the fix directory
  publish   check the fix, push a branch and open the PR; record the attempts
With --pr, plan reads the failed CI of a bot PR, and publish pushes the correction to it.

${OPTIONS_USAGE}`;

export interface StageDeps {
  env?: NodeJS.ProcessEnv;
  fetch?: FetchLike;
  signal?: AbortSignal;
}

export function isStage(s: string | undefined): s is Stage {
  return s !== undefined && (STAGES as readonly string[]).includes(s);
}

export async function runStage(stage: string | undefined, argv: readonly string[], io: Io, deps: StageDeps = {}): Promise<number> {
  if (!isStage(stage)) {
    io.stderr(`vuln-bot: unknown stage ${JSON.stringify(stage ?? "")}\n\n${STAGE_USAGE}\n`);
    return 2;
  }
  const env = deps.env ?? process.env;
  try {
    const options = parseOptions(argv, env);
    const ctx = { env, io, ...(deps.fetch ? { fetch: deps.fetch } : {}), ...(deps.signal ? { signal: deps.signal } : {}) };
    switch (stage) {
      case "plan":
        return await (options.pr !== undefined ? runCiPlanStage(options, ctx) : runPlanStage(options, ctx));
      case "fix":
        return await runFixStage(options, ctx);
      case "publish":
        return await (options.pr !== undefined ? runCorrectStage(options, ctx) : runPublishStage(options, ctx));
    }
  } catch (e) {
    if (e instanceof UsageError) {
      io.stderr(`vuln-bot ${stage}: ${e.message}\n\n${STAGE_USAGE}\n`);
      return 2;
    }
    io.stderr(`vuln-bot ${stage}: ${e instanceof Error && process.env.VULN_BOT_DEBUG ? (e.stack ?? e.message) : errorText(e)}\n`);
    return 1;
  }
}
