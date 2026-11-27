/**
 * The pi package's entry: the `/vuln-bot <stage> [options]` command (item
 * 36). It follows review-bot pi-review/command/index.ts at commit 7fcb9d0.
 *
 * pi's headless mode does not report failure by itself, so:
 * - every error is caught and the exit code set here (a throwing handler
 *   would exit 0);
 * - SIGTERM (a cancelled job) and quitting end in `session_shutdown`, which
 *   aborts the running stage and waits for it, so the stage still writes
 *   its files (session.json, the record);
 * - results go only to files, the job summary and `$GITHUB_OUTPUT`;
 * - print mode ends only when the event loop drains, so once the run is
 *   over an unref'd timer ends the process with the run's exit code after
 *   PRINT_EXIT_GRACE_MS. A clean exit is never delayed by it.
 * Loading by path (`-ne -e`), stdin and the empty working directory are the
 * launcher's (src/cli/launch.ts).
 */
import { writeSync } from "node:fs";
import type { ExtensionAPI, ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { CommandArgsError, splitCommandArgs } from "../../src/cli/command-args.ts";
import { runStage, STAGE_USAGE } from "../../src/cli/stage.ts";
import { requireExplicitBareRepository } from "../../src/core/git-env.ts";
import type { Io } from "../../src/stages/context.ts";

export const COMMAND_NAME = "vuln-bot";

/** How long pi may take to dispose after a print-mode run before the process is ended. */
export const PRINT_EXIT_GRACE_MS = 5_000;

const USAGE = `Usage:
  /vuln-bot <plan|fix|publish> [options]

${STAGE_USAGE}`;

/** Synchronous: pi ends the process with process.exit, which would drop pending pipe writes. */
const stderrSync = (text: string) => {
  try {
    writeSync(2, text);
  } catch {
    // stderr closed: nothing left to tell.
  }
};

function ioFor(ctx: ExtensionCommandContext): Io {
  if (!ctx.hasUI) return { stdout: stderrSync, stderr: stderrSync };
  const show = (text: string) => {
    const trimmed = text.trimEnd();
    if (trimmed !== "") ctx.ui.notify(trimmed, "info");
  };
  return { stdout: show, stderr: show };
}

export default function vulnBotCommand(pi: ExtensionAPI): void {
  let running: { controller: AbortController; done: Promise<unknown> } | undefined;

  pi.registerCommand(COMMAND_NAME, {
    description: "Run a vuln-bot stage: plan, fix or publish",
    handler: async (text, ctx) => {
      const io = ioFor(ctx);
      const finish = (code: number) => {
        // In print mode the exit code is the stage's; pi would exit 0.
        if (!ctx.hasUI) process.exitCode = code;
        else if (code !== 0) ctx.ui.notify(`vuln-bot: exit code ${code}`, "error");
      };
      if (running !== undefined) {
        io.stderr("vuln-bot: a stage is already running in this pi\n");
        finish(2);
        return;
      }
      const controller = new AbortController();
      const run = (async () => {
        let argv: string[];
        try {
          argv = splitCommandArgs(text);
        } catch (e) {
          if (!(e instanceof CommandArgsError)) throw e;
          io.stderr(`${e.message}\n\n${USAGE}\n`);
          return 2;
        }
        requireExplicitBareRepository(process.env);
        const [stage, ...rest] = argv;
        return runStage(stage, rest, io, { signal: controller.signal });
      })();
      running = { controller, done: run.catch(() => undefined) };
      try {
        finish(await run);
      } catch (e) {
        io.stderr(`vuln-bot: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
        finish(1);
      } finally {
        running = undefined;
        if (!ctx.hasUI) {
          setTimeout(() => {
            stderrSync(`vuln-bot: pi had not exited ${PRINT_EXIT_GRACE_MS / 1000}s after the run; ending it\n`);
            process.exit(typeof process.exitCode === "number" ? process.exitCode : 0);
          }, PRINT_EXIT_GRACE_MS).unref();
        }
      }
    },
  });

  // A cancelled CI job (SIGTERM) and quitting pi end here: stop the stage and wait for its files.
  pi.on("session_shutdown", async () => {
    const current = running;
    if (current === undefined) return;
    current.controller.abort();
    await current.done;
  });
}
