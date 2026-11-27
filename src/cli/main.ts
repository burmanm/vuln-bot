#!/usr/bin/env node
/**
 * The vuln-bot CLI (item 34):
 *
 *   vuln-bot launch <plan|fix|publish> [options]   the stage through pi (CI uses this)
 *   vuln-bot <plan|fix|publish> [options]          the stage directly, without pi (local debugging)
 *   vuln-bot --help
 */
import { pathToFileURL } from "node:url";
import type { Io } from "../stages/context.ts";
import { LAUNCH_USAGE, runLaunch } from "./launch.ts";
import { runStage, STAGE_USAGE } from "./stage.ts";

export const USAGE = `Usage:
  vuln-bot launch <plan|fix|publish> [options]
  vuln-bot <plan|fix|publish> [options]
  vuln-bot --help

${LAUNCH_USAGE}
${STAGE_USAGE}
`;

export async function main(argv: readonly string[], io: Io): Promise<number> {
  const [first, ...rest] = argv;
  if (first === undefined || first === "--help" || first === "-h" || first === "help") {
    (first === undefined ? io.stderr : io.stdout)(USAGE);
    return first === undefined ? 2 : 0;
  }
  if (first === "launch") return runLaunch(rest, io);
  return runStage(first, rest, io);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const io: Io = { stdout: (t) => void process.stdout.write(t), stderr: (t) => void process.stderr.write(t) };
  main(process.argv.slice(2), io).then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`vuln-bot: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
      process.exitCode = 1;
    },
  );
}
