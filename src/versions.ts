/** The versions of vuln-bot, pi and the agent package, for the run record (design: "Run record and summary"). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ACTION_ROOT } from "./config.ts";

function packageVersion(dir: string): string {
  try {
    return (JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { version?: string }).version ?? "unknown";
  } catch {
    return "unknown";
  }
}

let cached: { vulnBot: string; pi: string; bob: string } | undefined;

export function versions(): { vulnBot: string; pi: string; bob: string } {
  cached ??= {
    vulnBot: packageVersion(ACTION_ROOT),
    pi: packageVersion(join(ACTION_ROOT, "node_modules", "@earendil-works", "pi-coding-agent")),
    bob: packageVersion(join(ACTION_ROOT, "node_modules", "@ibm", "bob")),
  };
  return cached;
}
