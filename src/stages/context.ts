/**
 * What every stage gets from its caller: the `/vuln-bot` pi command in CI,
 * or `vuln-bot <stage>` locally. Stages write results only to files, the
 * job summary and `$GITHUB_OUTPUT`; `io` is for progress lines.
 */
import type { FetchLike } from "../github/client.ts";

export interface Io {
  stdout(text: string): void;
  stderr(text: string): void;
}

export interface StageContext {
  env: NodeJS.ProcessEnv;
  io: Io;
  /** The GitHub `fetch`; tests inject the fake. */
  fetch?: FetchLike;
  /** Aborted on `session_shutdown` (a cancelled job). */
  signal?: AbortSignal;
  now?: () => number;
  /** Waiting for GitHub to process an upload; tests do not wait. */
  sleep?: (ms: number) => Promise<void>;
}

/** The run ID markers carry: `<GITHUB_RUN_ID>-<GITHUB_RUN_ATTEMPT>`, or `local`. */
export function runIdOf(env: NodeJS.ProcessEnv): string {
  return env.GITHUB_RUN_ID ? `${env.GITHUB_RUN_ID}-${env.GITHUB_RUN_ATTEMPT || "1"}` : "local";
}

/** The repository's page on GitHub, for links to PRs and alerts. */
export function repoUrlOf(env: NodeJS.ProcessEnv, repo: string): string {
  const server = env.GITHUB_SERVER_URL?.replace(/\/+$/, "") ?? "";
  return `${/^https:\/\/[A-Za-z0-9.-]+$/.test(server) ? server : "https://github.com"}/${repo}`;
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
