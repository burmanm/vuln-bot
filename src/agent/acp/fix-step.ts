/**
 * The ACP runner for an agent that writes files and runs commands (item 24,
 * design: "The ACP runner"). One process and one ACP session per run (D-4).
 *
 * - The agent starts with `detached: true`, so it leads its own process
 *   group, and inherits the environment, with `agent.env` merged over it and
 *   `-Dorg.gradle.daemon=false` appended to `GRADLE_OPTS`.
 * - `initialize` offers no file system and no terminal, so the agent uses its
 *   own tools; `session/new` gets the checkout as `cwd` and no MCP servers;
 *   `session/set_model` is sent only when the configuration names a model.
 * - Every permission request is granted: the first `allow_once` option,
 *   otherwise `allow_always`. Each is logged with its tool kind and title.
 * - Limits: the session limit, an idle limit (no ACP message), and an abort
 *   signal. Stopping sends `session/cancel`, waits, sends SIGTERM to the
 *   process group, waits, then sends SIGKILL; `endedBy` says which step
 *   ended it. However it ends, the group gets SIGKILL and the runner waits
 *   briefly for processes holding its pipes, so no Gradle JVM outlives it.
 *   The process-group handling follows review-bot src/setup/installer.ts at
 *   commit 7fcb9d0.
 * - One correction round when `validate` rejects the final text. `check` may
 *   then send the agent back to work in the same session (W-2). The session
 *   limit goes on while it runs; the idle limit does not.
 */
import { performance } from "node:perf_hooks";
import type { AcpAgentConfig } from "../../config.ts";
import type { EndedBy, ErrorKind, Session } from "../../core/schemas.ts";
import { AcpConnection, AgentExitedError, AUTH_REQUIRED, METHOD_NOT_FOUND, RpcError } from "./connection.ts";

export type { AcpAgentConfig };

export const ACP_PROTOCOL_VERSION = 1;

export interface FixLimits {
  sessionMs: number;
  idleMs: number;
  /** After `session/cancel`, how long to wait for the prompt to end. */
  cancelGraceMs: number;
  /** After SIGTERM, how long to wait for the process group to go. */
  termGraceMs: number;
  maxCorrections: number;
}

export const DEFAULT_LIMITS: Omit<FixLimits, "sessionMs" | "idleMs"> = { cancelGraceMs: 30_000, termGraceMs: 10_000, maxCorrections: 1 };

const STOPPED: unique symbol = Symbol("stopped");

/** After the session, how long to wait for processes still holding the agent's pipes. */
const DRAIN_MS = 2_000;

export interface PermissionLog {
  kind: string;
  title: string;
  /** The option granted, or `none` when the request offered no allow option. */
  granted: string;
}

export interface FixSessionRequest {
  agent: AcpAgentConfig;
  cwd: string;
  prompt: string;
  /** undefined when the final text is acceptable, else why not (sent back in the correction round). */
  validate(finalText: string): string | undefined;
  /** Checks the agent's work once its answer is valid. Returns the next prompt, or undefined to finish. */
  check?(finalText: string, signal: AbortSignal): Promise<string | undefined>;
  limits: FixLimits;
  signal?: AbortSignal;
  /** The environment the agent inherits; default process.env. */
  env?: NodeJS.ProcessEnv;
  clientInfo?: { name: string; version: string };
}

export interface FixSessionResult {
  session: Session;
  /** The agent's text in the last prompt round. */
  finalText: string;
  /** Every ACP line, in order, as `{"dir":"in"|"out","line":…}` JSON. Not redacted. */
  transcript: string[];
  permissions: PermissionLog[];
  /** What went wrong, for the record. */
  error?: string;
  agentInfo?: { name?: string; version?: string };
  /** The last few KB of the agent's stderr. */
  stderr: string;
}

/** The agent's environment: inherited, `agent.env` over it, and Gradle's daemon off. */
export function agentEnv(base: NodeJS.ProcessEnv, extra: Record<string, string> | undefined): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...base, ...extra };
  const flag = "-Dorg.gradle.daemon=false";
  const opts = env.GRADLE_OPTS?.trim() ?? "";
  env.GRADLE_OPTS = opts === "" ? flag : opts.includes(flag) ? opts : `${opts} ${flag}`;
  return env;
}

class Failure extends Error {
  readonly kind: ErrorKind;
  constructor(kind: ErrorKind, message: string) {
    super(message);
    this.kind = kind;
  }
}

const delay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms).unref());

/** Whether any process of the group is left. */
function groupAlive(pgid: number): boolean {
  try {
    process.kill(-pgid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

function signalGroup(pgid: number | undefined, signal: NodeJS.Signals): void {
  if (pgid === undefined) return;
  try {
    process.kill(-pgid, signal);
  } catch {
    // The whole group has already exited.
  }
}

async function groupGone(pgid: number | undefined, ms: number): Promise<boolean> {
  if (pgid === undefined) return true;
  const until = performance.now() + ms;
  for (;;) {
    if (!groupAlive(pgid)) return true;
    if (performance.now() >= until) return false;
    await delay(Math.min(100, Math.max(1, until - performance.now())));
  }
}

export async function runFixSession(req: FixSessionRequest): Promise<FixSessionResult> {
  const started = performance.now();
  const transcript: string[] = [];
  const permissions: PermissionLog[] = [];
  let toolCalls = 0;
  let sessionStarted = false;
  let sessionId: string | undefined;
  let roundText = "";
  let finalText = "";
  let stopReason: string | undefined;
  let agentInfo: FixSessionResult["agentInfo"];

  // ---- stopping ------------------------------------------------------------------------------
  let stopping: Promise<EndedBy> | undefined;
  let onStopRequested: () => void = () => {};
  const stopRequested = new Promise<void>((resolve) => (onStopRequested = resolve));
  let stopCause = "";
  let promptSettled: Promise<unknown> = Promise.resolve();
  let conn: AcpConnection | undefined;
  const checkStop = new AbortController();
  let checking = false;

  const stop = (cause: string): void => {
    if (stopping !== undefined) return;
    stopCause = cause;
    checkStop.abort();
    onStopRequested();
    stopping = (async (): Promise<EndedBy> => {
      const pgid = conn?.pid;
      if (sessionId !== undefined && conn !== undefined) {
        conn.notify("session/cancel", { sessionId });
        const answered = await Promise.race([promptSettled.then(() => true, () => true), delay(req.limits.cancelGraceMs).then(() => false)]);
        if (answered) return "cancelled";
      }
      signalGroup(pgid, "SIGTERM");
      if (await groupGone(pgid, req.limits.termGraceMs)) return "terminated";
      signalGroup(pgid, "SIGKILL");
      await groupGone(pgid, DRAIN_MS);
      return "killed";
    })();
  };

  let idleTimer: NodeJS.Timeout | undefined;
  const resetIdle = () => {
    clearTimeout(idleTimer);
    if (stopping === undefined && !checking) idleTimer = setTimeout(() => stop(`no ACP message for ${Math.round(req.limits.idleMs / 1000)} s`), req.limits.idleMs);
  };
  const sessionTimer = setTimeout(() => stop(`the session limit of ${Math.round(req.limits.sessionMs / 1000)} s`), Math.max(0, req.limits.sessionMs));
  const onAbort = () => stop("the run was cancelled");
  req.signal?.addEventListener("abort", onAbort, { once: true });
  if (req.signal?.aborted) onAbort();

  /** A request that gives way when a stop is requested; the stop sequence then decides the ending. */
  const untilStopped = async <T>(p: Promise<T>): Promise<T | typeof STOPPED> => Promise.race([p, stopRequested.then((): typeof STOPPED => STOPPED)]);

  const onRequest = async (method: string, params: unknown): Promise<unknown> => {
    resetIdle();
    const p = (params ?? {}) as Record<string, unknown>;
    if (method === "session/request_permission") {
      const toolCall = (p.toolCall ?? {}) as { kind?: unknown; title?: unknown };
      const options = (Array.isArray(p.options) ? p.options : []) as Array<{ optionId?: unknown; kind?: unknown }>;
      const pick = options.find((o) => o.kind === "allow_once") ?? options.find((o) => o.kind === "allow_always");
      permissions.push({ kind: typeof toolCall.kind === "string" ? toolCall.kind : "other", title: typeof toolCall.title === "string" ? toolCall.title : "", granted: pick !== undefined ? String(pick.kind) : "none" });
      return pick === undefined ? { outcome: { outcome: "cancelled" } } : { outcome: { outcome: "selected", optionId: pick.optionId } };
    }
    // fs/* and terminal/* were not offered in initialize.
    throw new RpcError(METHOD_NOT_FOUND, `${method} is not supported by this client`);
  };

  const onNotification = (method: string, params: unknown): void => {
    resetIdle();
    if (method !== "session/update") return;
    const p = params as { sessionId?: unknown; update?: Record<string, unknown> } | undefined;
    if (p?.sessionId !== sessionId || p?.update === undefined) return;
    const u = p.update;
    if (u.sessionUpdate === "agent_message_chunk") {
      const c = u.content as { type?: unknown; text?: unknown } | undefined;
      if (c?.type === "text" && typeof c.text === "string") roundText += c.text;
    } else if (u.sessionUpdate === "tool_call") {
      toolCalls++;
    }
  };

  let endedBy: EndedBy = "finished";
  let errorKind: ErrorKind | undefined;
  let error: string | undefined;
  try {
    if (stopping !== undefined) throw STOPPED;
    try {
      conn = new AcpConnection({
        command: req.agent.command,
        args: req.agent.args ?? [],
        cwd: req.cwd,
        env: agentEnv(req.env ?? process.env, req.agent.env),
        detached: true,
        onRequest,
        onNotification,
        onTraffic: (dir, line) => void transcript.push(JSON.stringify({ dir, line })),
      });
    } catch (e) {
      throw new Failure("config", `cannot start the ACP agent: ${e instanceof Error ? e.message : String(e)}`);
    }
    resetIdle();

    const init = await untilStopped(
      conn.request<{ protocolVersion?: unknown; agentInfo?: { name?: string; version?: string } }>("initialize", {
        protocolVersion: ACP_PROTOCOL_VERSION,
        clientCapabilities: { fs: { readTextFile: false, writeTextFile: false }, terminal: false },
        clientInfo: req.clientInfo ?? { name: "vuln-bot", version: "0.0.0" },
      }),
    );
    if (init === STOPPED) throw STOPPED;
    if (init?.protocolVersion !== ACP_PROTOCOL_VERSION) throw new Failure("agent", `the ACP agent speaks protocol version ${String(init?.protocolVersion)}, not ${ACP_PROTOCOL_VERSION}`);
    agentInfo = init.agentInfo;

    const session = await untilStopped(conn.request<{ sessionId?: unknown }>("session/new", { cwd: req.cwd, mcpServers: [] }));
    if (session === STOPPED) throw STOPPED;
    if (typeof session?.sessionId !== "string" || session.sessionId === "") throw new Failure("agent", "session/new returned no sessionId");
    sessionId = session.sessionId;
    if (req.agent.model !== undefined) {
      const set = await untilStopped(conn.request("session/set_model", { sessionId, modelId: req.agent.model }));
      if (set === STOPPED) throw STOPPED;
    }

    let text = req.prompt;
    let corrections = 0;
    for (;;) {
      roundText = "";
      sessionStarted = true;
      const prompt = conn.request<{ stopReason?: unknown }>("session/prompt", { sessionId, prompt: [{ type: "text", text }] });
      promptSettled = prompt;
      const response = await untilStopped(prompt);
      if (response === STOPPED) throw STOPPED;
      finalText = roundText;
      stopReason = typeof response?.stopReason === "string" ? response.stopReason : undefined;
      if (stopReason === "cancelled") throw new Failure("agent", "the ACP agent cancelled the prompt by itself");
      const problem = req.validate(finalText);
      if (problem === undefined) {
        if (req.check === undefined) break;
        checking = true;
        clearTimeout(idleTimer);
        const check = req.check(finalText, checkStop.signal);
        const next = await untilStopped(check);
        if (next === STOPPED) {
          // It puts the working tree back before it ends.
          await check.catch(() => {});
          throw STOPPED;
        }
        checking = false;
        resetIdle();
        if (next === undefined) break;
        corrections = 0;
        text = next;
        continue;
      }
      if (corrections++ >= req.limits.maxCorrections) break;
      text = `Your final answer could not be read: ${problem}\n\nReply with only the corrected json block, in the format the task asked for: one entry for each requested ID.`;
    }
  } catch (e) {
    if (e === STOPPED) {
      endedBy = await stopping!;
      error = `stopped: ${stopCause}`;
    } else if (stopping !== undefined) {
      // The agent failed while being stopped (it exited on SIGTERM, say): the stop decides.
      endedBy = await stopping;
      error = `stopped: ${stopCause}`;
    } else {
      endedBy = "error";
      if (e instanceof Failure) {
        errorKind = e.kind;
        error = e.message;
      } else if (e instanceof AgentExitedError) {
        errorKind = e.startFailed ? "config" : "agent";
        error = e.message;
      } else if (e instanceof RpcError) {
        errorKind = "provider";
        error = e.code === AUTH_REQUIRED ? `the ACP agent needs authentication: ${e.message}` : `the ACP agent returned an error: ${e.message}`;
      } else {
        errorKind = "agent";
        error = e instanceof Error ? e.message : String(e);
      }
    }
  } finally {
    clearTimeout(sessionTimer);
    clearTimeout(idleTimer);
    req.signal?.removeEventListener("abort", onAbort);
    // However the session ended, nothing it started keeps running.
    const pgid = conn?.pid;
    signalGroup(pgid, "SIGKILL");
    if (conn !== undefined) await Promise.race([Promise.all([conn.exited, conn.stdoutClosed]), delay(DRAIN_MS)]);
  }

  const session: Session = {
    started: sessionStarted,
    treeChanged: false,
    endedBy,
    ...(errorKind !== undefined ? { errorKind } : {}),
    ...(stopReason !== undefined ? { stopReason } : {}),
    wallMs: Math.round(performance.now() - started),
    toolCalls,
  };
  return {
    session,
    finalText,
    transcript,
    permissions,
    ...(error !== undefined ? { error } : {}),
    ...(agentInfo !== undefined ? { agentInfo } : {}),
    stderr: conn?.stderr ?? "",
  };
}

