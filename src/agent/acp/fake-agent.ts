/**
 * A scripted ACP agent for tests: speaks ACP over stdio and plays one
 * scenario (argv[2]). No model, no network. Adapted from review-bot
 * src/agent/acp/fake-agent.ts at commit 7fcb9d0 (item 25): the `deaf`
 * scenario is kept; the opening `fs/read_text_file` / `fs/write_text_file`
 * calls are replaced by direct file writes in its cwd; scenarios for an
 * agent that writes and runs things are added. What it sees (its
 * environment, the client's calls) goes as JSON lines to FAKE_ACP_LOG.
 *
 * Scenarios:
 *   fix         write FAKE_WRITE files, ask for permission, answer FAKE_FINAL_TEXT
 *               (then write FAKE_WRITE_2 and answer FAKE_CORRECTED_TEXT in a
 *               second round)
 *   permission  ask with reject_once first, allow_once second, allow_always third
 *   silent      say nothing for FAKE_SILENT_MS, then answer
 *   hang        wait for session/cancel, then end the prompt as cancelled
 *   deaf        ignore session/cancel; exit on SIGTERM
 *   stubborn    start a child that ignores SIGTERM (its PID to FAKE_CHILD_PID), ignore
 *               cancel and SIGTERM itself
 *   exit        exit in the middle of the prompt
 *   auth        session/new answers AUTH_REQUIRED
 *   old         initialize answers protocol version 0
 */
import { spawn } from "node:child_process";
import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";

const scenario = process.argv[2] ?? "fix";
const logFile = process.env.FAKE_ACP_LOG;
const log = (entry: unknown) => {
  if (logFile) appendFileSync(logFile, `${JSON.stringify(entry)}\n`);
};

let nextId = 1000;
const waiting = new Map<number, (msg: { result?: unknown; error?: unknown }) => void>();
const send = (msg: unknown) => process.stdout.write(`${JSON.stringify(msg)}\n`);
const call = (method: string, params: unknown) =>
  new Promise<{ result?: unknown; error?: unknown }>((resolve) => {
    const id = nextId++;
    waiting.set(id, resolve);
    send({ jsonrpc: "2.0", id, method, params });
  });
const update = (sessionId: string, u: Record<string, unknown>) => send({ jsonrpc: "2.0", method: "session/update", params: { sessionId, update: u } });
const say = (sessionId: string, text: string) => update(sessionId, { sessionUpdate: "agent_message_chunk", content: { type: "text", text } });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let prompts = 0;
let cancelled = false;
let cancelPrompt: (() => void) | undefined;
const untilCancelled = () => (cancelled ? Promise.resolve() : new Promise<void>((resolve) => (cancelPrompt = resolve)));

log({
  env: {
    GRADLE_OPTS: process.env.GRADLE_OPTS ?? null,
    FAKE_EXTRA: process.env.FAKE_EXTRA ?? null,
    INHERITED: process.env.INHERITED ?? null,
    BOB_API_KEY: process.env.BOB_API_KEY ? "set" : null,
  },
  cwd: process.cwd(),
});

if (scenario === "stubborn") {
  process.on("SIGTERM", () => log({ sigterm: "ignored" }));
} else {
  process.on("SIGTERM", () => {
    log({ sigterm: "exiting" });
    process.exit(143);
  });
}

function writeFiles(files: string | undefined = process.env.FAKE_WRITE): void {
  for (const entry of (files ?? "").split("\n").filter((l) => l.includes("="))) {
    const eq = entry.indexOf("=");
    const path = join(process.cwd(), entry.slice(0, eq));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, entry.slice(eq + 1).replaceAll("\\n", "\n"));
  }
}

const finalText = (n: number) => (n === 1 ? (process.env.FAKE_FINAL_TEXT ?? "") : (process.env.FAKE_CORRECTED_TEXT ?? process.env.FAKE_FINAL_TEXT ?? ""));

async function onRequest(method: string, params: Record<string, unknown>): Promise<unknown> {
  switch (method) {
    case "initialize":
      log({ initialize: params });
      return { protocolVersion: scenario === "old" ? 0 : 1, agentCapabilities: {}, authMethods: [], agentInfo: { name: "fake-agent", version: "9.9.9" } };
    case "session/new":
      log({ new: params });
      if (scenario === "auth") throw { code: -32000, message: "Authentication required" };
      return { sessionId: "s1" };
    case "session/set_model":
      log({ setModel: params });
      return {};
    case "session/prompt": {
      const sessionId = params.sessionId as string;
      prompts++;
      log({ prompt: prompts, text: (params.prompt as Array<{ text: string }>)[0]!.text });
      switch (scenario) {
        case "hang":
          await untilCancelled();
          return { stopReason: "cancelled" };
        case "deaf":
          return new Promise(() => {});
        case "stubborn": {
          const child = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000);"], { stdio: "ignore" });
          if (process.env.FAKE_CHILD_PID) writeFileSync(process.env.FAKE_CHILD_PID, String(child.pid));
          return new Promise(() => {});
        }
        case "exit":
          update(sessionId, { sessionUpdate: "tool_call", toolCallId: "t1", title: "Run", kind: "execute", status: "pending" });
          setTimeout(() => process.exit(3), 20);
          return new Promise(() => {});
        case "silent":
          await sleep(Number(process.env.FAKE_SILENT_MS ?? 0));
          say(sessionId, finalText(prompts));
          return { stopReason: "end_turn" };
        case "permission": {
          const options = [
            { optionId: "no", name: "Reject", kind: "reject_once" },
            { optionId: "once", name: "Allow", kind: "allow_once" },
            { optionId: "always", name: "Always", kind: "allow_always" },
          ];
          log({ granted: await call("session/request_permission", { sessionId, toolCall: { toolCallId: "t1", title: "./gradlew test", kind: "execute" }, options }) });
          log({ grantedAlways: await call("session/request_permission", { sessionId, toolCall: { toolCallId: "t2", title: "Edit build.gradle", kind: "edit" }, options: options.filter((o) => o.kind !== "allow_once") }) });
          say(sessionId, finalText(prompts));
          return { stopReason: "end_turn" };
        }
        default: {
          if (prompts === 1) {
            update(sessionId, { sessionUpdate: "tool_call", toolCallId: "t1", title: "Edit gradle.properties", kind: "edit", status: "pending" });
            log({ edit: await call("session/request_permission", { sessionId, toolCall: { toolCallId: "t1", title: "Edit gradle.properties", kind: "edit" }, options: [{ optionId: "y", name: "Allow", kind: "allow_once" }] }) });
            writeFiles();
            update(sessionId, { sessionUpdate: "tool_call", toolCallId: "t2", title: "./gradlew build", kind: "execute", status: "completed" });
          } else {
            writeFiles(process.env.FAKE_WRITE_2 ?? "");
          }
          say(sessionId, finalText(prompts));
          return { stopReason: "end_turn" };
        }
      }
    }
    default:
      throw { code: -32601, message: `no ${method}` };
  }
}

createInterface({ input: process.stdin }).on("line", (line) => {
  const msg = JSON.parse(line) as { id?: number; method?: string; params?: Record<string, unknown>; result?: unknown; error?: unknown };
  if (msg.method === undefined) {
    waiting.get(msg.id!)?.(msg);
    waiting.delete(msg.id!);
    return;
  }
  if (msg.id === undefined) {
    if (msg.method === "session/cancel") {
      log({ cancel: true });
      cancelled = true;
      cancelPrompt?.();
    }
    return;
  }
  const id = msg.id;
  onRequest(msg.method, msg.params ?? {}).then(
    (result) => send({ jsonrpc: "2.0", id, result }),
    (error: { code: number; message: string }) => send({ jsonrpc: "2.0", id, error }),
  );
});
