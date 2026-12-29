/**
 * The programs and requests the image source uses (item 50): crane for
 * registries, osv-scanner for reports, and HTTPS for chart repositories.
 * Tests pass a fake (`ImageTools`), so they use no network.
 *
 * Both programs come from the action, pinned by sha256 (I-13), and get the
 * environment without vuln-bot's own token. crane reads the registry logins
 * of the job's Docker configuration.
 */
import { spawn } from "node:child_process";
import { parse } from "yaml";
import type { ChartVersion } from "../core/release-line.ts";

export interface ImageTools {
  /** The linux/amd64 digest of a reference; undefined when the registry does not have it. */
  digest(ref: string): Promise<string | undefined>;
  /** Pull `<repository>@<digest>` into a tarball. */
  pull(ref: string, file: string): Promise<void>;
  /** Scan a tarball; returns osv-scanner's exit code. */
  scan(archive: string, report: string): Promise<number>;
  tags(repository: string): Promise<string[]>;
  /** The versions of one chart in an HTTPS chart repository. */
  charts(repositoryUrl: string, name: string): Promise<ChartVersion[]>;
}

const PLATFORM = "linux/amd64";
const TOOL_TIMEOUT_MS = 10 * 60_000;
const FETCH_TIMEOUT_MS = 60_000;

interface Ran {
  code: number;
  stdout: string;
  stderr: string;
}

function run(command: string, args: readonly string[], env: NodeJS.ProcessEnv): Promise<Ran> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, [...args], { env, stdio: ["ignore", "pipe", "pipe"], timeout: TOOL_TIMEOUT_MS, killSignal: "SIGKILL" });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (t: string) => (stdout += t));
    child.stderr.setEncoding("utf8").on("data", (t: string) => (stderr = (stderr + t).slice(-4000)));
    child.once("error", (e) => reject(new Error(`cannot run ${command}: ${e.message}`)));
    child.once("close", (code, signal) => (code === null ? reject(new Error(`${command} ${args[0]} was stopped (${signal ?? "unknown"})`)) : resolve({ code, stdout, stderr })));
  });
}

const lastLine = (text: string): string => text.trim().split("\n").at(-1)?.slice(0, 400) ?? "";

export function imageTools(base: NodeJS.ProcessEnv, fetchFn: typeof fetch = fetch): ImageTools {
  const env: NodeJS.ProcessEnv = { ...base };
  delete env.VULN_BOT_TOKEN;
  const crane = base.VULN_BOT_CRANE || "crane";
  const osv = base.VULN_BOT_OSV_SCANNER || "osv-scanner";
  const mustCrane = async (args: string[]): Promise<string> => {
    let r = await run(crane, args, env);
    // Registries fail now and then; one failed pull would make the whole scan unusable.
    if (r.code !== 0) r = await run(crane, args, env);
    if (r.code !== 0) throw new Error(`crane ${args[0]}: ${lastLine(r.stderr) || `exit ${r.code}`}`);
    return r.stdout;
  };
  const indexes = new Map<string, Promise<Record<string, unknown>>>();
  const index = async (url: string): Promise<Record<string, unknown>> => {
    const res = await fetchFn(`${url.replace(/\/+$/, "")}/index.yaml`, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    if (!res.ok) throw new Error(`the chart repository ${url} answered ${res.status}`);
    const entries = (parse(await res.text(), { maxAliasCount: 0, logLevel: "silent" }) as { entries?: unknown } | null)?.entries;
    if (typeof entries !== "object" || entries === null) throw new Error(`the chart repository ${url} has no entries`);
    return entries as Record<string, unknown>;
  };
  return {
    async digest(ref) {
      try {
        return (await mustCrane(["digest", "--platform", PLATFORM, ref])).trim();
      } catch (e) {
        if (/MANIFEST_UNKNOWN|NOT_FOUND|404/.test(String(e))) return undefined;
        throw e;
      }
    },
    async pull(ref, file) {
      await mustCrane(["pull", "--platform", PLATFORM, ref, file]);
    },
    async scan(archive, report) {
      return (await run(osv, ["scan", "image", "--archive", "--format", "json", "--output-file", report, archive], env)).code;
    },
    async tags(repository) {
      return (await mustCrane(["ls", repository])).split("\n").map((t) => t.trim()).filter((t) => t !== "");
    },
    async charts(repositoryUrl, name) {
      let entries = indexes.get(repositoryUrl);
      if (entries === undefined) indexes.set(repositoryUrl, (entries = index(repositoryUrl)));
      const versions = (await entries)[name];
      if (!Array.isArray(versions)) throw new Error(`the chart repository ${repositoryUrl} has no chart ${name}`);
      return (versions as Array<{ version?: unknown; appVersion?: unknown }>).flatMap((v) => (typeof v?.version === "string" && v.appVersion !== undefined ? [{ version: v.version, appVersion: String(v.appVersion) }] : []));
    },
  };
}
