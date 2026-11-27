/**
 * Patch helpers (item 28). The fix stage turns the agent's working tree into
 * a text patch; the publish stage checks it before applying it to a fresh
 * checkout of the scanned commit.
 *
 * The diff is written without `--binary`: a binary change then appears as a
 * "Binary files differ" line that `git apply` refuses, so every change that
 * reaches a PR can be read as text. git runs with the environment from
 * git-env.ts (`safe.bareRepository=explicit`), no hooks, no fsmonitor, no
 * external diff drivers or text conversion, and fixed path prefixes.
 */
import { spawnSync } from "node:child_process";
import { requireExplicitBareRepository } from "../core/git-env.ts";

export const MAX_PATCH_BYTES = 1024 * 1024;

const GIT_CONFIG = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false"];

export class GitError extends Error {
  override name = "GitError";
}

export function gitEnv(base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...base, GIT_TERMINAL_PROMPT: "0", LC_ALL: "C" };
  requireExplicitBareRepository(env);
  return env;
}

export interface GitResult {
  status: number;
  stdout: string;
  stderr: string;
}

/** Run git in `cwd`; throws GitError on a non-zero exit unless `allowFail`. */
export function git(cwd: string, args: readonly string[], o: { input?: string; allowFail?: boolean; env?: NodeJS.ProcessEnv } = {}): GitResult {
  const r = spawnSync("git", [...GIT_CONFIG, ...args], { cwd, env: gitEnv(o.env), input: o.input ?? "", encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw new GitError(`git ${args[0]}: ${r.error.message}`);
  const result = { status: r.status ?? 1, stdout: r.stdout, stderr: r.stderr };
  if (result.status !== 0 && !o.allowFail) throw new GitError(`git ${args.join(" ")} failed: ${result.stderr.trim() || `exit ${result.status}`}`);
  return result;
}

/** Stage everything (`.gitignore` applies) and diff the index against the base commit. */
export function makePatch(checkout: string, baseSha: string): { patch: string; treeChanged: boolean } {
  git(checkout, ["add", "-A"]);
  const changed = git(checkout, ["diff", "--cached", "--quiet", "--no-ext-diff", baseSha], { allowFail: true });
  if (changed.status > 1) throw new GitError(`git diff --quiet failed: ${changed.stderr.trim()}`);
  const patch = git(checkout, ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", baseSha]).stdout;
  return { patch, treeChanged: changed.status === 1 };
}

/** A path as git writes it in a patch header: plain, or C-quoted when it has special characters. */
function unquote(path: string): string {
  if (!path.startsWith('"') || !path.endsWith('"')) return path;
  const bytes: number[] = [];
  const body = path.slice(1, -1);
  const simple: Record<string, number> = { n: 10, t: 9, r: 13, a: 7, b: 8, f: 12, v: 11, "\\": 92, '"': 34 };
  for (let i = 0; i < body.length; i++) {
    const c = body[i]!;
    if (c !== "\\") {
      bytes.push(...Buffer.from(c, "utf8"));
      continue;
    }
    const next = body[i + 1] ?? "";
    if (/[0-7]/.test(next)) {
      bytes.push(parseInt(body.slice(i + 1, i + 4), 8));
      i += 3;
    } else {
      bytes.push(simple[next] ?? next.charCodeAt(0));
      i += 1;
    }
  }
  return Buffer.from(bytes).toString("utf8");
}

/**
 * Paths the patch touches, on both sides of renames and copies.
 * `git apply --numstat -z` gives every path a change ends at, but for a
 * rename or copy only the destination (seen with git 2.50), so the sources
 * are read from the `rename from` / `copy from` header lines, which only
 * appear in a patch's extended headers (hunk lines start with ' ', '+',
 * '-' or '\\').
 */
export function patchPaths(patch: string, cwd: string): string[] {
  const out = git(cwd, ["apply", "--numstat", "-z", "-"], { input: patch }).stdout;
  const paths = new Set<string>();
  const fields = out.split("\0");
  for (let i = 0; i < fields.length; i++) {
    const parts = fields[i]!.split("\t");
    if (parts.length < 3) continue;
    if (parts[2] !== "") paths.add(parts.slice(2).join("\t"));
    else {
      // The `git diff --numstat -z` form of a rename: the source and the destination as their own fields.
      paths.add(fields[i + 1] ?? "");
      paths.add(fields[i + 2] ?? "");
      i += 2;
    }
  }
  for (const m of patch.matchAll(/^(?:rename|copy) (?:from|to) (.+)$/gm)) paths.add(unquote(m[1]!));
  paths.delete("");
  return [...paths];
}

export type PatchCheck = { ok: true } | { ok: false; check: string; reason: string };

/** The publish checks on the patch, in order; the first failure (design: "The publish stage", 4-7). */
export function checkPatch(patch: string, checkout: string): PatchCheck {
  const bytes = Buffer.byteLength(patch, "utf8");
  if (bytes >= MAX_PATCH_BYTES) return { ok: false, check: "size", reason: `the patch is ${bytes} bytes, over the limit of ${MAX_PATCH_BYTES}` };
  const gitlink = /^(?:new file mode|deleted file mode|old mode|new mode) 160000$|^index [0-9a-f]+\.\.[0-9a-f]+ 160000$/m.test(patch);
  const summary = git(checkout, ["apply", "--summary", "-"], { input: patch, allowFail: true });
  if (gitlink || /\bmode 160000\b/.test(summary.stdout)) return { ok: false, check: "gitlink", reason: "the patch adds or changes a gitlink (mode 160000), such as an embedded repository" };
  let paths: string[];
  try {
    paths = patchPaths(patch, checkout);
  } catch (e) {
    return { ok: false, check: "apply", reason: `git apply cannot read the patch: ${e instanceof Error ? e.message : String(e)}` };
  }
  const workflow = paths.find((p) => /^\.github(\/|$)/i.test(p));
  if (workflow !== undefined) return { ok: false, check: ".github", reason: `the patch touches ${workflow}, under .github/` };
  const check = git(checkout, ["apply", "--check", "-"], { input: patch, allowFail: true });
  if (check.status !== 0) return { ok: false, check: "apply", reason: `git apply --check fails: ${check.stderr.trim().split("\n").slice(0, 3).join("; ")}` };
  return { ok: true };
}

/** Apply the patch to the working tree and the index. */
export function applyPatch(patch: string, checkout: string): void {
  git(checkout, ["apply", "--index", "-"], { input: patch });
}
