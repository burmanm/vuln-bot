/**
 * Dependabot's own PRs as the first pass (design: "Dependabot makes the
 * change first", V-1 to V-5). The plan stage reads the open Dependabot PRs
 * and tries their diffs on the scanned commit; the fix stage applies the
 * ones that work, with no agent. The agent gets the rest.
 *
 * - A PR counts only when Dependabot opened it from this repository and made
 *   every commit in it. Its commit message names the packages it updates.
 * - That message is only used to find candidates: it can leave out a second
 *   release line the PR also updates. What counts is that, with the diff
 *   applied, no version in any of the ID's vulnerable ranges is left in the
 *   manifest. Only manifests this file can read are taken.
 * - The diffs are applied to a temporary index, never to the working tree,
 *   and nothing from them is run.
 */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { parse } from "yaml";
import { atLeast, type DependabotUpdate, type Finding, type Severity, type VulnerableRange } from "../core/schemas.ts";
import { inRange } from "../core/version-range.ts";
import type { Repo } from "../github/repo.ts";
import { errorText } from "./context.ts";
import { git, MAX_PATCH_BYTES, patchPaths } from "./patch.ts";

/** Longest Dependabot error passed on to the agent. */
const MAX_ERROR = 2000;

/** The versions of a package that a manifest resolves; undefined when this file cannot tell. */
export function resolvedVersions(manifest: string, text: string, pkg: string): string[] | undefined {
  const name = basename(manifest);
  if (name === "package-lock.json" || name === "npm-shrinkwrap.json") return npmVersions(text, pkg);
  if (name === "go.mod") return goVersions(text, pkg);
  return undefined;
}

function npmVersions(text: string, pkg: string): string[] | undefined {
  let packages: unknown;
  try {
    packages = (JSON.parse(text) as { packages?: unknown } | null)?.packages;
  } catch {
    return undefined;
  }
  // Lockfile version 1 has no `packages`.
  if (typeof packages !== "object" || packages === null) return undefined;
  const out: string[] = [];
  for (const [path, value] of Object.entries(packages as Record<string, { name?: unknown; version?: unknown; link?: unknown } | null>)) {
    const at = path.lastIndexOf("node_modules/");
    if (at < 0 || value === null || value.link === true) continue;
    // `name` is there when the directory is an alias of the package.
    const name = typeof value.name === "string" ? value.name : path.slice(at + "node_modules/".length);
    if (name !== pkg) continue;
    if (typeof value.version !== "string") return undefined;
    out.push(value.version);
  }
  return out;
}

function goVersions(text: string, pkg: string): string[] | undefined {
  const out: string[] = [];
  let block = "";
  for (const raw of text.split("\n")) {
    const line = raw.replace(/\/\/.*$/, "").trim();
    if (line === ")") {
      block = "";
      continue;
    }
    const open = /^(\w+)\s*\($/.exec(line);
    if (open) {
      block = open[1]!;
      continue;
    }
    const words = line.split(/\s+/);
    const directive = block !== "" ? block : words.shift();
    if (words[0] !== pkg) continue;
    // A replacement decides the version, and it need not be a version at all.
    if (directive === "replace") return undefined;
    if (directive === "require" && words[1] !== undefined) out.push(words[1]);
  }
  return out;
}

interface Check {
  /** Every version of the packages that the manifests resolve, sorted. */
  versions: string[];
  /** Those in a vulnerable range. */
  vulnerable: string[];
}

/** The state of an ID's packages in a tree; undefined when any part of it cannot be read. */
export function checkRanges(read: (path: string) => string | undefined, ranges: readonly VulnerableRange[]): Check | undefined {
  const versions = new Set<string>();
  const vulnerable = new Set<string>();
  for (const r of ranges) {
    const text = read(r.manifest);
    const found = text === undefined ? undefined : resolvedVersions(r.manifest, text, r.package);
    if (found === undefined) return undefined;
    for (const v of found) {
      const inside = inRange(v, r.range);
      if (inside === undefined) return undefined;
      versions.add(v);
      if (inside) vulnerable.add(v);
    }
  }
  const sorted = (s: Set<string>) => [...s].sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
  return { versions: sorted(versions), vulnerable: sorted(vulnerable) };
}

/** The packages a Dependabot commit message says it updates. */
export function updatedPackages(message: string): string[] {
  const block = /^---\n(updated-dependencies:\n[\s\S]*?)^\.\.\.$/m.exec(message.replace(/\r\n/g, "\n"))?.[1];
  if (block === undefined) return [];
  try {
    const list = (parse(block, { logLevel: "silent" }) as { "updated-dependencies"?: unknown } | null)?.["updated-dependencies"];
    return Array.isArray(list) ? list.flatMap((d: { "dependency-name"?: unknown } | null) => (typeof d?.["dependency-name"] === "string" ? [d["dependency-name"]] : [])) : [];
  } catch {
    return [];
  }
}

/** The scanned commit in a temporary index, to try patches on. */
class TrialTree {
  private readonly dir = mkdtempSync(join(tmpdir(), "vuln-bot-index-"));
  private readonly env: NodeJS.ProcessEnv;
  private readonly checkout: string;
  private readonly sha: string;

  constructor(checkout: string, sha: string) {
    this.checkout = checkout;
    this.sha = sha;
    this.env = { ...process.env, GIT_INDEX_FILE: join(this.dir, "index") };
    this.load(sha);
  }

  load(tree: string): void {
    git(this.checkout, ["read-tree", tree], { env: this.env });
  }

  save(): string {
    return git(this.checkout, ["write-tree"], { env: this.env }).stdout.trim();
  }

  /**
   * Merge the patch in; false when it conflicts, and the index is then not
   * usable until the next `load`. Three-way, because Dependabot's PRs often
   * share the same clean-up of a lockfile, which a second plain apply refuses.
   */
  apply(patch: string): boolean {
    return git(this.checkout, ["apply", "--cached", "--3way", "-"], { input: patch, allowFail: true, env: this.env }).status === 0;
  }

  readonly read = (path: string): string | undefined => {
    const r = git(this.checkout, ["show", `:${path}`], { allowFail: true, env: this.env });
    return r.status === 0 ? r.stdout : undefined;
  };

  diff(): string {
    return git(this.checkout, ["diff", "--cached", "--no-ext-diff", "--no-textconv", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", this.sha], { env: this.env }).stdout;
  }

  remove(): void {
    rmSync(this.dir, { recursive: true, force: true });
  }
}

function withTree<T>(checkout: string, sha: string, use: (tree: TrialTree) => T): T {
  const tree = new TrialTree(checkout, sha);
  try {
    return use(tree);
  } finally {
    tree.remove();
  }
}

export interface FoundUpdates {
  updates: Map<string, DependabotUpdate>;
  /** The diff of each PR that an update uses. */
  diffs: Map<number, string>;
  /** Why an ID with a candidate PR is not taken from it. */
  notes: Record<string, string>;
}

/** The IDs that Dependabot's open PRs fix on the scanned commit, each tried on its own. */
export async function findUpdates(repo: Repo, checkout: string, sha: string, findings: readonly Finding[]): Promise<FoundUpdates> {
  const out: FoundUpdates = { updates: new Map(), diffs: new Map(), notes: {} };
  const wanted = findings.filter((f) => (f.dependabot?.vulnerable?.length ?? 0) > 0);
  if (wanted.length === 0) return out;

  const pulls: Array<{ number: number; packages: Set<string> }> = [];
  for (const p of await repo.listDependabotPulls()) pulls.push({ number: p.number, packages: new Set(p.messages.flatMap(updatedPackages)) });
  pulls.sort((a, b) => a.number - b.number);

  const loaded = new Map<number, { diff: string; paths: string[] } | string>();
  const load = async (number: number) => {
    let x = loaded.get(number);
    if (x === undefined) {
      const diff = await repo.pullDiff(number);
      try {
        const paths = Buffer.byteLength(diff, "utf8") >= MAX_PATCH_BYTES ? undefined : patchPaths(diff, checkout);
        x = paths === undefined ? "its diff is too large" : paths.some((p) => /^\.github(\/|$)/i.test(p)) ? "it changes .github/" : { diff, paths };
      } catch (e) {
        x = `its diff cannot be read: ${errorText(e)}`;
      }
      loaded.set(number, x);
    }
    return x;
  };

  for (const f of wanted) {
    const ranges = f.dependabot!.vulnerable!;
    const use: number[] = [];
    const files = new Set<string>();
    for (const p of pulls.filter((x) => ranges.some((r) => x.packages.has(r.package)))) {
      const x = await load(p.number);
      if (typeof x === "string") out.notes[f.id] = `Dependabot's PR ${p.number} is not used: ${x}`;
      else if (x.paths.some((path) => ranges.some((r) => r.manifest === path))) {
        use.push(p.number);
        for (const path of x.paths) files.add(path);
      }
    }
    if (use.length === 0) continue;
    const diffs = use.map((n) => (loaded.get(n) as { diff: string }).diff);
    const result = withTree(checkout, sha, (tree): DependabotUpdate | string => {
      const before = checkRanges(tree.read, ranges);
      if (before === undefined) return "vuln-bot cannot read the versions in its manifest";
      if (before.vulnerable.length === 0) return "the scanned commit has no version in the vulnerable range";
      if (!diffs.every((d) => tree.apply(d))) return "its diff does not apply to the scanned commit";
      const after = checkRanges(tree.read, ranges);
      if (after === undefined) return "vuln-bot cannot read the versions in its manifest";
      if (after.vulnerable.length > 0) return `it leaves ${after.vulnerable.join(", ")}`;
      return { prs: use, from: before.vulnerable.join(", "), to: after.versions.join(", ") || "removed", files: [...files].sort() };
    });
    if (typeof result === "string") {
      out.notes[f.id] = `Dependabot's PR ${use.join(", ")} is not used: ${result}`;
      continue;
    }
    delete out.notes[f.id];
    out.updates.set(f.id, result);
    use.forEach((n, i) => out.diffs.set(n, diffs[i]!));
  }
  return out;
}

export interface CombinedUpdates {
  findings: Finding[];
  /** One patch with every update that is kept; "" when there is none. */
  patch: string;
  /** Updates that do not work together with the others. */
  dropped: Record<string, string>;
}

const withoutUpdate = (f: Finding): Finding => {
  const { update: _, ...dependabot } = f.dependabot!;
  return { ...f, dependabot };
};

/**
 * The fix work's updates as one patch. Two PRs may change the same lines of
 * a lockfile: the later one is then dropped, and its ID goes to the agent,
 * or waits for the next run when it is below the threshold.
 */
export function combineUpdates(checkout: string, sha: string, fix: readonly Finding[], diffs: ReadonlyMap<number, string>, severity: Severity): CombinedUpdates {
  const dropped: Record<string, string> = {};
  if (!fix.some((f) => f.dependabot?.update !== undefined)) return { findings: [...fix], patch: "", dropped };
  return withTree(checkout, sha, (tree) => {
    const applied = new Set<number>();
    const cleared = (f: Finding) => checkRanges(tree.read, f.dependabot!.vulnerable!)?.vulnerable.length === 0;
    for (const f of fix) {
      if (f.dependabot?.update === undefined) continue;
      const more = f.dependabot.update.prs.filter((n) => !applied.has(n));
      const before = tree.save();
      if (more.every((n) => tree.apply(diffs.get(n) ?? "")) && cleared(f)) {
        for (const n of more) applied.add(n);
      } else {
        tree.load(before);
        dropped[f.id] = `Dependabot's PR ${f.dependabot.update.prs.join(", ")} does not apply together with the other updates`;
      }
    }
    const findings = fix.flatMap((f) => {
      if (f.dependabot?.update === undefined) return [f];
      if (dropped[f.id] === undefined && !cleared(f)) dropped[f.id] = "another update brings a vulnerable version back";
      if (dropped[f.id] === undefined) return [f];
      return atLeast(f.severity, severity) ? [withoutUpdate(f)] : [];
    });
    return { findings, patch: findings.some((f) => f.dependabot?.update !== undefined) ? tree.diff() : "", dropped };
  });
}

/** The number at the end of a Dependabot alert's URL. */
export function alertNumber(url: string): number | undefined {
  const m = /\/security\/dependabot\/(\d+)$/.exec(url);
  return m ? Number(m[1]) : undefined;
}

/** Tell the agent why Dependabot made no PR, for the fix work that is left for it. */
export function withErrors(findings: readonly Finding[], errors: ReadonlyMap<number, string>): Finding[] {
  return findings.map((f) => {
    if (f.dependabot === undefined || f.dependabot.update !== undefined) return f;
    const texts = new Set(f.dependabot.alerts.flatMap((u) => errors.get(alertNumber(u) ?? 0) ?? []));
    return texts.size === 0 ? f : { ...f, dependabot: { ...f.dependabot, error: [...texts].join("\n\n").slice(0, MAX_ERROR) } };
  });
}
