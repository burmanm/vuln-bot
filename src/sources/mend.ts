/**
 * The Mend report reader (item 11): `mend dep --export-results` JSON into a
 * ScanResult. It fails closed: a report that is missing, does not parse, is
 * not a non-empty list of project trees, or has a malformed vulnerability
 * entry is not usable, and a run with an unusable scan changes nothing
 * (U-12, CUJ 6).
 *
 * Field use (design: "Data contracts / Finding"):
 * - the ID is `vulnerabilities[].name`, canonical;
 * - severity is `vulnerabilities[].severity` (not `vulnerabilityScoring`),
 *   the highest across all nodes for the ID; score the highest `score`;
 * - libraries are node `name` + `sha1`, deduplicated, with their
 *   `dependencyFile`s made relative to the checkout;
 * - the fix comes from `topFix` entries of type UPGRADE_VERSION with a
 *   non-empty `fixResolution`; `fixResolutionText` is not used.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { canonicalId, type Finding, type Library, type ScanResult, SEVERITIES, type Severity } from "../core/schemas.ts";

interface MendNode {
  name?: unknown;
  sha1?: unknown;
  dependencyFile?: unknown;
  vulnerabilities?: unknown;
  children?: unknown;
}

interface MendVulnerability {
  name?: unknown;
  severity?: unknown;
  score?: unknown;
  url?: unknown;
  description?: unknown;
  publishDate?: unknown;
  topFix?: { type?: unknown; fixResolution?: unknown; url?: unknown } | null;
}

class Malformed extends Error {}

/** Deeper trees than this are refused (a report is a dependency tree, not a cycle). */
const MAX_DEPTH = 200;

const str = (v: unknown): string => (typeof v === "string" ? v : "");

/** `dependencyFile` relative to the checkout root; paths outside it are kept as they are. */
export function relativeTo(path: string, root: string): string {
  const prefix = `${root.replace(/\/+$/, "")}/`;
  return path.startsWith(prefix) ? path.slice(prefix.length) : path;
}

interface Acc {
  id: string;
  severity: Severity;
  score: number;
  url: string;
  description: string;
  published: string;
  libraries: Map<string, { file: string; sha1: string; dependencyFiles: Set<string> }>;
  /** Normalized fixResolution text → topFix url. */
  fixes: Map<string, string>;
  tokens: Set<string>;
}

export function readMend(path: string, checkoutRoot: string, sha: string): ScanResult {
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch (e) {
    return { usable: false, reason: `the Mend report ${path} cannot be read: ${(e as NodeJS.ErrnoException).code ?? String(e)}` };
  }
  let data: unknown;
  try {
    data = JSON.parse(bytes.toString("utf8"));
  } catch (e) {
    return { usable: false, reason: `the Mend report does not parse as JSON: ${e instanceof Error ? e.message : String(e)}` };
  }
  if (!Array.isArray(data) || data.length === 0) {
    return { usable: false, reason: "the Mend report is not a non-empty list of project trees" };
  }
  const byId = new Map<string, Acc>();
  try {
    for (const tree of data) walk(tree, 0, byId, checkoutRoot);
  } catch (e) {
    if (e instanceof Malformed) return { usable: false, reason: `the Mend report is malformed: ${e.message}` };
    throw e;
  }
  const findings = [...byId.values()].map(toFinding).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { usable: true, sha, reportDigest: createHash("sha256").update(bytes).digest("hex"), trees: data.length, findings };
}

function walk(node: unknown, depth: number, byId: Map<string, Acc>, root: string): void {
  if (depth > MAX_DEPTH) throw new Malformed(`the tree is deeper than ${MAX_DEPTH}`);
  if (typeof node !== "object" || node === null || Array.isArray(node)) throw new Malformed("a node is not an object");
  const n = node as MendNode;
  if (n.vulnerabilities !== undefined && n.vulnerabilities !== null) {
    if (!Array.isArray(n.vulnerabilities)) throw new Malformed(`vulnerabilities of ${str(n.name)} is not a list`);
    for (const v of n.vulnerabilities) add(n, v, byId, root);
  }
  if (n.children !== undefined && n.children !== null) {
    if (!Array.isArray(n.children)) throw new Malformed(`children of ${str(n.name)} is not a list`);
    for (const child of n.children) walk(child, depth + 1, byId, root);
  }
}

function add(n: MendNode, raw: unknown, byId: Map<string, Acc>, root: string): void {
  if (typeof raw !== "object" || raw === null) throw new Malformed(`a vulnerability of ${str(n.name)} is not an object`);
  const v = raw as MendVulnerability;
  const id = canonicalId(str(v.name));
  if (id === "") throw new Malformed(`a vulnerability of ${str(n.name)} has no name`);
  const severity = str(v.severity).toLowerCase() as Severity;
  if (!SEVERITIES.includes(severity)) throw new Malformed(`${id} has an unknown severity ${JSON.stringify(v.severity)}`);
  const score = typeof v.score === "number" && Number.isFinite(v.score) ? v.score : 0;

  let acc = byId.get(id);
  if (acc === undefined) {
    acc = { id, severity, score, url: str(v.url), description: str(v.description), published: str(v.publishDate), libraries: new Map(), fixes: new Map(), tokens: new Set() };
    byId.set(id, acc);
  } else if (SEVERITIES.indexOf(severity) > SEVERITIES.indexOf(acc.severity) || (severity === acc.severity && score > acc.score)) {
    // The text fields follow the entry that wins on severity, then score.
    acc.url = str(v.url) || acc.url;
    acc.description = str(v.description) || acc.description;
    acc.published = str(v.publishDate) || acc.published;
  }
  if (SEVERITIES.indexOf(severity) > SEVERITIES.indexOf(acc.severity)) acc.severity = severity;
  if (score > acc.score) acc.score = score;

  const file = str(n.name);
  const sha1 = str(n.sha1);
  const key = `${file}\u0000${sha1}`;
  let lib = acc.libraries.get(key);
  if (lib === undefined) {
    lib = { file, sha1, dependencyFiles: new Set() };
    acc.libraries.set(key, lib);
  }
  const dep = str(n.dependencyFile);
  if (dep !== "") lib.dependencyFiles.add(relativeTo(dep, root));

  const top = v.topFix;
  if (top !== undefined && top !== null && typeof top === "object" && top.type === "UPGRADE_VERSION") {
    const tokens = str(top.fixResolution)
      .split(",")
      .map((t) => t.trim())
      .filter((t) => t !== "");
    if (tokens.length > 0) {
      for (const t of tokens) acc.tokens.add(t);
      const normalized = [...new Set(tokens)].sort().join(", ");
      const url = str(top.url);
      const known = acc.fixes.get(normalized);
      if (known === undefined || (known === "" && url !== "") || (url !== "" && url < known)) acc.fixes.set(normalized, url);
    }
  }
}

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function toFinding(a: Acc): Finding {
  const libraries: Library[] = [...a.libraries.values()]
    .map((l) => ({ file: l.file, sha1: l.sha1, dependencyFiles: [...l.dependencyFiles].sort(byText) }))
    .sort((x, y) => byText(x.file, y.file) || byText(x.sha1, y.sha1));
  const available = a.tokens.size > 0;
  const url = [...a.fixes.entries()].sort((x, y) => byText(x[0], y[0])).find(([, u]) => u !== "")?.[1] ?? "";
  return {
    id: a.id,
    severity: a.severity,
    score: a.score,
    url: a.url,
    description: a.description,
    published: a.published,
    libraries,
    fix: { available, text: [...a.tokens].sort(byText).join(", "), url: available ? url : "" },
  };
}
