/**
 * The image source (item 50, design: "Image findings"): the images a
 * repository ships into Findings, one per image version (I-3).
 *
 * 1. The repository lists its images (I-2); those it builds itself are
 *    skipped (I-12).
 * 2. Each image is pulled by digest and scanned.
 * 3. For an image with an ID at or above the threshold, its component says
 *    how a patch or minor release is made (I-8). The newest release of each
 *    tier is scanned, patch first, and the first that clears an ID and adds
 *    none is the target (I-6, I-7). At most two candidates per image.
 *
 * It fails closed: an image that cannot be pulled or scanned makes the scan
 * unusable, since its issue would be closed otherwise (I-1). A candidate
 * that cannot be looked up only means that the image has no target.
 */
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse } from "yaml";
import { type Candidates, candidates, chartCandidates, judge, parseTag } from "../core/release-line.ts";
import { atLeast, canonicalId, type Finding, type ImageComponent, type ImageInfo, type ImagesConfig, type ImageTarget, type ImageVulnerability, IMAGE_ID_PREFIX, type Severity } from "../core/schemas.ts";
import { errorText } from "../stages/context.ts";
import type { ImageTools } from "./image-tools.ts";
import { type ImageScan, readOsv } from "./osv.ts";

export interface ImageRef {
  /** As the repository lists it. */
  ref: string;
  /** With the registry spelled out: `docker.io/library/nginx`. */
  repository: string;
  tag: string;
}

/** A repository with its registry, as Docker reads short names. */
export function fullRepository(repository: string): string {
  const parts = repository.split("/");
  const registry = parts.length > 1 && (/[.:]/.test(parts[0]!) || parts[0] === "localhost") ? parts.shift()! : "docker.io";
  const path = registry === "docker.io" && parts.length === 1 ? ["library", ...parts] : parts;
  return [registry === "index.docker.io" ? "docker.io" : registry, ...path].join("/");
}

export function parseRef(ref: string): ImageRef | undefined {
  const m = /^([A-Za-z0-9][A-Za-z0-9._:/-]*?):([A-Za-z0-9_][A-Za-z0-9._-]{0,127})(?:@sha256:[0-9a-f]{64})?$/.exec(ref);
  return m === null || m[2]!.includes("/") ? undefined : { ref, repository: fullRepository(m[1]!), tag: m[2]! };
}

/** The image list: one reference per line; blank lines and `#` comments are dropped. Throws on anything else. */
export function readImageList(path: string): ImageRef[] {
  const out = new Map<string, ImageRef>();
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const text = line.trim();
    if (text === "" || text.startsWith("#")) continue;
    const ref = parseRef(text);
    if (ref === undefined) throw new Error(`not an image reference with a tag: ${JSON.stringify(text.slice(0, 200))}`);
    const key = `${ref.repository}:${ref.tag}`;
    if (!out.has(key)) out.set(key, ref);
  }
  if (out.size === 0) throw new Error("the image list is empty");
  return [...out.values()];
}

export interface ImagesResult {
  usable: true;
  findings: Finding[];
  /** For the run record. */
  images: Array<{ ref: string; digest: string; component: string | null; vulnerabilities: number; atThreshold: number; unscored: number; candidates: string[]; outcome: string }>;
  skipped: string[];
}
export type ImageScanResult = ImagesResult | { usable: false; reason: string };

export interface ScanImagesInput {
  list: string;
  checkout: string;
  config: ImagesConfig;
  threshold: Severity;
  tools: ImageTools;
  log?: (line: string) => void;
  /** Images scanned at the same time. */
  parallel?: number;
}

interface Scanned extends ImageScan {
  digest: string;
}

export async function scanImages(input: ScanImagesInput): Promise<ImageScanResult> {
  const { config, tools } = input;
  const log = input.log ?? (() => {});
  let refs: ImageRef[];
  try {
    refs = readImageList(input.list);
  } catch (e) {
    return { usable: false, reason: `the image list is not usable: ${errorText(e)}` };
  }
  const skip = new Set((config.skip ?? []).map(fullRepository));
  const skipped = refs.filter((r) => skip.has(r.repository));
  const scanned = refs.filter((r) => !skip.has(r.repository));
  const components = new Map<string, { name: string; c: ImageComponent }>();
  for (const [name, c] of Object.entries(config.components ?? {})) for (const i of c.images) components.set(fullRepository(i), { name, c });

  const work = mkdtempSync(join(tmpdir(), "vuln-bot-images-"));
  let files = 0;
  const scan = async (ref: ImageRef): Promise<Scanned | undefined> => {
    const digest = await tools.digest(`${ref.repository}:${ref.tag}`);
    if (digest === undefined) return undefined;
    const base = join(work, String(files++));
    try {
      await tools.pull(`${ref.repository}@${digest}`, `${base}.tar`);
      const code = await tools.scan(`${base}.tar`, `${base}.json`);
      return { digest, ...readOsv(`${base}.json`, code) };
    } finally {
      rmSync(`${base}.tar`, { force: true });
      rmSync(`${base}.json`, { force: true });
    }
  };

  const failures: string[] = [];
  const findings: Finding[] = [];
  const record: ImagesResult["images"] = [];
  const ids = imageIds(scanned);
  const one = async (ref: ImageRef): Promise<void> => {
    let current: Scanned;
    try {
      const s = await scan(ref);
      if (s === undefined) throw new Error("the registry does not have it");
      current = s;
    } catch (e) {
      failures.push(`${ref.ref}: ${errorText(e)}`);
      log(`${ref.ref}: failed: ${errorText(e)}`);
      return;
    }
    const component = components.get(ref.repository);
    const serious = current.vulnerabilities.filter((v) => atLeast(v.severity, input.threshold));
    const tried: string[] = [];
    const found = serious.length === 0 ? {} : await findTarget(ref, component?.c, serious, tried);
    record.push({ ref: ref.ref, digest: current.digest, component: component?.name ?? null, vulnerabilities: current.vulnerabilities.length, atThreshold: serious.length, unscored: current.unscored, candidates: tried, outcome: found.target !== undefined ? `update to ${found.target.to}` : (found.noTarget ?? "nothing at the threshold") });
    log(`${ref.ref}: ${serious.length} at or above ${input.threshold}${found.target !== undefined ? `, update to ${found.target.to}` : ""}`);
    if (serious.length === 0) return;
    findings.push(toFinding(ids.get(ref)!, { ref: ref.ref, repository: ref.repository, tag: ref.tag, digest: current.digest, ...(component !== undefined ? { component: component.name } : {}), vulnerabilities: serious, ...found }));
  };

  const findTarget = async (ref: ImageRef, c: ImageComponent | undefined, serious: readonly ImageVulnerability[], tried: string[]): Promise<{ target?: ImageTarget; noTarget?: string }> => {
    if (c === undefined) return { noTarget: "no component is declared for this image in vulnBot.images" };
    if (c.patch === "none" && c.minor === "none") return { noTarget: `it is not updated in this repository${c.note !== undefined ? `: ${c.note}` : ""}` };
    if (parseTag(ref.tag, c.tagPattern) === undefined) return { noTarget: `its tag ${ref.tag} is not a version that newer tags can be compared with` };
    const before = new Set(serious.map((v) => v.id));
    const why: string[] = [];
    const newestMajors: string[] = [];
    const lookups = new Map<string, Promise<{ found: Candidates; chartFrom?: string }>>();
    const lookup = (way: "tag" | "chart") => {
      let p = lookups.get(way);
      if (p === undefined) {
        p = way === "tag" ? tools.tags(ref.repository).then((tags) => ({ found: candidates(ref.tag, tags, c.tagPattern) })) : chartLookup(ref, c);
        lookups.set(way, p);
      }
      return p;
    };
    const chartLookup = async (r: ImageRef, comp: ImageComponent) => {
      const dep = readDependency(input.checkout, comp.chart!);
      return { found: chartCandidates(r.tag, dep.version, await tools.charts(dep.repository, dep.name)), chartFrom: dep.version };
    };
    for (const level of ["patch", "minor"] as const) {
      const way = c[level];
      if (way === "none") continue;
      try {
        const { found, chartFrom } = await lookup(way);
        if (found.newestMajor !== undefined) newestMajors.push(found.newestMajor);
        const candidate = found[level];
        if (candidate === undefined) {
          why.push(`there is no newer ${level} release${way === "chart" ? " in its chart" : ""}`);
          continue;
        }
        tried.push(candidate.tag);
        const s = await scan({ ref: "", repository: ref.repository, tag: candidate.tag });
        if (s === undefined) {
          why.push(`${candidate.tag} is not in the registry`);
          continue;
        }
        const verdict = judge(before, new Set(s.vulnerabilities.filter((v) => atLeast(v.severity, input.threshold)).map((v) => v.id)));
        if (!verdict.ok) {
          why.push(verdict.clears.length === 0 ? `${candidate.tag} clears none of them` : `${candidate.tag} clears ${verdict.clears.length} but adds ${verdict.adds.slice(0, 5).join(", ")}`);
          continue;
        }
        return {
          target: {
            from: ref.tag,
            to: candidate.tag,
            level,
            via: way,
            edit: way === "chart" ? "agent" : (c.edit ?? "plain"),
            tags: c.tags ?? [],
            ...(way === "chart" ? { chart: { ...c.chart!, from: chartFrom!, to: candidate.chart! } } : {}),
            digest: s.digest,
            clears: verdict.clears,
            remaining: verdict.remaining,
          },
        };
      } catch (e) {
        why.push(`the ${level} release could not be checked (${errorText(e)})`);
      }
    }
    return { noTarget: `${why.join("; ")}${newestMajors.length > 0 ? `. The newest major release is ${newestMajors[0]}, which vuln-bot does not choose` : ""}` };
  };

  try {
    const queue = [...scanned];
    await Promise.all(
      Array.from({ length: Math.max(1, input.parallel ?? 3) }, async () => {
        for (let next = queue.shift(); next !== undefined; next = queue.shift()) await one(next);
      }),
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  if (failures.length > 0) return { usable: false, reason: `${failures.length} image(s) could not be scanned: ${failures.sort().join("; ")}` };
  const byId = (a: Finding, b: Finding) => (a.id < b.id ? -1 : 1);
  return { usable: true, findings: findings.sort(byId), images: record.sort((a, b) => (a.ref < b.ref ? -1 : 1)), skipped: skipped.map((r) => r.ref) };
}

/** `IMAGE:<NAME>:<TAG>`; the name is the repository's last part, with a short hash when two repositories share it. */
export function imageIds(refs: readonly ImageRef[]): Map<ImageRef, string> {
  const name = (r: ImageRef) => r.repository.split("/").at(-1)!;
  const repositories = new Map<string, Set<string>>();
  for (const r of refs) repositories.set(name(r), (repositories.get(name(r)) ?? new Set()).add(r.repository));
  return new Map(refs.map((r) => {
    const hash = repositories.get(name(r))!.size > 1 ? `-${createHash("sha256").update(r.repository).digest("hex").slice(0, 6)}` : "";
    return [r, canonicalId(`${IMAGE_ID_PREFIX}${name(r)}${hash}:${r.tag}`)];
  }));
}

/** The chart dependency: named by its alias when it has one. */
function readDependency(checkout: string, chart: { file: string; dependency: string }): { name: string; version: string; repository: string } {
  const data = parse(readFileSync(join(checkout, chart.file), "utf8")) as { dependencies?: Array<{ name?: unknown; alias?: unknown; version?: unknown; repository?: unknown }> } | null;
  const dep = (data?.dependencies ?? []).find((d) => (d.alias ?? d.name) === chart.dependency);
  if (dep === undefined) throw new Error(`${chart.file} has no dependency ${chart.dependency}`);
  const repository = String(dep.repository ?? "");
  if (!repository.startsWith("https://")) throw new Error(`the chart repository ${repository || "(none)"} is not an https one, which is all this version reads`);
  return { name: String(dep.name), version: String(dep.version), repository };
}

function toFinding(id: string, image: ImageInfo): Finding {
  const worst = image.vulnerabilities[0]!;
  const t = image.target;
  return {
    id,
    severity: worst.severity,
    score: worst.score,
    url: "",
    description: "",
    published: "",
    libraries: [],
    fix: { available: t !== undefined, text: t === undefined ? "" : `${image.repository} ${t.to}${t.chart !== undefined ? ` (chart ${t.chart.dependency} ${t.chart.to})` : ""}`, url: "" },
    image,
  };
}
