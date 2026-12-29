/**
 * Release lines (item 48, I-5, I-6): which newer tags or chart versions may
 * replace a shipped image's version. Pure, no I/O.
 *
 * - A tag is `<prefix><major>.<minor>.<patch><variant>`. A candidate has the
 *   current tag's prefix and variant exactly, which drops prereleases,
 *   floating tags and other variants (`-ubi`, `-slim`) in one rule.
 * - Order is by version number, never by date: Grafana 12.4.17 may be
 *   published after 13.0.0.
 * - The patch tier stays on major.minor, the minor tier on major. A major
 *   release is only ever named, never chosen.
 */

export interface Tag {
  prefix: string;
  major: number;
  minor: number;
  patch: number;
  variant: string;
}

const DEFAULT_TAG = /^(?<prefix>v?)(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?<variant>(?:[-+_.].*)?)$/;

/** The tag's parts, or undefined when it is not a version. A custom pattern names its groups; `prefix`, `patch` and `variant` may be missing. */
export function parseTag(tag: string, pattern?: string): Tag | undefined {
  const g = (pattern !== undefined ? new RegExp(`^(?:${pattern})$`) : DEFAULT_TAG).exec(tag)?.groups;
  if (g?.major === undefined || g.minor === undefined) return undefined;
  const t = { prefix: g.prefix ?? "", major: Number(g.major), minor: Number(g.minor), patch: Number(g.patch ?? 0), variant: g.variant ?? "" };
  return [t.major, t.minor, t.patch].every(Number.isSafeInteger) ? t : undefined;
}

export function compareVersions(a: Tag, b: Tag): number {
  return a.major - b.major || a.minor - b.minor || a.patch - b.patch;
}

export interface Candidate {
  tag: string;
  /** The chart version that carries it, for a chart update. */
  chart?: string;
}

export interface Candidates {
  patch?: Candidate;
  minor?: Candidate;
  /** For information only (I-6). */
  newestMajor?: string;
}

function pick(current: Tag, all: ReadonlyArray<Candidate & { version: Tag }>): Candidates {
  const newer = all
    .filter(({ version: v }) => v.prefix === current.prefix && v.variant === current.variant && compareVersions(v, current) > 0)
    .sort((a, b) => compareVersions(b.version, a.version));
  const strip = (c: (Candidate & { version: Tag }) | undefined): Candidate | undefined => (c === undefined ? undefined : { tag: c.tag, ...(c.chart !== undefined ? { chart: c.chart } : {}) });
  const patch = strip(newer.find(({ version: v }) => v.major === current.major && v.minor === current.minor));
  const minor = strip(newer.find(({ version: v }) => v.major === current.major && v.minor > current.minor));
  const newestMajor = newer.find(({ version: v }) => v.major > current.major)?.tag;
  return { ...(patch ? { patch } : {}), ...(minor ? { minor } : {}), ...(newestMajor !== undefined ? { newestMajor } : {}) };
}

/** The newest tag of each tier; empty when the current tag is not a version. */
export function candidates(currentTag: string, tags: readonly string[], pattern?: string): Candidates {
  const current = parseTag(currentTag, pattern);
  if (current === undefined) return {};
  return pick(current, tags.flatMap((tag) => {
    const version = parseTag(tag, pattern);
    return version === undefined ? [] : [{ tag, version }];
  }));
}

export interface ChartVersion {
  version: string;
  appVersion: string;
}

const formatTag = (t: Tag): string => `${t.prefix}${t.major}.${t.minor}.${t.patch}${t.variant}`;

/**
 * The same over chart versions, whose `appVersion` sets the image tag. Only
 * releases newer than the current chart, on its major. For one app version,
 * the highest chart version that carries it.
 */
export function chartCandidates(currentTag: string, currentChart: string, index: readonly ChartVersion[]): Candidates {
  const current = parseTag(currentTag);
  const chart = parseTag(currentChart);
  if (current === undefined || chart === undefined) return {};
  const all = index
    .flatMap((c) => {
      const v = parseTag(c.version);
      const app = parseTag(c.appVersion.trim());
      if (v === undefined || v.variant !== "" || app === undefined || app.variant !== "") return [];
      if (v.major !== chart.major || compareVersions(v, chart) <= 0) return [];
      const version = { ...app, prefix: current.prefix, variant: current.variant };
      return [{ tag: formatTag(version), chart: c.version, version, chartVersion: v }];
    })
    .sort((a, b) => compareVersions(b.chartVersion, a.chartVersion));
  return pick(current, all.map(({ tag, chart: c, version }) => ({ tag, chart: c, version })));
}

/**
 * Whether a scanned candidate is worth taking (I-7): it clears at least one
 * of the current IDs and adds none. What it clears and what stays are kept,
 * since an image update rarely clears everything.
 */
export function judge(current: ReadonlySet<string>, candidate: ReadonlySet<string>): { ok: boolean; clears: string[]; adds: string[]; remaining: number } {
  const clears = [...current].filter((id) => !candidate.has(id)).sort();
  const adds = [...candidate].filter((id) => !current.has(id)).sort();
  return { ok: clears.length > 0 && adds.length === 0, clears, adds, remaining: candidate.size };
}
