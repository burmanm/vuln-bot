/**
 * GitHub's vulnerable version ranges (`>= 7.0.0, < 7.8.6`), as Dependabot
 * alerts give them. Pure. Anything that does not read gives undefined, so
 * the caller can say "cannot tell" instead of guessing.
 */

interface Version {
  numbers: number[];
  pre: string[];
}

function parseVersion(text: string): Version | undefined {
  const m = /^v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(text.trim());
  if (!m) return undefined;
  const numbers = m[1]!.split(".").map(Number);
  return numbers.every(Number.isSafeInteger) ? { numbers, pre: m[2]?.split(".") ?? [] } : undefined;
}

function comparePre(a: string[], b: string[]): number {
  // A prerelease comes before its release.
  if (a.length === 0 || b.length === 0) return b.length - a.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const [x, y] = [a[i], b[i]];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    const [nx, ny] = [/^\d+$/.test(x), /^\d+$/.test(y)];
    if (nx && ny) return Number(x) - Number(y);
    if (nx !== ny) return nx ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

function compare(a: Version, b: Version): number {
  for (let i = 0; i < Math.max(a.numbers.length, b.numbers.length); i++) {
    const d = (a.numbers[i] ?? 0) - (b.numbers[i] ?? 0);
    if (d !== 0) return d;
  }
  return comparePre(a.pre, b.pre);
}

/** Whether the version is in the range; undefined when either cannot be read. */
export function inRange(version: string, range: string): boolean | undefined {
  const v = parseVersion(version);
  if (v === undefined) return undefined;
  let inside = true;
  for (const part of range.split(",")) {
    const m = /^\s*(<=|>=|<|>|=)\s*(\S+)\s*$/.exec(part);
    const bound = m ? parseVersion(m[2]!) : undefined;
    if (!m || bound === undefined) return undefined;
    const c = compare(v, bound);
    inside &&= { "<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c === 0 }[m[1] as "<"];
  }
  return inside;
}
