/** A registry and scanner for tests: images map to the High IDs their scan finds. Not imported by production code. */
import { readFileSync, writeFileSync } from "node:fs";
import type { ImageTools } from "../sources/image-tools.ts";
import type { ChartVersion } from "../core/release-line.ts";

export interface FakeImageTools extends ImageTools {
  scanned: string[];
}

/** `images`: `<full repository>:<tag>` to its IDs, "none" for exit 128, or "error" for a failed scan. */
export function fakeImageTools(images: Record<string, string[] | "none" | "error">, charts: Record<string, ChartVersion[]> = {}): FakeImageTools {
  const names = Object.keys(images);
  const digest = (ref: string) => `sha256:${names.indexOf(ref).toString(16).padStart(64, "0")}`;
  const scanned: string[] = [];
  return {
    scanned,
    async digest(ref) {
      return names.includes(ref) ? digest(ref) : undefined;
    },
    async pull(ref, file) {
      const name = names.find((n) => ref === `${n.slice(0, n.lastIndexOf(":"))}@${digest(n)}`);
      if (name === undefined) throw new Error(`unknown ${ref}`);
      writeFileSync(file, name);
    },
    async scan(archive, report) {
      const name = readFileSync(archive, "utf8");
      scanned.push(name);
      const ids = images[name]!;
      if (ids === "error") return 127;
      if (ids === "none") return 128;
      writeFileSync(report, JSON.stringify({ results: ids.length === 0 ? [] : [{ packages: [{ package: { name: "openssl", version: "3.0.13" }, vulnerabilities: ids.map((id) => ({ id })), groups: ids.map((id) => ({ ids: [id], max_severity: "7.5" })) }] }] }));
      return ids.length === 0 ? 0 : 1;
    },
    async tags(repository) {
      return names.filter((n) => n.startsWith(`${repository}:`)).map((n) => n.slice(repository.length + 1));
    },
    async charts(url, name) {
      const c = charts[`${url} ${name}`];
      if (c === undefined) throw new Error(`no chart ${name} at ${url}`);
      return c;
    },
  };
}
