/**
 * Image updates made and checked by plain code (item 53, I-9): a tag pinned
 * in a YAML file or in a list of image references. Only the tag's own
 * characters change, so comments and layout stay. No model is involved.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { isScalar, parse, parseDocument } from "yaml";
import type { ImageInfo, ImageTarget, TagLocation } from "../core/schemas.ts";
import { parseRef } from "../sources/images.ts";

export class EditError extends Error {
  override name = "EditError";
}

interface Pin {
  start: number;
  end: number;
  tag: string;
}

/** The pinned tags at a location: a YAML scalar that is the tag or ends in `:<tag>`, or every line naming the image. */
export function findPins(text: string, location: TagLocation, repository: string): Pin[] {
  if (location.path !== undefined) {
    const doc = parseDocument(text, { logLevel: "silent" });
    if (doc.errors.length > 0) throw new EditError(`${location.file} is not valid YAML: ${doc.errors[0]!.message.split("\n")[0]}`);
    const node = doc.getIn(location.path.split("."), true);
    if (!isScalar(node) || !node.range) throw new EditError(`${location.file} has no value at ${location.path}`);
    // The source text, not the parsed value: an unquoted 1.30 parses as the number 1.3.
    const [start, end] = node.range;
    const m = /^(["']?)(.*)\1$/s.exec(text.slice(start, end))!;
    const tagAt = m[2]!.lastIndexOf(":") + 1;
    return [{ start: start + m[1]!.length + tagAt, end: start + m[1]!.length + m[2]!.length, tag: m[2]!.slice(tagAt) }];
  }
  const pins: Pin[] = [];
  let at = 0;
  for (const line of text.split("\n")) {
    const ref = parseRef(line.trim());
    if (ref !== undefined && ref.repository === repository && !line.includes("@")) {
      const end = at + line.trimEnd().length;
      pins.push({ start: end - ref.tag.length, end, tag: ref.tag });
    }
    at += line.length + 1;
  }
  return pins;
}

/** Write the target's tag at every declared location, or change nothing and throw. Returns the changed files. */
export function applyTagTarget(checkout: string, image: ImageInfo, target: ImageTarget): string[] {
  if (target.tags.length === 0) throw new EditError("no place is declared where the tag is pinned");
  const texts = new Map<string, string>();
  for (const location of target.tags) {
    const text = texts.get(location.file) ?? readFileSync(join(checkout, location.file), "utf8");
    const pins = findPins(text, location, image.repository).filter((p) => p.tag === target.from);
    if (pins.length !== 1) throw new EditError(`${location.file}${location.path !== undefined ? ` at ${location.path}` : ""} pins ${target.from} ${pins.length} times, not once`);
    texts.set(location.file, text.slice(0, pins[0]!.start) + target.to + text.slice(pins[0]!.end));
  }
  for (const [file, text] of texts) writeFileSync(join(checkout, file), text);
  return [...texts.keys()];
}

/** What is still wrong after the agent said an image target is done; undefined when it is as asked. */
export function checkTarget(checkout: string, image: ImageInfo, target: ImageTarget): string | undefined {
  try {
    if (target.chart !== undefined) {
      const { file, dependency, to } = target.chart;
      const chart = parse(readFileSync(join(checkout, file), "utf8")) as { dependencies?: Array<{ name?: unknown; alias?: unknown; version?: unknown }> } | null;
      const version = (chart?.dependencies ?? []).find((d) => (d.alias ?? d.name) === dependency)?.version;
      if (version !== to) return `${file} has ${dependency} ${String(version)}, not ${to}`;
    }
    for (const location of target.tags) {
      let pins: Pin[];
      try {
        pins = findPins(readFileSync(join(checkout, location.file), "utf8"), location, image.repository);
      } catch (e) {
        // With the chart moved, a pin may rightly be gone.
        if (e instanceof EditError && target.chart !== undefined) continue;
        throw e;
      }
      if (target.chart === undefined && !pins.some((p) => p.tag === target.to)) return `${location.file} does not pin ${target.to}`;
      if (pins.some((p) => p.tag === target.from)) return `${location.file} still pins ${target.from}`;
      if (location.path !== undefined && pins[0]!.tag !== target.to) return `${location.file} pins ${pins[0]!.tag} at ${location.path}, not ${target.to}`;
    }
    return undefined;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}
