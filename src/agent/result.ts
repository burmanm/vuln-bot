/**
 * Reading the agent's result (item 27). The final text may contain other
 * fenced blocks (a ```diff of the change, say), so the fences are walked in
 * order, each opening paired with its matching close as review-bot's
 * markdown.ts `readBlocks` does, and the last block whose info string is
 * `json` is taken and checked against `FixResult`.
 */
import { Value } from "typebox/value";
import { canonicalId, FixResult, schemaErrors } from "../core/schemas.ts";

interface Fenced {
  info: string;
  content: string;
}

/** Top-level fenced code blocks, in order (CommonMark fence rules, no containers). */
export function fencedBlocks(text: string): Fenced[] {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const out: Fenced[] = [];
  for (let i = 0; i < lines.length; i++) {
    const open = /^( {0,3})(`{3,}|~{3,})(.*)$/.exec(lines[i]!);
    if (!open || (open[2]![0] === "`" && open[3]!.includes("`"))) continue;
    const fence = open[2]!;
    const info = /^\S*/.exec(open[3]!.trim())![0].toLowerCase();
    const content: string[] = [];
    let j = i + 1;
    for (; j < lines.length; j++) {
      const close = /^ {0,3}(`{3,}|~{3,})[ \t]*$/.exec(lines[j]!);
      if (close && close[1]![0] === fence[0] && close[1]!.length >= fence.length) break;
      content.push(lines[j]!);
    }
    out.push({ info, content: content.join("\n") });
    i = j;
  }
  return out;
}

export function extractResult(finalText: string): FixResult | { error: string } {
  const block = fencedBlocks(finalText)
    .filter((b) => b.info === "json")
    .at(-1);
  if (block === undefined) return { error: "there is no ```json block" };
  let data: unknown;
  try {
    data = JSON.parse(block.content);
  } catch (e) {
    return { error: `the last json block is not valid JSON (${e instanceof Error ? e.message : String(e)})` };
  }
  if (!Value.Check(FixResult, data)) return { error: `the last json block does not match the result format: ${schemaErrors(FixResult, data)}` };
  return { results: data.results.map((r) => ({ ...r, id: canonicalId(r.id) })) };
}

/**
 * The result checked against the requested IDs: an ID that was not
 * requested (or is listed twice) is an error; a requested ID with no entry
 * is reported in `missingIds` (it becomes `not-fixed`, "no status") and
 * does not reject the whole result.
 */
export function checkClaims(result: FixResult, requestedIds: readonly string[]): { errors: string[]; missingIds: string[] } {
  const requested = new Set(requestedIds.map(canonicalId));
  const seen = new Set<string>();
  const errors: string[] = [];
  for (const r of result.results) {
    const id = canonicalId(r.id);
    if (!requested.has(id)) errors.push(`${id} was not requested`);
    else if (seen.has(id)) errors.push(`${id} is listed more than once`);
    seen.add(id);
  }
  return { errors, missingIds: [...requested].filter((id) => !seen.has(id)) };
}
