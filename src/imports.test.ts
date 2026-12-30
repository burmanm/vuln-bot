/**
 * Module boundaries (G-8, design: "Ecosystems and finding sources"):
 * - src/core/ imports nothing from pi, GitHub or Node's process APIs;
 * - the planner and the publish stage import nothing from src/sources/ or
 *   src/ecosystems/, so a new input or ecosystem does not touch them.
 * Imports are followed transitively within the repository.
 */
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const SRC = dirname(fileURLToPath(import.meta.url));
const ROOT = dirname(SRC);

function importsOf(file: string): string[] {
  const text = readFileSync(file, "utf8");
  return [...text.matchAll(/^\s*(?:import|export)\s[^;]*?from\s+["']([^"']+)["']|^\s*import\s+["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/gm)].map((m) => (m[1] ?? m[2] ?? m[3])!);
}

/** Every module reachable from `file`: repository files as paths relative to the root, packages as names. */
function closure(file: string): Set<string> {
  const seen = new Set<string>();
  const todo = [resolve(file)];
  while (todo.length > 0) {
    const current = todo.pop()!;
    for (const spec of importsOf(current)) {
      if (spec.startsWith(".")) {
        const target = resolve(dirname(current), spec);
        const key = relative(ROOT, target);
        if (seen.has(key)) continue;
        seen.add(key);
        if (existsSync(target)) todo.push(target);
      } else {
        seen.add(spec);
      }
    }
  }
  return seen;
}

const FORBIDDEN_IN_CORE = [/^@earendil-works\//, /^node:child_process$/, /^node:process$/, /^child_process$/, /^process$/, /(^|\/)src\/github\//, /(^|\/)pi-vuln\//];

test("src/core/ imports nothing from pi, GitHub or Node's process APIs", () => {
  const core = join(SRC, "core");
  const files = readdirSync(core).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && f !== "markdown-testing.ts");
  assert.ok(files.includes("planner.ts"));
  for (const f of files) {
    for (const dep of closure(join(core, f))) {
      for (const re of FORBIDDEN_IN_CORE) assert.doesNotMatch(dep, re, `src/core/${f} reaches ${dep}`);
      if (dep.startsWith("src/")) assert.match(dep, /^src\/core\//, `src/core/${f} reaches ${dep} outside core`);
    }
  }
});

test("the planner and the publish stage import nothing from src/sources/ or src/ecosystems/", () => {
  for (const f of ["src/core/planner.ts", "src/stages/publish.ts", "src/stages/correct.ts"]) {
    const file = join(ROOT, f);
    if (!existsSync(file)) continue; // publish.ts arrives in phase 4.
    for (const dep of closure(file)) {
      assert.doesNotMatch(dep, /^src\/(sources|ecosystems)\//, `${f} reaches ${dep}`);
    }
  }
});
