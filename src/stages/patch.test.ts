import assert from "node:assert/strict";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { cloneAt, makeRepo, TEST_GIT, writeFiles } from "../testing/git-repo.ts";
import { applyPatch, checkPatch, git, makePatch, MAX_PATCH_BYTES, patchPaths } from "./patch.ts";

const BASE = { "build.gradle": "plugins {}\n", "gradle.properties": "guavaVersion=33.4.8-jre\n", ".gitignore": "build/\n", ".github/workflows/ci.yml": "on: push\n", "docs/old.md": "old\n" };

test("new files are included, ignored build output is not; the patch applies to a fresh checkout", () => {
  const { dir, sha } = makeRepo(BASE);
  writeFiles(dir, { "gradle.properties": "guavaVersion=33.7.2-jre\n", "gradle/libs.versions.toml": "[versions]\n", "build/out.txt": "output\n" });
  const { patch, treeChanged } = makePatch(dir, sha);
  assert.equal(treeChanged, true);
  assert.match(patch, /\+guavaVersion=33\.7\.2-jre/);
  assert.match(patch, /gradle\/libs\.versions\.toml/);
  assert.doesNotMatch(patch, /build\/out\.txt/);
  const fresh = cloneAt(dir, sha);
  assert.deepEqual(checkPatch(patch, fresh), { ok: true });
  applyPatch(patch, fresh);
  assert.equal(readFileSync(join(fresh, "gradle.properties"), "utf8"), "guavaVersion=33.7.2-jre\n");
  assert.match(git(fresh, ["diff", "--cached", "--name-only"]).stdout, /gradle\.properties/);
});

test("no change: an empty patch and treeChanged false", () => {
  const { dir, sha } = makeRepo(BASE);
  writeFiles(dir, { "build/out.txt": "ignored\n" });
  assert.deepEqual(makePatch(dir, sha), { patch: "", treeChanged: false });
});

test("a commit by the agent still diffs against the scanned commit", () => {
  const { dir, sha } = makeRepo(BASE);
  writeFiles(dir, { "gradle.properties": "guavaVersion=33.7.2-jre\n" });
  git(dir, ["add", "-A"]);
  git(dir, [...TEST_GIT, "commit", "-q", "-m", "agent"]);
  assert.match(makePatch(dir, sha).patch, /\+guavaVersion=33\.7\.2-jre/);
});

test("a binary change is refused by git apply --check", () => {
  const { dir, sha } = makeRepo(BASE);
  writeFileSync(join(dir, "lib.jar"), Buffer.from([0, 1, 2, 3, 0, 255, 0]));
  const { patch } = makePatch(dir, sha);
  assert.match(patch, /Binary files/);
  const r = checkPatch(patch, cloneAt(dir, sha));
  assert.equal(r.ok, false);
  assert.equal(r.ok ? "" : r.check, "apply");
});

test("an untracked nested git repository is refused as a gitlink", () => {
  const { dir, sha } = makeRepo(BASE);
  const nested = makeRepo({ "x.txt": "x\n" }).dir;
  renameSync(nested, join(dir, "vendor"));
  const { patch } = makePatch(dir, sha);
  assert.match(patch, /160000/);
  const r = checkPatch(patch, cloneAt(dir, sha));
  assert.deepEqual(r.ok ? "" : r.check, "gitlink");
});

test(".github/ is refused, including a rename into it and out of it", () => {
  for (const change of [
    (dir: string) => writeFiles(dir, { ".github/workflows/ci.yml": "on: pull_request\n" }),
    (dir: string) => {
      mkdirSync(join(dir, ".github", "x"), { recursive: true });
      renameSync(join(dir, "docs", "old.md"), join(dir, ".github", "x", "old.md"));
    },
    (dir: string) => renameSync(join(dir, ".github", "workflows", "ci.yml"), join(dir, "ci.yml")),
  ]) {
    const { dir, sha } = makeRepo(BASE);
    change(dir);
    const { patch } = makePatch(dir, sha);
    const r = checkPatch(patch, cloneAt(dir, sha));
    assert.deepEqual(r.ok ? "" : r.check, ".github", patch);
  }
});

test("rename paths are read on both sides", () => {
  const { dir, sha } = makeRepo(BASE);
  renameSync(join(dir, "docs", "old.md"), join(dir, "docs", "new.md"));
  const { patch } = makePatch(dir, sha);
  assert.deepEqual(patchPaths(patch, dir).sort(), ["docs/new.md", "docs/old.md"]);
});

test("the size limit", () => {
  const { dir, sha } = makeRepo(BASE);
  writeFiles(dir, { "big.txt": "x\n".repeat(MAX_PATCH_BYTES / 2 + 10) });
  const { patch } = makePatch(dir, sha);
  const r = checkPatch(patch, dir);
  assert.deepEqual(r.ok ? "" : r.check, "size");
});

test("a patch that does not apply to the scanned commit is refused", () => {
  const { dir, sha } = makeRepo(BASE);
  writeFiles(dir, { "gradle.properties": "guavaVersion=33.7.2-jre\n" });
  const { patch } = makePatch(dir, sha);
  const other = makeRepo({ "gradle.properties": "something else\n" }).dir;
  const r = checkPatch(patch, other);
  assert.deepEqual(r.ok ? "" : r.check, "apply");
});
