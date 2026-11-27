/** Temporary git repositories for tests. Not imported by production code. */
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { git } from "../stages/patch.ts";

/** Config that keeps tests independent of the developer's git settings. */
export const TEST_GIT = ["-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"];

export function writeFiles(root: string, files: Record<string, string>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), content);
  }
}

/** A new repository with one commit of `files`; returns its path and HEAD. */
export function makeRepo(files: Record<string, string>, prefix = "vuln-bot-repo-"): { dir: string; sha: string } {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  git(dir, [...TEST_GIT, "init", "-q"]);
  writeFiles(dir, files);
  git(dir, ["add", "-A"]);
  git(dir, [...TEST_GIT, "commit", "-q", "-m", "base"]);
  return { dir, sha: git(dir, ["rev-parse", "HEAD"]).stdout.trim() };
}

/** A fresh clone of `repo` at `sha`, as the publish job checks it out. */
export function cloneAt(repo: string, sha: string): string {
  const dir = mkdtempSync(join(tmpdir(), "vuln-bot-clone-"));
  git(dir, [...TEST_GIT, "clone", "-q", repo, "."]);
  git(dir, ["checkout", "-q", "--detach", sha]);
  return dir;
}
