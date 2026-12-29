import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { ImageInfo, ImageTarget, TagLocation } from "../core/schemas.ts";
import { writeFiles } from "../testing/git-repo.ts";
import { applyTagTarget, checkTarget } from "./image-edits.ts";

const VALUES = `# top\ngrafana:\n  image:\n    tag: 12.4.14   # keep me\nquoted:\n  tag: "12.4.14"\nwhole: docker.io/grafana/grafana:12.4.14\nshort: 1.30\n`;
const LIST = "a/b:1.0.0\ndocker.io/grafana/grafana:12.4.14\ngrafana/grafana:11.0.0\n";
const target = (tags: TagLocation[], extra: Partial<ImageTarget> = {}): ImageTarget => ({ from: "12.4.14", to: "12.4.17", level: "patch", via: "tag", edit: "plain", tags, digest: "sha256:0", clears: ["CVE-1"], remaining: 0, ...extra });
const image: ImageInfo = { ref: "x", repository: "docker.io/grafana/grafana", tag: "12.4.14", digest: "sha256:1", vulnerabilities: [] };
function checkout() {
  const dir = mkdtempSync(join(tmpdir(), "vuln-bot-edit-"));
  writeFiles(dir, { "values.yaml": VALUES, "list.txt": LIST, "Chart.yaml": "dependencies:\n  - name: grafana\n    version: 11.6.1\n" });
  return { dir, read: (f: string) => readFileSync(join(dir, f), "utf8") };
}
const at = (path: string): TagLocation => ({ file: "values.yaml", path });

test("only the tag's characters change: comments, quotes and whole references stay", () => {
  const c = checkout();
  const t = target([at("grafana.image.tag"), at("quoted.tag"), at("whole"), { file: "list.txt" }]);
  assert.deepEqual(applyTagTarget(c.dir, image, t), ["values.yaml", "list.txt"]);
  assert.equal(c.read("values.yaml"), VALUES.replaceAll("12.4.14", "12.4.17"));
  assert.equal(c.read("list.txt"), LIST.replace("12.4.14", "12.4.17"));
  assert.equal(checkTarget(c.dir, image, t), undefined);
});

test("a missing path or another version changes nothing at all", () => {
  for (const bad of [at("agent.image.tag"), at("short"), at("grafana.image"), { file: "missing.yaml", path: "a" }]) {
    const c = checkout();
    assert.throws(() => applyTagTarget(c.dir, image, target([at("quoted.tag"), bad])));
    assert.equal(c.read("values.yaml"), VALUES);
  }
  assert.throws(() => applyTagTarget(checkout().dir, image, target([])), /no place is declared/);
});

test("an unquoted 1.30 is read as text, not as a number", () => {
  const c = checkout();
  applyTagTarget(c.dir, image, target([at("short")], { from: "1.30", to: "1.31" }));
  assert.match(c.read("values.yaml"), /short: 1\.31\n/);
});

test("the agent's image work is checked: the pin, and the chart version", () => {
  const c = checkout();
  assert.match(checkTarget(c.dir, image, target([at("quoted.tag")]))!, /does not pin 12\.4\.17/);
  const chart = { file: "Chart.yaml", dependency: "grafana", from: "11.6.1", to: "11.7.0" };
  const t = target([at("gone.tag")], { via: "chart", edit: "agent", chart });
  assert.match(checkTarget(c.dir, image, t)!, /has grafana 11\.6\.1, not 11\.7\.0/);
  writeFiles(c.dir, { "Chart.yaml": "dependencies:\n  - name: grafana\n    version: 11.7.0\n" });
  assert.equal(checkTarget(c.dir, image, t), undefined, "with the chart moved, the pin may be gone");
  assert.match(checkTarget(c.dir, image, { ...t, tags: [at("quoted.tag")] })!, /still pins 12\.4\.14/);
});
