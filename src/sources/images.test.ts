import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test } from "node:test";
import type { ImageComponent, ImagesConfig } from "../core/schemas.ts";
import { type FakeImageTools, fakeImageTools } from "../testing/image-tools.ts";
import { writeFiles } from "../testing/git-repo.ts";
import { fullRepository, imageIds, parseRef, readImageList, scanImages } from "./images.ts";

const G = "docker.io/grafana/grafana";
const grafana: ImageComponent = { images: ["grafana/grafana"], tags: [{ file: "values.yaml", path: "grafana.image.tag" }], chart: { file: "Chart.yaml", dependency: "graf" }, patch: "tag", minor: "chart" };
const CHART = 'dependencies:\n  - name: grafana\n    alias: graf\n    version: 11.6.1\n    repository: https://charts.test\n';

function scan(tools: FakeImageTools, list: string, config: ImagesConfig = { components: { grafana } }) {
  const dir = mkdtempSync(join(tmpdir(), "vuln-bot-img-"));
  writeFiles(dir, { "images.txt": list, "Chart.yaml": CHART });
  return scanImages({ list: join(dir, "images.txt"), checkout: dir, config, threshold: "high", tools });
}
async function only(tools: FakeImageTools, list: string, config?: ImagesConfig) {
  const r = await scan(tools, list, config);
  assert.ok(r.usable, JSON.stringify(r));
  assert.equal(r.findings.length, 1);
  return r.findings[0]!;
}

test("references: Docker's short names, ports, digests", () => {
  assert.equal(fullRepository("nginx"), "docker.io/library/nginx");
  assert.equal(fullRepository("timberio/vector"), "docker.io/timberio/vector");
  assert.equal(fullRepository("localhost:5000/a/b"), "localhost:5000/a/b");
  assert.deepEqual(parseRef("timberio/vector:0.64.0"), { ref: "timberio/vector:0.64.0", repository: "docker.io/timberio/vector", tag: "0.64.0" });
  for (const bad of ["nginx", "localhost:5000/a", "a b:1", "-x:1", "a:1; rm"]) assert.equal(parseRef(bad), undefined, bad);
});

test("the image list: comments and duplicates dropped; anything else throws", () => {
  const file = join(mkdtempSync(join(tmpdir(), "vuln-bot-list-")), "l");
  const read = (t: string) => (writeFileSync(file, t), readImageList(file).map((r) => r.ref));
  assert.deepEqual(read("# x\n\na/b:1\ndocker.io/a/b:1\r\na/b:2\n"), ["a/b:1", "a/b:2"]);
  assert.throws(() => read("a/b\n"), /with a tag/);
  assert.throws(() => read("# nothing\n"), /empty/);
});

test("IDs: the name and tag, with a hash when two repositories share the name", () => {
  const refs = ["a/x:1", "b/x:1", "c/y:v2"].map((r) => parseRef(r)!);
  const ids = [...imageIds(refs).values()];
  assert.equal(ids[2], "IMAGE:Y:V2");
  assert.match(ids[0]!, /^IMAGE:X-[0-9A-F]{6}:1$/);
  assert.notEqual(ids[0], ids[1]);
});

describe("targets", () => {
  test("patch first: the minor release is not scanned when the patch one clears something", async () => {
    const tools = fakeImageTools({ [`${G}:12.4.14`]: ["CVE-2026-1", "CVE-2026-2"], [`${G}:12.4.17`]: ["CVE-2026-2"], [`${G}:12.5.0`]: [] });
    const f = await only(tools, "grafana/grafana:12.4.14\n");
    assert.equal(f.id, "IMAGE:GRAFANA:12.4.14");
    assert.deepEqual([f.fix.available, f.fix.text], [true, `${G} 12.4.17`]);
    const t = f.image!.target!;
    assert.deepEqual([t.to, t.level, t.via, t.edit, t.clears, t.remaining], ["12.4.17", "patch", "tag", "plain", ["CVE-2026-1"], 1]);
    assert.deepEqual(tools.scanned, [`${G}:12.4.14`, `${G}:12.4.17`]);
  });

  test("minor through the chart when the patch release adds an ID", async () => {
    const tools = fakeImageTools({ [`${G}:12.4.14`]: ["CVE-2026-1"], [`${G}:12.4.17`]: ["CVE-2026-9"], [`${G}:12.5.3`]: [] }, { "https://charts.test grafana": [{ version: "11.7.0", appVersion: "12.5.3" }] });
    const t = (await only(tools, `${G}:12.4.14`)).image!.target!;
    assert.deepEqual([t.to, t.level, t.via, t.edit, t.chart], ["12.5.3", "minor", "chart", "agent", { file: "Chart.yaml", dependency: "graf", from: "11.6.1", to: "11.7.0" }]);
  });

  test("no target: each reason, and the newest major only named", async () => {
    const f = await only(fakeImageTools({ [`${G}:12.4.14`]: ["CVE-2026-1"], [`${G}:12.4.17`]: ["CVE-2026-1"], [`${G}:13.0.0`]: [] }, { "https://charts.test grafana": [] }), `${G}:12.4.14`);
    assert.deepEqual([f.fix.available, f.fix.text], [false, ""]);
    assert.match(f.image!.noTarget!, /12\.4\.17 clears none of them; there is no newer minor release in its chart\. The newest major release is 13\.0\.0/);
    const one = { [`${G}:12.4.14`]: ["CVE-2026-1"] };
    assert.match((await only(fakeImageTools(one), `${G}:12.4.14`, {})).image!.noTarget!, /no component is declared/);
    assert.match((await only(fakeImageTools(one), `${G}:12.4.14`, { components: { g: { images: [G], patch: "none", minor: "none", note: "Set elsewhere" } } })).image!.noTarget!, /Set elsewhere/);
    assert.match((await only(fakeImageTools({ [`${G}:latest`]: ["CVE-2026-1"] }), `${G}:latest`)).image!.noTarget!, /not a version/);
  });

  test("a failed candidate lookup leaves the image without a target, and the scan usable", async () => {
    assert.match((await only(fakeImageTools({ [`${G}:12.4.14`]: ["CVE-2026-1"] }), `${G}:12.4.14`)).image!.noTarget!, /minor release could not be checked \(no chart/);
  });
});

test("skipped, clean and empty images give no finding; a failed one makes the scan unusable", async () => {
  const images = { "docker.io/a/own:1": "error" as const, "docker.io/a/clean:1": [], "docker.io/a/scratch:1": "none" as const };
  const r = await scan(fakeImageTools(images), "a/own:1\na/clean:1\na/scratch:1", { skip: ["docker.io/a/own"] });
  assert.ok(r.usable);
  assert.deepEqual([r.findings, r.skipped, r.images.length], [[], ["a/own:1"], 2]);
  const bad = await scan(fakeImageTools(images), "a/own:1\na/clean:1\na/missing:1");
  assert.ok(!bad.usable);
  assert.match(bad.reason, /2 image\(s\) could not be scanned: a\/missing:1: the registry does not have it; a\/own:1: osv-scanner exited with 127/);
});
