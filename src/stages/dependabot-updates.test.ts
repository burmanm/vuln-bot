import assert from "node:assert/strict";
import { test } from "node:test";
import { bumpMessage } from "../testing/dependabot.ts";
import { alertNumber, checkRanges, resolvedVersions, updatedPackages } from "./dependabot-updates.ts";

test("npm: every copy of the package, by its real name", () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { name: "semver", version: "0.0.0" },
      "node_modules/semver": { version: "6.1.0" },
      "node_modules/a/node_modules/semver": { version: "7.8.5" },
      "node_modules/old-semver": { name: "semver", version: "5.0.0" },
      "node_modules/semver-compare": { version: "1.0.0" },
      "node_modules/@x/semver": { version: "2.0.0" },
      "node_modules/ws": { link: true },
    },
  });
  assert.deepEqual(resolvedVersions("ui/package-lock.json", lock, "semver"), ["6.1.0", "7.8.5", "5.0.0"]);
  assert.deepEqual(resolvedVersions("ui/package-lock.json", lock, "@x/semver"), ["2.0.0"]);
  assert.equal(resolvedVersions("package-lock.json", '{"lockfileVersion":1,"dependencies":{}}', "semver"), undefined);
  assert.equal(resolvedVersions("package-lock.json", "{", "semver"), undefined);
});

test("go.mod: require lines and blocks; a replace cannot be judged", () => {
  const mod = "module x\n\ngo 1.25\n\nrequire golang.org/x/net v0.38.0\n\nrequire (\n\tgolang.org/x/text v0.20.0 // indirect\n\tgolang.org/x/net/v2 v2.0.0\n)\n\nexclude golang.org/x/text v0.1.0\n";
  assert.deepEqual(resolvedVersions("restapi/go.mod", mod, "golang.org/x/net"), ["v0.38.0"]);
  assert.deepEqual(resolvedVersions("go.mod", mod, "golang.org/x/text"), ["v0.20.0"]);
  assert.equal(resolvedVersions("go.mod", `${mod}replace golang.org/x/net => ../net\n`, "golang.org/x/net"), undefined);
  assert.equal(resolvedVersions("go.mod", `${mod}replace (\n\tgolang.org/x/net v0.38.0 => ../net\n)\n`, "golang.org/x/net"), undefined);
});

test("another kind of manifest, a missing file and an odd version cannot be judged", () => {
  const range = [{ package: "a", manifest: "go.mod", range: "< 2.0.0" }];
  assert.equal(resolvedVersions("build.gradle", "x", "a"), undefined);
  assert.equal(checkRanges(() => undefined, range), undefined);
  assert.equal(checkRanges(() => "require a latest\n", range), undefined);
  assert.deepEqual(checkRanges(() => "require a v1.0.0\n", range), { versions: ["v1.0.0"], vulnerable: ["v1.0.0"] });
});

test("the packages in a Dependabot commit message", () => {
  assert.deepEqual(updatedPackages(bumpMessage(["@babel/core", "7.29.0"], ["semver", "7.8.6"])), ["@babel/core", "semver"]);
  assert.deepEqual(updatedPackages("Bump a from 1 to 2"), []);
  assert.deepEqual(updatedPackages("x\n---\nupdated-dependencies:\n  - [\n...\n"), []);
});

test("alert numbers come only from alert URLs", () => {
  assert.equal(alertNumber("https://github.com/o/r/security/dependabot/8"), 8);
  assert.equal(alertNumber("https://github.com/o/r/security/dependabot/8/x"), undefined);
});
