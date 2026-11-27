import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  branchName,
  decodeIssueMarker,
  decodePrMarker,
  encodeIssueMarker,
  encodePrMarker,
  fixTextKey,
  issueTitle,
  MarkerError,
  neutralizeMarkers,
  replaceMarkerLine,
  replaceStatusBlock,
  STATUS_CLOSE,
  STATUS_OPEN,
  titleId,
} from "./markers.ts";
import type { IssueMarker, PrMarker } from "./schemas.ts";

const ISSUE: IssueMarker = {
  v: 1,
  id: "CVE-2026-102554",
  lastAttempt: { outcome: "declined", fixText: "a:1 --> <b> - c", pr: 41, run: "123-1", at: "2026-11-27T02:23:00.000Z" },
};
const PR: PrMarker = { v: 1, ids: ["CVE-2026-102554", "CVE-2026-110879"], scanSha: "c".repeat(40), run: "123-1" };

describe("markers", () => {
  test("round trips", () => {
    assert.deepEqual(decodeIssueMarker(`text\n\n${encodeIssueMarker(ISSUE)}\n`), ISSUE);
    assert.deepEqual(decodePrMarker(`body\n${encodePrMarker(PR)}`), PR);
    assert.deepEqual(decodeIssueMarker(encodeIssueMarker({ v: 1, id: "X-1" })), { v: 1, id: "X-1" });
  });

  test("--> and < > in the fix text cannot end the comment early", () => {
    const line = encodeIssueMarker(ISSUE);
    assert.equal(line.indexOf("-->"), line.length - 3);
    assert.doesNotMatch(line.slice(4, -3), /[<>]|--/);
    assert.match(line, /^<!-- vuln-bot:issue \{.*\} -->$/);
  });

  test("two marker lines read as none", () => {
    const line = encodeIssueMarker(ISSUE);
    assert.equal(decodeIssueMarker(`${line}\ntext\n${line}`), undefined);
    assert.equal(decodeIssueMarker(`<!-- vuln-bot:pr {} -->\n${line}`), undefined);
  });

  test("a marker inside the text above the last line is ignored", () => {
    const line = encodeIssueMarker(ISSUE);
    assert.equal(decodeIssueMarker(`${line}\nsomething after it`), undefined);
    assert.equal(decodeIssueMarker("no marker"), undefined);
  });

  test("the wrong kind, bad JSON, a failing schema or an overlong line read as none", () => {
    assert.equal(decodePrMarker(encodeIssueMarker(ISSUE)), undefined);
    assert.equal(decodeIssueMarker("<!-- vuln-bot:issue {not json} -->"), undefined);
    assert.equal(decodeIssueMarker('<!-- vuln-bot:issue {"v":2,"id":"X"} -->'), undefined);
    assert.equal(decodeIssueMarker(`<!-- vuln-bot:issue {"v":1,"id":"X","pad":"${"x".repeat(5000)}"} -->`), undefined);
    assert.equal(decodeIssueMarker(42), undefined);
  });

  test("status block lines are not marker lines", () => {
    const body = `${STATUS_OPEN}\nx\n${STATUS_CLOSE}\n\n${encodeIssueMarker(ISSUE)}`;
    assert.deepEqual(decodeIssueMarker(body), ISSUE);
  });

  test("encoding refuses an invalid or overlong marker", () => {
    assert.throws(() => encodeIssueMarker({ v: 1, id: "" }), MarkerError);
    assert.throws(() => encodePrMarker({ ...PR, scanSha: "nope" }), MarkerError);
  });

  test("a long fix text is stored as its digest, so the marker fits", () => {
    const long = Array.from({ length: 400 }, (_, i) => `g:a:${i}.0 - x`).join(", ");
    const key = fixTextKey(long);
    assert.match(key, /^sha256:[0-9a-f]{64}$/);
    assert.equal(fixTextKey(long), key);
    assert.equal(fixTextKey("short"), "short");
    const m: IssueMarker = { v: 1, id: "X", lastAttempt: { outcome: "not-fixed", fixText: key, run: "1-1", at: "t" } };
    assert.deepEqual(decodeIssueMarker(encodeIssueMarker(m)), m);
  });

  test("neutralizeMarkers breaks every comment opener", () => {
    const forged = `x ${encodeIssueMarker(ISSUE)}`;
    assert.equal(neutralizeMarkers(forged).includes("<!--"), false);
  });
});

describe("the status block", () => {
  test("replacing keeps the text outside the block", () => {
    const body = `Intro by a person.\n\n${STATUS_OPEN}\nold\n${STATUS_CLOSE}\n\nNotes by a person.\n\n${encodeIssueMarker(ISSUE)}\n`;
    const out = replaceStatusBlock(body, "new");
    assert.equal(out, body.replace("\nold\n", "\nnew\n"));
  });

  test("a missing block is added before the marker line", () => {
    const body = `Intro.\n\n${encodeIssueMarker(ISSUE)}\n`;
    const out = replaceStatusBlock(body, "new");
    assert.equal(out, `Intro.\n\n${STATUS_OPEN}\nnew\n${STATUS_CLOSE}\n\n${encodeIssueMarker(ISSUE)}\n`);
    assert.deepEqual(decodeIssueMarker(out), ISSUE);
  });

  test("a missing block and marker: the block is appended", () => {
    assert.equal(replaceStatusBlock("Intro.\n", "new"), `Intro.\n\n${STATUS_OPEN}\nnew\n${STATUS_CLOSE}\n`);
  });

  test("the marker line is replaced, or appended when missing", () => {
    const line = encodeIssueMarker(ISSUE);
    const next = encodeIssueMarker({ v: 1, id: ISSUE.id });
    assert.equal(replaceMarkerLine(`a\n\n${line}\n`, next), `a\n\n${next}\n`);
    assert.equal(replaceMarkerLine("a", next), `a\n\n${next}\n`);
  });
});

describe("branch names and titles", () => {
  test("branchName is stable under ID order and case, and changes with the run ID", () => {
    const a = branchName(["CVE-2", "cve-1"], "999");
    assert.equal(a, branchName(["CVE-1", "CVE-2"], "999"));
    assert.match(a, /^vuln-bot\/[0-9a-f]{12}-999$/);
    assert.notEqual(a, branchName(["CVE-1", "CVE-2"], "1000"));
    assert.notEqual(a, branchName(["CVE-1"], "999"));
    assert.throws(() => branchName(["CVE-1"], "a b"), MarkerError);
  });

  test("the title round trip", () => {
    const lib = (file: string) => ({ file, sha1: "", dependencyFiles: [] });
    const one = issueTitle({ id: "CVE-2026-102554", severity: "high", libraries: [lib("guava-33.4.8-jre.jar")] });
    assert.equal(one, "[vuln-bot] CVE-2026-102554 (high) in guava-33.4.8-jre.jar");
    const three = issueTitle({ id: "CVE-1", severity: "critical", libraries: [lib("a.jar"), lib("b.jar"), lib("c.jar")] });
    assert.equal(three, "[vuln-bot] CVE-1 (critical) in a.jar and 2 more");
    assert.equal(titleId(one), "CVE-2026-102554");
    assert.equal(titleId("[vuln-bot] cve-1 (low) in x"), "CVE-1");
    assert.equal(titleId("CVE-1 in x"), undefined);
  });
});
