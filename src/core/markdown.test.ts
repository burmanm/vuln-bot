/**
 * The H-51 cases of review-bot's src/pipeline/publish.test.ts (commit 7fcb9d0), run against the
 * copied helpers directly, plus vuln-bot's tableCell and breakIssueRefs.
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { breakIssueRefs, codeSpan, safeLine, safeSummary, safeText, tableCell } from "./markdown.ts";
import { assertInert, assertNoCommandLines, ATTACKS, liveRefs } from "./markdown-testing.ts";

const HELPERS: Record<string, (s: string) => string> = {
  safeText: (s) => safeText(s),
  "safeText, in a list item": (s) => `- ${safeText(s, { indent: 2, inline: true })}`,
  safeLine,
  safeSummary,
  codeSpan,
  tableCell: (s) => `| a | b |\n| --- | --- |\n| ${tableCell(s)} | x |`.split("\n").filter((l) => l !== "| --- | --- |").join("\n"),
};

describe("untrusted text is inert (H-51)", () => {
  for (const [name, helper] of Object.entries(HELPERS)) {
    test(name, async (t) => {
      for (const [attack, text] of Object.entries(ATTACKS)) {
        await t.test(attack, () => {
          const md = helper(text);
          assertInert(md);
          assertNoCommandLines(md);
          assert.ok(!md.split("\n").some((l) => /^\s*<!--\s*vuln-bot:/.test(l)), "no line reads as a marker");
        });
      }
    });
  }
});

describe("code keeps its exact content (H-51)", () => {
  test("code spans", () => {
    assert.equal(safeLine("use `a [b] <c>` here"), "use `a [b] <c>` here");
    assert.equal(codeSpan("a`b"), "``a`b``");
  });
  test("fenced code", () => {
    assert.equal(safeText("```js\nconst a = [1];\n```"), "```js\nconst a = [1];\n```");
  });
});

describe("what must not change (H-51)", () => {
  test("ordinary prose is posted as written", () => {
    const prose = "Bumped guava to 33.7.2-jre in gradle.properties; the build and the unit tests pass.";
    assert.equal(safeText(prose), prose);
    assert.equal(safeLine(prose), prose);
  });
  test("safeLine applied to its own output gives the same text", () => {
    for (const text of Object.values(ATTACKS)) assert.equal(safeLine(safeLine(text)), safeLine(text));
  });
});

describe("tableCell", () => {
  test("a | becomes &#124; outside and inside code spans", () => {
    assert.equal(tableCell("a|b"), "a&#124;b");
    assert.equal(tableCell("`x|y`"), "`x&#124;y`");
  });
  test("one line, whatever the input", () => {
    assert.equal(tableCell("a\nb\r\nc"), "a b c");
  });
  test("a row stays one row with the right number of cells", () => {
    const row = `| ${tableCell("`a|b` | c")} | ${tableCell("|")} |`;
    assert.equal(row.split("|").length, 4, row);
  });
});

describe("breakIssueRefs", () => {
  test("#<digits> and GH-<digits> get a zero-width space", () => {
    assert.equal(breakIssueRefs("fixes #7"), "fixes #​7");
    assert.equal(breakIssueRefs("closes GH-8"), "closes GH-​8");
    assert.deepEqual(liveRefs(breakIssueRefs(safeText("Fixes #7, closes #8 and GH-9"))), []);
  });
  test("entities written by safeText are left alone", () => {
    const md = safeText("[x] ~~~ `a` \\");
    assert.equal(breakIssueRefs(md), md);
  });
  test("other # stays", () => {
    assert.equal(breakIssueRefs("# heading, #x, C#"), "# heading, #x, C#");
  });
});
