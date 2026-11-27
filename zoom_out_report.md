# Stage 5: Initial Zoom Out Review

**Target:** `docs/designs/vuln-bot.md` (lines 1-1498)
**Reviewer:** `egm-zoom-out`, using the zoom-out standard
**Status:** completed

**Verdict:** The design passes the zoom-out bar, with 0 Blockers, 6 Major and 9 Nit findings.

What holds up:

- It solves the stated problem and puts the boundary in the right place: plain code does the bookkeeping, and the agent does only the work that needs judgment.
- It reuses review-bot sensibly and stays mostly at the right altitude.

The Major findings are:

- bob runs every night at full cost while scheduled runs are still in dry-run;
- the scan may not match the compliance source;
- the path from a failed fix to the recorded outcome is broken;
- two extension points are built before anything needs them;
- the role routing advertises a swap that v1 forbids;
- a goal that nothing measures.

## 🟡 Major

### M1. Scheduled `dry-run` runs bob every night, and the schedule cannot be "not yet on"

**Where:**

- the Modes table (L450-454);
- CUJ 7 (L218);
- rollout step 1 (L787-788);
- plan item 27, step 7 (L1181-1182);
- item 39: the triggers and the mode expression (L1342-1345, L1363-1364).

**What is wrong:**

- The reference workflow always has the `schedule` trigger, and the mode defaults to `dry-run`.
- `dry-run` still runs bob, because `has-fix-work` is true in every mode except `issues`.
- `dry-run` records no attempts, so every fixable ID counts as new fix work again each night.
- Between install and rollout step 3, each night pays for:
  - a full bob session (up to 45 minutes, in a 60-minute job);
  - the toolchain and dtest-jar set-up.
- None of those patches is used.
- CUJ 7 says "the nightly schedule is not yet on", but nothing in the design keeps it off.

**Recommendation:** Pick the smallest fix and say which one CUJ 7 means. Either:

- a scheduled run with `VULN_BOT_MODE` unset does nothing, or runs `issues` only; or
- `dry-run` runs bob only when the run was started by hand.

### M2. vuln-bot may not scan the same Mend project that compliance is measured against

**Where:**

- plan item 7, the variables table (L913);
- item 42 (L1457-1458);
- Non-Goals, "won't fix" (L122-124).

**What is wrong:**

- The design rejects Dependabot because its list differs from Mend's compliance list (L45-46, L605-608). The same argument applies to vuln-bot's own scan.
- cassandra-sidecar's Mend workflow scans the scope `Products//$MEND_PRODUCTNAME//Mission Control - cassandra-sidecar`. It sets `MEND_URL` and `MEND_ORGNAME` in the workflow environment (`mend-vuln-scan.yaml` L11-13, L38).
- vuln-bot's `VULN_BOT_MEND_PROJECT` defaults to the repository name, and the design never mentions `MEND_URL` or `MEND_ORGNAME`.
- With a different scope, the report can differ from the compliance project.
- In particular, Mend's bypass list may not apply to vuln-bot's report. That list is the only way to suppress an ID (U-4). Suppressed IDs would then keep their issues open forever.

**Recommendation:**

- Make the default scope exactly the existing workflow's scope string.
- List `MEND_URL` and the organization name as configuration.
- Add one end-to-end check that an ID on the bypass list does not appear in vuln-bot's exported report. The "won't fix" non-goal depends on that, and it has not been checked.

### M3. The failure path from fix to publish loses the real outcomes and breaks the no-attempt rule

**Where:**

- attempt outcomes (L433-446);
- plan item 28 (L1196-1201);
- item 30 (L1220-1231).

**What is wrong:**

- The fix stage writes a `{ error }` result in any of these cases:
  - bob times out;
  - bob fails to start;
  - bob gives no valid JSON after one correction round.
- The publish stage checks the result's schema first, so an error result fails it and every requested ID gets `refused`.
- Three consequences follow:
  - `timed-out` is almost never recorded. It is only set on the branch where the result is valid, taken from `endedBy`.
  - The rule that "a failure before bob changed anything is not recorded as an attempt" (L444-446) can never apply. Such failures become `refused`.
  - A one-off formatting slip parks the ID until Mend's fix text changes or someone adds the retry label.
- The hand-off between the jobs carries only "result or error", not how the session ended.

**Recommendation:** Classify the outcome before validating the result.

- `result.json` carries `endedBy`, plus whether bob started and whether the tree changed.
- Publish then decides the outcome:

  | Situation | Outcome |
  | --- | --- |
  | bob did not start, or nothing in the tree changed | no attempt recorded |
  | `endedBy` is anything other than finished | `timed-out` |
  | a well-formed result fails the checks | `refused` |

### M4. Extension points built before anything needs them: `FindingSource`, `go.ts`, and multi-ecosystem detection

**Where:**

- G-8 (L98-101);
- "Ecosystems and finding sources" (L573-586);
- L486-488;
- the diagram's `setup-go` (L257);
- plan items 14 and 16 (L1007-1047).

**What is wrong:**

- The brief puts Go at Stage 5 and PSIRT and advisories at "Later".
- The plan still builds three things v1 does not use:
  - `src/sources/types.ts`, an interface with one implementation. The plan stage never calls through it: item 27 calls `mend.ts` directly.
  - `src/ecosystems/go.ts`, with a Go prompt paragraph that no Go repository will run in v1.
  - logic for running both paragraphs when a repository has both Gradle and Go.
- `plan.json` carries a single `ecosystem` field (L383), but the fix stage ignores it and detects the ecosystem again.
- What G-8 actually requires is that the planner and the publisher never mention Mend or Gradle. That needs a separation, not an interface plus a second implementation.

**Recommendation:**

- In v1, `mend.ts` returns `ScanResult`, and Gradle's paragraph is the only ecosystem.
- Enforce G-8 with one test that `planner.ts` and `publish.ts` import nothing from `sources/` or `ecosystems/`.
- Add `go.ts` and the interface when the first Go repository arrives.
- Either drop `ecosystem` from `plan.json`, or make it the only place the ecosystem is decided.

### M5. The role routing advertises a swap that v1 forbids

**Where:**

- "Where pi sits" (L312-322);
- plan item 25 (L1135-1142);
- item 37, the settings (L1301).

**What is wrong:**

- The design says that replacing bob "with a model pi talks to directly, is a settings change, not a code change", following review-bot's `createRoutedAgentStep` pattern.
- But `routing.ts` treats any provider other than `acp/` as a configuration error, and vuln-bot does not copy `routed-step.ts`.
- So v1 ships a `roles.fixer` setting that has one legal value, and a routing module, to support a swap that v1 rejects.

**Recommendation:** Do one of these:

- Drop `roles` and `routing.ts`, and pick the agent by name from `acp.json`. Swapping one ACP agent for another stays a configuration change.
- Keep them, and correct L319-322 to say "another ACP agent only".

U-20 (pi as the controller) stands either way. This finding is only about the extra layer and the claim that is not true.

### M6. G-4 has a numeric target, but nothing computes it

**Where:** G-4 (L82-85) and Verification (L1497-1498).

**What is wrong:**

- G-4 says the share "is tracked from the run records".
- But run records are artifacts of single jobs, and there is no job that collects them. review-bot has one (its decisions D-13 and D-17).
- The issue marker keeps only `lastAttempt`, so earlier attempts are overwritten.
- No component produces the number.

**Recommendation:**

- Simplest option: when the planner first sees a merged bot PR, it writes that PR's "IDs gone" and "IDs still reported" into the run record and the job summary. The planner already detects `not-fixed-after-merge`.
- Otherwise, reword G-4 as a manual audit.

## 🟢 Nit

### N1. Implementation detail repeated in the feature spec (L490-523)

- The spec gives the environment allowlist, the stop timings (30 s and 10 s), `clientCapabilities`, and the `git add -A` / `git diff --cached --binary` commands.
- Plan items 21 and 29 say the same things, so the two copies can drift apart.
- Keep the contracts in the spec: the markers, the branch name, and the shapes of `plan.json` and `result.json`. Move the mechanics to the plan.

### N2. A `v` version field on files that never outlive a run (L329-330, L387)

- `plan.json` and `result.json` are written and read by the same vuln-bot commit within one run, so a version field buys nothing there.
- Requiring bob to emit `v` adds one more way to fail the schema check, which under M3 ends in `refused`.
- Keep `v` on the stored markers only, as plan item 8 (L938) already implies.

### N3. The reason given for the retry label's removal, and CUJ 4's wording, are wrong (L430-431, CUJ 4 L194-195, U-19)

- The design says the label is removed in publish because "an earlier job cannot do it: the fix job has no token". That is wrong: the plan job holds `issues: write`.
- The real reason is better: removing the label in publish keeps it on the issue when no attempt is recorded.
- State that reason, and fix CUJ 4's wording that the bot "removes the label when it starts that attempt".

### N4. The severity threshold is built now but described as coming later

- The Non-Goals (L118-119) say the threshold becomes configurable later.
- But the design already has `VULN_BOT_SEVERITY`, a `--severity` option, and a `severity` action input.
- The cost is small, but the document contradicts itself. Either say the threshold is configurable now (default `high`), or drop the variable.

### N5. The publish job creates a write token in `dry-run` (L452, item 39 L1388-1389)

- In `dry-run`, publish only validates.
- Create a `contents: read` token in that mode, or skip the token entirely.

### N6. Tests and production enter the stages differently (items 33-34)

- `vuln-bot plan|fix|publish` runs a stage directly "for tests", while CI goes through pi. U-20 itself is settled.
- But the tests then exercise a different path from production, and `launch.test.ts` checks only the command-line arguments.
- At least one stage test should go through the launcher.

### N7. Copied review-bot code, and one missed reuse

- **Fixes will not reach the copies.** The security-relevant modules (`markdown.ts`, which carries review-bot's H-51 fix, and `github-client.ts`) will not receive later review-bot fixes. Record the source commit, which is already planned, and say how fixes will be carried over.
- **review-bot's fake is a better test base.** review-bot's `src/platform/github-fake.ts` fakes `fetch` itself and can inject faults. Adapting it, instead of writing a new `src/github/fake.ts` against `repo.ts`, would also test the client's check-before-retry path. That path is what stops duplicate issues and PRs (G-1).
- **The probes are unspecified.** `repo.ts` (item 18) does not say which check `createIssue` and `createPr` supply. The copied client retries a POST only when one is given.

### N8. The dtest-jar set-up duplicates `ci.yml` (item 42, L1442-1453)

- It reuses `ci.yml`'s cache key, which includes `hashFiles('.github/workflows/ci.yml')`. Any edit to `ci.yml` causes a cache miss and a rebuild the next night.
- It also copies `ci.yml`'s build steps, and the copies can drift apart.
- Consider restoring the cache only, and falling back to the module-scoped tests that `AGENTS.md` says need no jar. At least note the coupling.

### N9. References (L801-813)

- The relative paths do not resolve from `docs/designs/`.
- `~/Downloads/mend-results.json` is a personal path.
- Point to the committed fixture and to stable locations instead.

## Categories with no findings

- **Context sufficiency:** The objective, motivation and success criteria are clear.
- **Root-problem focus:** The design addresses the root problem: there is no standing, Mend-aligned record of open vulnerabilities, and fixes are made by hand. It does not address a symptom. M2 is the one place where alignment with the compliance source is at risk.
- **Premature optimization:** None: no caching, queues or parallelism. One bob session per run is the simple choice, and the design justifies it.
- **Settled decisions:** U-1 to U-21 are respected. The three-job split, `Fixes #N`, no path allowlist, and pi as the controller are not reopened. M5 questions only the extra routing layer and a claim that is not true, not U-20.
