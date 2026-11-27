# Consolidated Goldfish Review: vuln-bot design

**Target:** `docs/designs/vuln-bot.md` (1,498 lines, status Proposed)
**Mode:** consolidated report (Stages 5-9 run without checkpoints)
**Split:** FeatureRange L1-829, DetailedRange L830-1498
**Context given to reviewers:** the concepts brief; review-bot's plan, ACP code, launcher, GitHub client, Markdown helpers, pi command and workflow; cassandra-sidecar's AGENTS.md and workflows; an excerpt of the Mend report.

## Stage reports

| Stage | Report | Reviewers (all completed) | Blocker / Major / Nit |
| --- | --- | --- | --- |
| 5. Initial zoom out | [zoom_out_report.md](zoom_out_report.md) | zoom-out | 0 / 6 / 9 |
| 6. Comprehension | [comprehension_report.md](comprehension_report.md) | comprehension | 0 / 6 / 9 |
| 7. Critic | [critic_report.md](critic_report.md) | design, structural, style | 2 / 21 / 23 |
| 8. Intermediate zoom out | [intermediate_zoom_out_report.md](intermediate_zoom_out_report.md) | zoom-out | 1 / 10 / 6 |
| 9. Implementation readiness | [implementation_readiness_report.md](implementation_readiness_report.md) | implementation-readiness, codebase-details, style | 1 / 21 / 24 |

No reviewer failed or was retried.

The Elephant spot-checked these claims against the code, and each was confirmed:
- `test-common/build.gradle:27` defaults `DTEST_JAR` to a different jar.
- `.cassandra-test-fixtures` is not git-ignored.
- review-bot's launcher passes `-p`, `-na` and `--no-session`.
- cassandra-sidecar has no CODEOWNERS file.

**Overall verdict:** The architecture holds up. Every lens accepts the three-job split, plain code for bookkeeping, bob only for judgment, and state stored in GitHub.

But the document is not ready to implement:
- Two credential blockers break the security premise. One is in the design, one is in the implementation plan.
- The way a fix session ends never reaches the recorded outcome.
- The implementation plan leaves about twenty decisions to whoever builds it, most of them in launcher, workflow and GitHub-client wiring.

Stage 8 narrowed the fixes so that they stay inside the decisions already settled (U-1 to U-21).

## Consolidated action items

Each item lists the raw findings it resolves. IDs: `S5-` and `S6-` are Stages 5 and 6, `C-` is Critic (Stage 7), `Z` is Stage 8, `R-` is Stage 9.

### 🔴 Blockers

**A1. Change which job holds which credential, and hand the code to the fix job as a tarball.**
- **scan-plan:** uses its own `GITHUB_TOKEN` with `contents: read`, `issues: write` and `pull-requests: read`. It holds no App key. It checks out with `persist-credentials: false`. Before the Mend step, it tars the checkout, including `.git`, and uploads it with 1-day retention. It publishes the sha256 of `plan.json` as a job output.
- **fix:** unpacks the tarball and keeps `permissions: {}`.
- **publish:** is the only job holding the App key. In `dry-run` it uses `github.token` with `contents: read`. It checks `plan.json` against the hash, and takes `mode`, `ids` and `scanSha` from scan-plan's outputs.
- **Write down what remains exposed:** while Mend runs, the scan's dependency chain can use a token that writes issues on one repository.
- **Update to match:** Alternative H's reason, items 39 and 41, and `workflow.test.ts`.

**A2. Let repository-specific environment variables reach bob.**
- Add a `vulnBot.fixerEnv` list of variable names that are passed through. Names matching `*TOKEN*` and `ACTIONS_*` are refused.
- cassandra-sidecar sets `DTEST_JAR` and `CASSANDRA_DEP_DIR`.
- Add a test that a listed variable passes through.

### 🟡 Major: correctness of state

**A3. Map how the fix session ended to the outcome recorded on each ID.**
- Plain code writes `session.json`, with `endedBy` set to one of `finished`, `cancelled`, `terminated`, `killed` or `error`. An `error` also carries a kind: `config`, `provider` or `agent`.
- Add one table in item 30 mapping `endedBy` and the result state to the outcome recorded for each ID.
- Classify before validating. A failure before bob started records no attempt.
- If the fix job produced no artifact, every requested ID gets `timed-out`. publish runs on `!cancelled()`.
- Pass a deadline so that the session ends before the job timeout.
- Wire `session_shutdown` to an `AbortController`.
- Pass a `validate` callback for the correction round.
- Decide whether a missing status for one ID refuses only that ID.
- Reword G-3.
- **Reject** automatic retry counters. They conflict with U-11.

**A4. Scheduled runs: gate them, resolve the mode, get the default branch right.**
- Add a job-level condition: `schedule` with `VULN_BOT_MODE` unset does nothing.
- Define how the mode is resolved for scheduled and for dispatched runs.
- Read `default_branch` from the API. The `schedule` event payload probably lacks it, which would force every nightly run into dry-run.
- Scope G-1 to G-3 to the `issues` and `full` modes.

**A5. Find bot issues and PRs with fixed rules, and make every GitHub write safe to retry.**
- Find PRs through the pulls list by the `vuln-bot/` branch prefix plus the PR marker. Labels become cosmetic.
- Filter PRs out of the issues list.
- Record `declined` only for a PR numbered above `lastAttempt.pr`.
- Name branches `vuln-bot/<hash>-<run_id>`.
- publish lists the issues again itself. An ID with no issue gets no `Fixes` line.
- Define a retry probe for every POST:
  - `createIssue`: list by label and match the marker;
  - `createPr`: `GET pulls?head=`;
  - `comment`: none;
  - `ensureLabels`: treat 422 as success.
- Test paging, probes and fault injection with a fetch-level fake adapted from review-bot's `github-fake.ts`.

**A6. Detect `not-fixed-after-merge` without a race.**
- Use the already-fetched bot PR list: a merged PR whose marker names the ID.
- Record the outcome only if the merge commit is in `scanSha`'s history.

**A7. Normalise what the Mend reader produces.**
- The fix text is the sorted, de-duplicated tokens across all nodes for the ID.
- The severity is the highest reported.
- A fix is available if any node has `UPGRADE_VERSION` with non-empty text.
- Name the exact fields: `vulnerabilities[].severity` and `topFix.fixResolution`, not `fixResolutionText`.
- Give IDs one canonical form.
- Add synthetic fixtures for:
  - a High ID with no fix;
  - a fix type other than `UPGRADE_VERSION`;
  - a `topFix` that differs between nodes.

**A8. Scan the same Mend project as compliance.**
- Give the exact command and `env:` block, including `MEND_URL` and `MEND_ORGNAME`.
- Define `VULN_BOT_MEND_PROJECT` as the full project segment. For cassandra-sidecar that is `Mission Control - cassandra-sidecar`.
- Add an E2E check that an ID on Mend's bypass list is absent from the report.
- Say plainly that leaving the Mend CLI unpinned departs from the brief's R9.

### 🟡 Major: security hardening (small, narrow fixes)

**A9. Treat untrusted text as text.**
- Parse a marker only at its fixed position, and only when exactly one is present.
- Encode marker JSON so it cannot contain `-->`.
- Copy the rules from review-bot's `marker.ts`.
- Break `#<digits>` in bob's text, so it cannot close issues.
- Add a `tableCell()` helper for every table cell.

**A10. Keep bob's patch reviewable.**
- Drop `--binary`, so `git apply --check` refuses binary changes.
- Refuse gitlinks.
- Put Cassandra sources, `plan.json` and the fix directory under `runner.temp`.
- Read the patch's paths with `git apply --numstat -z`.

**A11. Keep secrets out of artifacts.**
- Redact the value of `BOB_API_KEY` from the transcript and the record.
- Shorten retention.
- Limit the "no secret value is written" claim to what `writeRecord` actually controls.

**A12. Gradle cache poisoning becomes an explicit accepted risk.** *(Needs the owner's decision.)*
- bob can save a default-branch Gradle cache.
- `publish-test-artifacts.yml` restores that cache while holding `contents: write` and `packages: write`, with no human review in between.
- scan-plan and publish restore no caches.
- Name the structural fix for later: run bob outside the default branch's cache scope.

### 🟡 Major: implementation-plan completeness

**A13. Specify the launcher and the command fully.**
- The full argument list: `-ne -e -ns -np --no-themes -nc -na --no-session -p`.
- The `PI_*` environment variables.
- `assertIsolatedLocation`.
- `--checkout` and `--agent-dir`, and the list of path options that are made absolute.
- The action step runs from `github.workspace`.
- Copy review-bot's process-group kill and drain from `installer.ts`.
- The `${ACTION_ROOT}` placeholder in `acp.json`, with `node` replaced by `process.execPath`.
- The repository's agent directory is merged key by key over the defaults.

**A14. Write out the workflow wiring.**
- The exact `with:` blocks for the three action calls, and scan-plan's `outputs:`.
- Connect `inputs.ids`, `vars.VULN_BOT_SEVERITY` and `vars.VULN_BOT_AGENT_DIR`.
- Decide whether a partly failed plan stage still runs the fix job.
- Reuse review-bot's pinned SHAs, and add `runs-on: ubuntu-24.04`.
- Copy the dtest cache `path` and `key` exactly from `ci.yml`.

**A15. Fill in the publish details.**
- The commit's author and committer identity, and how the push authenticates.
- What happens if signed commits are required.
- A JSON-block parser that pairs fences properly. review-bot's `extractCalls` regex misreads messages that contain a diff block.
- An optional `reviewers` setting, or an explicit statement that no reviewer is requested (cassandra-sidecar has no CODEOWNERS).

**A16. Remove extension points built before anything needs them.**
- Drop the `FindingSource` interface, `go.ts`, detection of several ecosystems, `routing.ts`, and `plan.json`'s `ecosystem` field.
- Keep G-8 as an import test.
- Correct the claim that a fixer other than an ACP agent is a settings change.

**A17. Define G-4 as a count.**
- G-4 = 1 − (IDs recorded `not-fixed-after-merge`) ÷ (IDs in the `Fixes` lines of merged bot PRs).
- Both counts come from PR markers and reopen comments.
- Drop "tracked from the run records".

**A18. Retry label.** *(Needs the owner's decision.)*
- Amend U-19: the label is removed by publish after the attempt is recorded, not when the attempt starts.
- Remove only the labels the plan stage saw.
- Align CUJ 4 with this.

**A19. Split the plan into phases and close the test gaps.**
- About five phases, each ending with `npm test` green.
- Add `yaml` 2.9.0 to the dependencies.
- Add tests for:
  - `prompt`, `routing`, `config`, `fix`, `record` and the pi command;
  - the import rules;
  - partial failure in the plan stage;
  - every `endedBy` value;
  - the H-51 Markdown cases.

### 🟡 Major: document quality

**A20. Fix the document's structure and wording.**
- Add an H2 "Risks & Mitigations" built by moving existing text (the accepted risk, A11, A12, the cancel question, the Mend pin). Delete the scattered copies.
- Add one CUJ, or rely on the A3 table, for "bob cannot fix, or the patch is refused".
- Define pi, review-bot, ACP, bob, "Bob desktop", PSIRT and "plain code".
- Explain the parent pi, the extension and bob in the launcher description, and what `--offline` actually limits.
- Replace "the user chose" with U-number citations.
- Say in the Problem section that the asm case is after launch.
- Rewrite the claims that go too far:
  - the Overview's "keeps … free";
  - "Safe" in G-7;
  - agent quality stated as fact;
  - unquantified comparisons.
- Fix the unresolved paths in Additional Resources.

### 🟢 Nits

The individual reports list 79 Nit-level items. The ones that most change behaviour are:
- the closing reason for a severity drop (C-N4);
- what happens when `mergeable` is null (C-N7);
- the issue-title template (C-N6, S6-8);
- `firstSeen` storage, and skipping unchanged bodies so a second run changes nothing (R-N14, R-N15);
- the label list and colours (R-N19);
- a run ID that includes the attempt (R-N20);
- `allow_once` before `allow_always` (R-N1).

The rest is wording, heading levels, diagram alignment and repeated text.

## Proposals rejected or deferred during review

| Proposal | Source | Outcome | Reason |
| --- | --- | --- | --- |
| A fourth job (scan separate from plan) | C-B2 | Rejected | A1 removes the App key from scan-plan without a new job. Three jobs was a decision the user made. |
| `contents: read` for the fix job | C-B1 | Rejected | Conflicts with U-3. The tarball keeps bob without a token. |
| Automatic retries for `timed-out`, counted in the marker | C-M4 | Rejected | Conflicts with U-11. The retry label covers it at about 2 IDs a night. |
| Two clean scans before closing, or a minimum tree count | C-M8 | Deferred | The brief deferred it, and it changes U-12. A wrong close costs one close and one reopen. |
| A list of PRs in the marker, an attempt number in the branch, re-applying labels | C-M7, C-M10 | Replaced | Fixed rules in A5 give the same safety without storing state. |
| A `confirmed-fixed` planner row for G-4 | C-M21 | Replaced | A17 counts failures only. |
| Flagging stale PRs | C-M11 | Dropped | Over-builds. A15 adds only an optional reviewers setting. |

## Decisions for the owner

1. **A12:** Accept Gradle cache poisoning, including the `publish-test-artifacts.yml` path, as a named risk for v1?
2. **A18:** Amend U-19 so the retry label is removed by publish after the attempt is recorded?
3. **A14:** When the plan stage fails only on comment or label calls, should the fix job still run?

## Traceability matrix

| Raw finding | Action item |
| --- | --- |
| S5-M1, C-M1, Z4, R-M5 | A4 |
| S5-M2, R-M7, Z17 | A8 |
| S5-M3, S6-1, C-M4, C-M17 (in part), Z3, R-M3, R-M4 | A3 |
| S5-M4, S5-M5, S6-2, S6-7 (ecosystem), C-N5, C-N12, Z16 | A16 |
| S5-M6, S6-6, C-M21, Z9 | A17 |
| S5-N1, C-N13, C-N14 | A20 (move mechanics to the plan, one canonical statement) |
| S5-N2 | A3 (no `v` on files that last only one run) |
| S5-N3, C-M15, Z14 | A18 |
| S5-N4, S6-12/13/14, C-M14, C-M18, C-M19, C-M20, C-N15-N23 | A20 |
| S5-N5, S6-10, C-B1, C-B2, C-M2(a), Z1 | A1 |
| S5-N6, S5-N7, R-M9, R-M10, R-M19 | A19, A5 |
| S5-N8, R-N7, R-M2 | A10, A14 |
| S5-N9, S6-3 | A20 |
| S6-4, S6-5, R-M1, R-M12, R-M13, R-M17 | A13 |
| S6-8, C-N6 | A5, Nits |
| S6-9, R-N17 | A20, A14 |
| S6-11, R-M6, R-M11, R-N6 | A14 |
| S6-15 | A20 |
| C-M2(b), Z2 | A12 |
| C-M3, Z8, R-M15, R-M16 | A9 |
| C-M5, Z6 | A6 |
| C-M6, Z7, R-N10, R-N18 | A7 |
| C-M7, C-M10, C-N2, C-N3, Z5, R-M8 | A5 |
| C-M8, Z12 | Deferred |
| C-M9, Z10, R-N16 | A10 |
| C-M11, Z13 | A15 |
| C-M12, Z11, R-M20 | A11 |
| C-M13, Z15 | A20 |
| C-M16 | A20 |
| R-B1 | A2 |
| R-M14, R-M18 | A15 |
| R-M21 | A20 |
| R-N1 to R-N24 (rest) | Nits |
