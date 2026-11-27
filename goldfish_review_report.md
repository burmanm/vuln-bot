# Goldfish Annotated Review Report

**Status: resolved** (2026-11-27). The owner's instructions overrode several proposals. All changes are applied to `docs/designs/vuln-bot.md` and recorded in its Decision Log as R-1 to R-6.

| Item | Resolution |
| --- | --- |
| A1 | Changed, by the owner's instruction (R-1). The fix job gets `contents: read`, so `actions/checkout` works, and bob may hold that token. There is no tarball. The plan stage uses its own `GITHUB_TOKEN`, and only publish holds the App token. |
| A2 | Declined by the owner. The dtest jar is the repository's concern. bob now inherits the fix step's environment, and has no allowlist. |
| A3 | Applied. Added `session.json` and the outcome table; the deadline, the abort wiring and `mcpServers`. |
| A4 | Applied: the schedule gate, how the mode is chosen, and `on-default-branch` computed in the workflow. Reading the default branch from the API was dropped: a scheduled checkout is the default branch. |
| A5, A6 | Replaced by the owner's instruction. PRs are found through each issue's linked PRs (`closedByPullRequestsReferences`), and only the latest bot PR counts. The merge race is accepted (R-6). The retry probes and the fetch-level fake are kept. |
| A7 | Applied (sorted fix text, merge rule, field names), as a small change. |
| A8 | Declined by the owner (R-5). The Mend steps are copied from the repository's own workflow. |
| A9, A10, A11 | Applied, in their minimal form. |
| A12 / E1 | Declined by the owner (R-4). |
| A13 to A17, A19, A20 | Applied. |
| A18 / E2 | Applied as the default; the owner did not object (R-2). |
| E3 | The owner decided that a failed plan stage fails the run (R-3). |

**Target:** `docs/designs/vuln-bot.md` (full file, L1-1498)

**Source:** the action items A1-A20 in [consolidated_review_report.md](consolidated_review_report.md), plus the nits listed at the end. Each item traces back to the raw findings in the stage reports.

**Classification:**

| Classification | Count | Items |
| --- | --- | --- |
| PROPOSE FIX | 17 | |
| ESCALATE (owner decision) | 3 | A12, A14 (part), A18 |
| CONTEST | 0 | |
| DECLINE | the cosmetic nits | |

I found nothing to contest. Every Blocker and Major finding that I checked against the code holds:

- `test-common/build.gradle:27`;
- the `.gitignore` entries;
- the flags in `launch.ts`;
- that cassandra-sidecar has no CODEOWNERS file;
- that `markdown.ts` leaves `#N` live and its marker guard knows only `review-bot:`.

The one claim I could not check from here is R-M5, that the `schedule` event payload has no `repository` object. The proposed fix is safe whether or not the claim holds.

## Escalated: decisions only the owner can make

### [E1 / A12] [`design`, `zoom-out`] - Severity: Medium
*   **Affected Scope:** [Lines 737-770](docs/designs/vuln-bot.md#L737-L770) (Non-Functional Requirements > Security)
*   **Discrepancy Description:**
    *   bob can read the Actions runtime token from the fix job's VM, so it can save a Gradle cache in the default branch's scope.
    *   cassandra-sidecar's `publish-test-artifacts.yml` restores that cache while holding `contents: write` and `packages: write`, and no person reviews anything in between.
*   **Rationale:** The accepted risk the design records assumes a person reviews the change before merge. This path skips that review.
*   ***AI Suggestion:*** ESCALATE
*   ***Justification:***
    *   Whether to accept this risk is a security-ownership decision, not a text fix.
    *   The only structural fix is to run bob outside the default branch's cache scope, which needs a different trigger or repository.
*   ***Proposed Edit (if accepted):***
    *   Add a row to the new Risks & Mitigations section, status "accepted for v1", naming the `publish-test-artifacts.yml` path.
    *   State that scan-plan and publish restore no caches.
    *   Name "run bob outside the default branch's cache scope" as the fix if the risk is revisited.

### [E2 / A18] [`structural`, `design`, `zoom-out`] - Severity: Medium
*   **Affected Scope:** [CUJ 4, L186-195](docs/designs/vuln-bot.md#L186-L195), [L430-431](docs/designs/vuln-bot.md#L430-L431)
*   **Discrepancy Description:**
    *   U-19 says the bot removes `vuln-bot/retry-update` "when it starts the attempt".
    *   The design removes it in publish, after recording the attempt.
    *   If publish never runs, the label stays. A label added while a run is in progress gets removed without being acted on.
*   **Rationale:** The design's version behaves better, but it changes one of your decisions.
*   ***AI Suggestion:*** ESCALATE
*   ***Justification:*** Changing U-19 needs your agreement.
*   ***Proposed Edit (if accepted):***
    *   Publish removes the label after recording the attempt, and only if the label appears in `plan.json`'s list of labels the plan stage saw.
    *   The label stays until an attempt is recorded.
    *   Align CUJ 4 with this.

### [E3 / A14, part] [`implementation-readiness`] - Severity: Medium
*   **Affected Scope:** [item 27](docs/designs/vuln-bot.md#L1165-L1186), [item 39, fix job](docs/designs/vuln-bot.md#L1366-L1381)
*   **Discrepancy Description:** One failed comment or label call makes the plan stage exit 1. The fix job is then skipped and the night's fixes are lost.
*   **Rationale:** Whether to fix on a partly failed plan is a behaviour choice.
*   ***AI Suggestion:*** ESCALATE
*   ***Justification:*** Both answers are defensible:
    *   running anyway costs nothing extra and keeps fixes flowing;
    *   stopping is stricter.
*   ***Proposed Edit (default if you do not choose):***
    *   The fix job runs when the only failed calls were comments or labels: `if: !cancelled() && needs.scan-plan.outputs.has-fix-work == 'true'`.
    *   The plan stage sets `has-fix-work` to false if an issue could not be created for a fix-work ID.

## Prioritized Findings & AI Suggestions

### [A1] [`design`, `zoom-out`] - Severity: High
*   **Affected Scope:** the diagram [L238-271](docs/designs/vuln-bot.md#L238-L271), "Why each job holds what it holds" [L275-296](docs/designs/vuln-bot.md#L275-L296), the NFR credentials table, Alternative H, items 38, 39 and 41
*   **Discrepancy Description:**
    *   The fix job cannot check out a private repository while it has `permissions: {}`.
    *   The App private key sits in scan-plan's runner memory while Gradle, snapshot dependencies and the unpinned Mend CLI run.
*   **Rationale:**
    *   The first means no fix job can work at all.
    *   The second exposes a credential that can mint write tokens on every repository the App is installed on.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Stage 8's fix keeps the three jobs and U-3, and uses review-bot's existing prepare pattern.
*   ***Proposed Edit:***
    *   Change the diagram, the credentials rationale and the NFR table:
        *   **scan-plan** uses `github.token` with `contents: read`, `issues: write` and `pull-requests: read`. It holds no App key and checks out with `persist-credentials: false`. Before the Mend step it tars the checkout, including `.git`, and uploads it as `vuln-bot-source` with 1-day retention. It publishes the outputs `sha`, `plan-sha256` and `has-fix-work`.
        *   **fix** downloads and unpacks `vuln-bot-source` under `runner.temp`, with no checkout step.
        *   **publish** is the only job that creates an App token, and only when the mode is not `dry-run`. It checks `plan.json` against `plan-sha256`.
    *   Rewrite Alternative H's reason.
    *   Update items 38, 39 and 41, including `workflow.test.ts`'s assertions.
    *   Record the remaining exposure as a risk: during the scan, a token that can write issues on one repository.

### [A2] [`codebase-details`, `implementation-readiness`] - Severity: High
*   **Affected Scope:** [L495-497](docs/designs/vuln-bot.md#L495-L497), items 21, 26, 37, 42
*   **Discrepancy Description:** bob's environment allowlist removes `DTEST_JAR` and `CASSANDRA_DEP_DIR`, so Gradle looks for `dtest-4.1.11.jar` and the test fixtures cannot compile.
*   **Rationale:** Item 42's set-up does nothing as written.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Verified at `test-common/build.gradle:27`.
*   ***Proposed Edit:***
    *   Add the setting `vulnBot.fixerEnv: string[]`, a list of extra variable names passed through to bob. The stage refuses any name that matches `*TOKEN*`, `*KEY*` (except `BOB_API_KEY`), `ACTIONS_*` or `GITHUB_*`.
    *   cassandra-sidecar's agent directory sets `["DTEST_JAR", "CASSANDRA_DEP_DIR"]`.
    *   Add the test row.

### [A3] [`zoom-out`, `comprehension`, `structural`, `design`, `implementation-readiness`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** G-3, attempt outcomes [L433-446](docs/designs/vuln-bot.md#L433-L446), the fix stage, items 21, 24, 28, 30, 36
*   **Discrepancy Description:**
    *   An error, a timeout, or a missing artifact all end up recorded as `refused`.
    *   `endedBy` never reaches publish.
    *   Agent errors cannot be expressed.
    *   The session limit can outlast the job timeout.
    *   Nothing passes a cancel through to bob.
*   **Rationale:** The design contradicts itself here, and every lens raised it.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** This is Stage 8's narrow form. U-11 holds: there are no retry counters.
*   ***Proposed Edit:***
    *   Plain code in the fix stage writes `session.json`: `{ started, treeChanged, endedBy: finished|cancelled|terminated|killed|error, errorKind?: config|provider|agent, stopReason? }`.
    *   Add an outcome table to the Technical Plan:

        | How the fix stage ended | Outcome recorded |
        | --- | --- |
        | Not started, or a config error | none (try again next night) |
        | Provider or agent error with no tree change | none |
        | Session ended other than finished | `timed-out` |
        | Finished, with no valid result after correction | `not-fixed` with the reason "no result" |
        | Valid result that fails the publish checks | `refused` |
        | Valid result | `pr-opened` or `not-fixed` for each ID |
        | No artifact at all | `timed-out` for every requested ID |

    *   publish runs on `!cancelled()` and takes the IDs from scan-plan's outputs.
    *   A missing status for one ID makes only that ID `not-fixed`.
    *   Add a deadline: the session limit becomes the smaller of 45 minutes and the time left before the job timeout minus 3 minutes.
    *   Wire `session_shutdown` to an `AbortController`.
    *   Pass a `validate` callback to `runFixSession`.
    *   Add `mcpServers: []` to `session/new`.
    *   Reword G-3 to exclude the unrecorded cases.
    *   Keep `v` only on stored markers.

### [A4] [`zoom-out`, `structural`, `implementation-readiness`] - Severity: Medium
*   **Affected Scope:** CUJ 7, the Modes table, Rollout, items 27, 38, 39
*   **Discrepancy Description:**
    *   A scheduled dry run starts bob every night.
    *   There is no "schedule off" state.
    *   How the mode is resolved is undefined.
    *   The default branch may be empty on `schedule` events.
*   **Rationale:** This costs a full bob session every night, and it could force every nightly run into dry-run without anyone noticing.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** A one-line condition and one API read fix it.
*   ***Proposed Edit:***
    *   The jobs skip when `github.event_name == 'schedule' && vars.VULN_BOT_MODE == ''`.
    *   Mode = `inputs.mode`, else `vars.VULN_BOT_MODE`, else `dry-run`.
    *   The plan stage reads `default_branch` from `GET /repos/{repo}`.
    *   G-1 to G-3 apply in the `issues` and `full` modes.
    *   Update CUJ 7 and the cost section.

### [A5] [`design`, `zoom-out`, `implementation-readiness`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** "Finding issues and PRs on GitHub", the planner, publish, items 9, 17, 18, 19, 41
*   **Discrepancy Description:**
    *   The pulls endpoint cannot filter PRs by label.
    *   The issues list includes PRs.
    *   A single `lastAttempt` slot flips between two values.
    *   Reusing a branch overwrites a closed PR.
    *   No retry probes are defined.
    *   publish has no way to map IDs to issue numbers.
*   **Rationale:** These lead to duplicate PRs, which breaks G-1.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Fixed rules, with no extra state stored.
*   ***Proposed Edit:***
    *   Find PRs through the pulls list by the `vuln-bot/` head prefix plus the marker.
    *   Filter `pull_request` items out of the issues list.
    *   Record `declined` only when the PR number is greater than `lastAttempt.pr`.
    *   Branch = `vuln-bot/<hash>-<run_id>`.
    *   publish lists the issues again.
    *   Probes: `createIssue` lists by label and marker, `createPr` uses `GET pulls?head=`, a failed comment is recorded rather than retried, and `ensureLabels` treats 422 as "already exists".
    *   Replace item 19 with a fetch-level fake adapted from review-bot's `github-fake.ts`, and add `repo.test.ts`.

### [A6] [`design`, `zoom-out`] - Severity: Medium
*   **Affected Scope:** CUJ 3, the planner row at L415
*   **Discrepancy Description:** When a merge races the scan, the bot records a false `not-fixed-after-merge`. How that outcome is detected is undefined.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:*** A merged bot PR whose marker names the ID, and whose merge commit is an ancestor of `scanSha` (checked with one compare-API call), leads to `not-fixed-after-merge`. Otherwise the issue stays closed until the next scan.

### [A7] [`design`, `zoom-out`, `codebase-details`, `implementation-readiness`] - Severity: Medium
*   **Affected Scope:** the Finding contract, item 15, item 40
*   **Discrepancy Description:**
    *   The comparison of fix text depends on the order Mend lists versions in.
    *   The rule for merging several nodes into one finding is undefined.
    *   Field names are ambiguous.
    *   The fixtures miss cases.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   The fix text is the sorted, de-duplicated tokens.
    *   The severity is the highest one found.
    *   A fix is available if any node has it.
    *   Use `vulnerabilities[].severity` and `topFix.fixResolution`.
    *   IDs are stored in upper case.
    *   Build fixtures from `review_context` plus synthetic cases.

### [A8] [`zoom-out`, `implementation-readiness`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** item 7, item 39 step 5, item 42, Open Questions
*   **Discrepancy Description:**
    *   `--scope` is left as a placeholder.
    *   `MEND_URL` and `MEND_ORGNAME` are missing.
    *   The project default is wrong.
    *   The departure from the brief's R9 is not stated.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Give the exact command and `env:` block.
    *   Define `VULN_BOT_MEND_PROJECT` as the full project segment; for cassandra-sidecar it is `Mission Control - cassandra-sidecar`.
    *   Add an E2E check for the bypass list.
    *   Note the R9 departure in Open Questions.

### [A9] [`design`, `zoom-out`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** the markers, render, items 9, 11, 12
*   **Discrepancy Description:**
    *   A `#N` in bob's text closes issues.
    *   Fake markers can be planted.
    *   A `-->` in the marker's JSON ends the comment early.
    *   A `|` in untrusted text breaks table cells.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Read markers only at their fixed position, and only when exactly one is present.
    *   Escape `<`, `>` and `-` in the marker JSON.
    *   Copy the rules from review-bot's `marker.ts`.
    *   Put a zero-width space into `#<digits>` in bob's text.
    *   Add a `tableCell()` helper.

### [A10] [`design`, `zoom-out`, `implementation-readiness`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** the fix stage's patch, item 29, items 39 and 42
*   **Discrepancy Description:**
    *   The patch can contain binary changes.
    *   A Cassandra checkout can be staged as a gitlink.
    *   `plan.json` may be downloaded into the checkout.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Make the diff without `--binary`, and refuse gitlinks.
    *   Put everything vuln-bot adds under `runner.temp`. Cassandra is cloned there with a plain `git clone`.
    *   Read the patch's paths with `git apply --numstat -z`.

### [A11] [`design`, `zoom-out`, `style`] - Severity: Medium
*   **Affected Scope:** the run record, items 28, 31
*   **Discrepancy Description:** `BOB_API_KEY` can leak into the transcript artifact, and "no secret value is written" overclaims.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Redact known secret values from the transcript and the record.
    *   Keep the fix artifacts for 7 days.
    *   Reword the claim.

### [A13] [`comprehension`, `implementation-readiness`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** "Where pi sits", items 20, 26, 33, 36, 37, 38
*   **Discrepancy Description:**
    *   The launcher's flags and environment are incomplete.
    *   There is no option for the checkout path.
    *   The `<action>` placeholder is undefined, and so is how agent directories merge.
    *   The process-group kill is missing.
    *   What `--offline` does is not explained.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Explain the chain of processes and what `--offline` means.
    *   List the full set of flags and the `PI_*` environment variables.
    *   Add `--checkout` and `--agent-dir`, and the list of path options.
    *   Placeholder `${ACTION_ROOT}`; `node` is replaced by `process.execPath`.
    *   Merge agent-directory settings key by key.
    *   Kill the process group as review-bot's `installer.ts` does.

### [A14] [`implementation-readiness`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** item 39
*   **Discrepancy Description:** The dispatch inputs, variables and job outputs are not wired. The action pins and `runs-on` are missing. The dtest cache key is not given exactly.
*   ***AI Suggestion:*** PROPOSE FIX (the partial-failure question is E3)
*   ***Proposed Edit:***
    *   Write out the `with:` and `outputs:` blocks.
    *   Reuse review-bot's pinned SHAs, and use `ubuntu-24.04`.
    *   Copy the dtest cache's `path` and `key` exactly from `ci.yml`.

### [A15] [`codebase-details`, `design`] - Severity: Medium
*   **Affected Scope:** item 24, item 30, publish
*   **Discrepancy Description:**
    *   The commit identity and the way the push authenticates are not defined.
    *   The JSON-block regex misreads messages with other code blocks.
    *   "CODEOWNERS applies" is false.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Author = `<slug>[bot]`, e-mail `<id>+<slug>[bot]@users.noreply.github.com`, with the ID looked up through `GET /users/<slug>[bot]`.
    *   Push over HTTPS with the App token, with signing and hooks turned off. Commits made through the API are a later option for repositories that require signed commits.
    *   Parse fenced blocks in pairs, as `markdown.ts` `readBlocks` does.
    *   Add an optional `vulnBot.reviewers` setting.

### [A16] [`zoom-out`, `comprehension`] - Severity: Medium
*   **Affected Scope:** G-8, "Ecosystems and finding sources", items 14, 16, 25
*   **Discrepancy Description:** The design builds extension points before anything needs them, and claims routing works for non-ACP fixers when v1 forbids it.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Drop `sources/types.ts`, `go.ts`, multi-ecosystem detection, `routing.ts` and the `ecosystem` field.
    *   Select the agent by name from `acp.json` (`vulnBot.fixer: "bob"`).
    *   Keep G-8 as an import test.

### [A17] [`zoom-out`, `comprehension`, `structural`] - Severity: Medium
*   **Affected Scope:** G-4, Verification
*   **Discrepancy Description:** Nothing computes G-4.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Define G-4 as 1 − (IDs recorded `not-fixed-after-merge`) ÷ (IDs in the `Fixes` lines of merged bot PRs).
    *   Both counts come from the PR markers and the issue markers, read by hand or with a small script.

### [A19] [`implementation-readiness`, `codebase-details`] - Severity: Medium
*   **Affected Scope:** the whole implementation plan, items 1, 41
*   **Discrepancy Description:**
    *   The plan has no phases.
    *   The `yaml` dependency is missing.
    *   Many stated rules have no test.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Add a phase table that maps the items to five phases.
    *   Add `yaml` 2.9.0.
    *   Add the missing rows to the test table.

### [A20] [`structural`, `style`, `comprehension`] - Severity: Medium
*   **Affected Scope:** the whole document
*   **Discrepancy Description:**
    *   There is no Risks & Mitigations section.
    *   No CUJ covers a failed fix.
    *   Terms are undefined.
    *   Some rejections say only "the user chose".
    *   The asm case is out of scope at launch.
    *   Some claims go further than the design does.
    *   Some resource paths do not resolve.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Proposed Edit:***
    *   Add an H2 Risks & Mitigations, made by moving existing text into it.
    *   Add CUJ 8 (a failed fix).
    *   Add a Terms list under the Overview.
    *   Cite U-numbers.
    *   Add a scope note in the Problem section.
    *   Make the style rewrites the reviewers listed.
    *   Use absolute repository URLs or local paths in Additional Resources.
    *   Promote Additional Resources and Future Improvements to H2.

### Nits

| Nit | AI Suggestion |
| --- | --- |
| A separate closing reason for a severity drop (C-N4) | PROPOSE FIX |
| Null `mergeable` is reported as "unknown" (C-N7) | PROPOSE FIX |
| Define the title template (C-N6) | PROPOSE FIX |
| Use `firstSeen` = the issue's `created_at`, and skip bodies that have not changed (R-N14, R-N15) | PROPOSE FIX |
| List the labels (R-N19) | PROPOSE FIX |
| Run ID = run ID plus attempt (R-N20) | PROPOSE FIX |
| `allow_once` first (R-N1) | PROPOSE FIX |
| `--ids` leaves other issues alone (C-N4b) | PROPOSE FIX |
| Re-read the issue body before writing (C-N2) | PROPOSE FIX |
| Horizontal rules, diagram columns, grouping the alternatives (C-N9, C-N10, C-N16) | PROPOSE FIX for the diagram; DECLINE the rest |
| Remaining wording nits (C-N17 to C-N23, R-N21 to R-N24) | PROPOSE FIX where they touch a line edited above; otherwise DECLINE |
| `assertInstallationToken`, `ACP_PROVIDER` constant, command-args comments (R-N11 to R-N13) | DECLINE (implementation detail) |
