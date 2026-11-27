# Stage 9: Implementation Readiness Test

**Target:** `docs/designs/vuln-bot.md`, DetailedRange (lines 830-1498)

## Reviewer Status

| Reviewer | Standard | Status | Raw counts |
| --- | --- | --- | --- |
| `egm-implementation-readiness` | implementation-readiness-standard | completed | 0 Blockers, 11 Major, 12 Nit |
| `egm-codebase-details` | implementation-readiness-standard | completed | 1 Blocker, 15 Major, 12 Nit |
| `egm-style` | the style persona's audit vectors | completed | 0 Blockers, 8 Major, 12 Nit |

**Verdict:** not ready to implement as written.

After removing duplicates: 1 Blocker, 21 Major, 24 Nit. Raw IDs: `IR-` is implementation readiness, `CD-` is codebase details, `ST-` is style.

**Spot checks.** The Elephant verified three claims against the code:

- `test-common/build.gradle:27` defaults `DTEST_JAR` to `dtest-4.1.11.jar`.
- `.gitignore` ignores `dtest-jars` but not `.cassandra-test-fixtures`, which is where `ci.yml:71` checks Cassandra out.
- review-bot's `launch.ts:138-141` passes `-na`, `--no-session` and `-p`.

**What the codebase reviewer confirmed as accurate:**

- the package versions: pi 1.5.2, typebox 1.3.27, `@ibm/bob` 2.1.0 with `dist/bob.js`;
- the copied helpers: `safeText`, `safeLine`, `codeSpan`, `extractCalls`, probe-before-retry, `PRINT_EXIT_GRACE_MS`;
- the Mend field names and the rule for whether a fix is available, against the excerpt;
- the `ci.yml` values: Temurin 17, `CASSANDRA_REVISION`, `DTEST_JAR`, the cache;
- commit `7fcb9d0` as review-bot's HEAD;
- `gradle.properties` already being on jackson 2.22.4 and guava 33.7.2-jre, which fits E2E step 6.

**Earlier decisions not yet in the plan.** These Stage 8 decisions are still missing from the plan items:

| Stage 8 decision | Plan items to update |
| --- | --- |
| Z1 (tokens, tarball) | 39, 41 (`workflow.test.ts` still asserts the rejected layout) |
| Z3 (outcome mapping) | 28, 30 |
| Z4 (schedule gate) | 39 |
| Z5 (PR lookup, branch names) | 9, 18, 30 |
| Z7 (fix-text normalisation) | 15 |
| Z8 (markers, `#N`) | 9, 11 |
| Z10 (no binary patches) | 29 |
| Z11 (transcript redaction) | 28, 31 |

## Prioritized Findings

### 🔴 R-B1. bob's environment allowlist drops the variables its tests need

* **Raw:** CD-B1, IR-M-2
* **Affected Scope:** item 21 (L1101-1103), Technical Plan L495-497, item 42 (L1442-1453)
* **Discrepancy Description:**
  * Item 42 sets `DTEST_JAR`, `CASSANDRA_DEP_DIR` and `CASSANDRA_REVISION`. The fixed allowlist then removes all three before bob starts.
  * `test-common/build.gradle:27` falls back to `dtest-4.1.11.jar`, but the jar that is built is `dtest-5.0.9.jar`. So bob's `./gradlew test` fails to compile the test fixtures.
  * The dtest set-up in item 42 is therefore wasted.
* **Rationale & Recommendation:**
  * Add a setting with extra variable names to pass through, for example `vulnBot.fixerEnv: ["DTEST_JAR", "CASSANDRA_DEP_DIR"]`. Refuse names that match `*TOKEN*` or `ACTIONS_*`.
  * Set it for cassandra-sidecar.
  * Test that a listed variable passes through.

### 🟡 R-M1. No option names the checkout, and path options are never resolved

* **Raw:** IR-M-1, CD-M4
* **Affected Scope:** items 26, 33, 38
* **Discrepancy Description:**
  * pi runs in an empty temporary directory, so the stages never learn where the repository is. bob needs it as its working directory, `makePatch` and publish run git there, and `mend.ts` needs it as `repoRoot`.
  * `--agent-dir` is missing from item 26, although item 38 passes it.
  * `--out` (L307) is undefined.
  * The working directory of the action step is not stated.
* **Rationale & Recommendation:**
  * Add `--checkout`/`--repo-root` and `--agent-dir` to item 26.
  * List the path options the launcher makes absolute: `--checkout`, `--report`, `--plan`, `--fix-dir`, `--runs-dir`, `--agent-dir`.
  * Run the action step from `${{ github.workspace }}`.
  * Drop `--out`, or define it.

### 🟡 R-M2. A cache miss puts a Cassandra checkout, and possibly `plan.json`, into bob's patch

* **Raw:** IR-M-3, CD-M1
* **Affected Scope:** items 29, 39 fix job, 42
* **Discrepancy Description:**
  * `ci.yml` checks Cassandra out to `.cassandra-test-fixtures` inside the workspace, and that directory is not ignored.
  * `git add -A` stages it as a gitlink.
  * `plan.json` may also be downloaded into the checkout.
* **Rationale & Recommendation:**
  * Put everything vuln-bot adds under `${{ runner.temp }}`: Cassandra cloned with plain `git clone`, `plan.json`, and the fix directory.
  * Refuse gitlink (mode 160000) entries in `makePatch`.
  * Add a test for this.

### 🟡 R-M3. The session limit can outlast the job timeout, and nothing passes a cancel through to bob

* **Raw:** IR-M-4, CD-M5
* **Affected Scope:** items 21, 36, 39 fix job
* **Discrepancy Description:**
  * The 45-minute session starts after checkout, set-up, `npm ci` and possibly the dtest build. Once set-up takes more than about 14 minutes, the 60-minute job timeout fires first. That cuts off the stop sequence and the writing of `result.json`.
  * Item 36 lacks review-bot's `session_shutdown`, then `AbortController`, wiring (`pi-review/command/index.ts:132-139`), so a cancelled job never reaches the stop sequence.
* **Rationale & Recommendation:**
  * Pass a deadline (job start plus `timeout-minutes` minus about 3 minutes). Make the session limit the smaller of 45 minutes and the time left.
  * Copy the `session_shutdown` wiring and the "already running" guard.
  * Test that an abort mid-session still writes the result, record and patch.

### 🟡 R-M4. `endedBy` cannot express agent errors, and nothing maps it to an outcome

* **Raw:** IR-M-5, CD-M7 (extends Z3)
* **Affected Scope:** items 21, 24, 28, 30
* **Discrepancy Description:** None of these fit an `endedBy` value:
  * the agent failed to start;
  * the agent exited;
  * authentication was required;
  * the protocol version did not match;
  * the stop reasons `refusal`, `max_tokens`, `max_turn_requests`.

  A missing `BOB_API_KEY` would be recorded as `not-fixed` or `timed-out`. Beyond that:
  * Item 21 is never given a validator for its correction round.
  * One omitted ID makes `checkClaims` discard a valid fix for the others.
  * `session/new` must include `mcpServers: []`.
* **Rationale & Recommendation:**
  * Add `endedBy: "error"` with a kind: config, provider or agent.
  * Plain code writes it to `session.json`.
  * Add one table in item 30 mapping `endedBy` and the result state to an outcome for each ID.
  * Pass a `validate(finalText)` callback to `runFixSession`.
  * Decide whether a missing status refuses the whole result or only that ID.

### 🟡 R-M5. Scheduled runs may get an empty default branch and be forced to `dry-run`

* **Raw:** IR-M-6
* **Affected Scope:** items 27 (step 1), 38
* **Discrepancy Description:**
  * `github.event.repository.default_branch` is probably empty for `schedule` events. This needs confirming.
  * If it is empty, every nightly run is silently forced to `dry-run`, even with `VULN_BOT_MODE=full`.
  * E2E testing would not catch it, because it uses `workflow_dispatch`.
* **Rationale & Recommendation:**
  * Read `default_branch` from `GET /repos/{owner}/{repo}`, or treat an empty value as a usage error.
  * Add a test.

### 🟡 R-M6. The workflow does not pass dispatch inputs, variables or job outputs through

* **Raw:** IR-M-7
* **Affected Scope:** items 7, 38, 39
* **Discrepancy Description:**
  * `inputs.ids`, `vars.VULN_BOT_SEVERITY` and `vars.VULN_BOT_AGENT_DIR` never reach the action.
  * The inputs for fix and publish are not stated.
  * How `has-fix-work` and `sha` reach the job outputs is not shown.
* **Rationale & Recommendation:**
  * Write out the exact `with:` block for each of the three action calls.
  * Write out scan-plan's `outputs:` block, set through `$GITHUB_OUTPUT`. review-bot's `writeOutputs` in `cli/ci.ts:102-109` can be reused.
  * Check these blocks in `workflow.test.ts`.

### 🟡 R-M7. The Mend command line and environment are incomplete

* **Raw:** IR-M-8, CD-M2 (and S5-M2)
* **Affected Scope:** items 7, 39 step 5, 42
* **Discrepancy Description:**
  * Step 5 reads `--scope …`, with the scope left out.
  * `MEND_URL` (`https://ibmets.whitesourcesoftware.com`) and `MEND_ORGNAME` (`Products`) are not listed. Without `MEND_URL`, the CLI uses Mend's default SaaS endpoint.
  * `VULN_BOT_MEND_PROJECT` defaults to the repository name, but the real project is `Mission Control - cassandra-sidecar`.
  * The wrong project means the wrong bypass list.
* **Rationale & Recommendation:**
  * Give the exact command and `env:` block.
  * Define `VULN_BOT_MEND_PROJECT` as the full project segment.
  * State cassandra-sidecar's value.

### 🟡 R-M8. No retry probes are defined, so "never twice" is not guaranteed

* **Raw:** IR-M-9, CD-M11, ST-1
* **Affected Scope:** items 17, 18
* **Discrepancy Description:**
  * The copied client retries a POST only if the caller supplies a probe, and `repo.ts` defines none.
  * The token variable differs from review-bot's: `VULN_BOT_TOKEN` against `GH_TOKEN`/`GITHUB_TOKEN`.
  * The User-Agent and the error text still say "review-bot".
* **Rationale & Recommendation:**
  * Define a probe for each call:
    * `createIssue`: list by label and match the marker;
    * `createPr`: `GET pulls?head=owner:branch&state=open`;
    * `comment`: no probe, so a failure is recorded;
    * `ensureLabels`: treat 422 as "already exists".
  * Rename the environment variable and the User-Agent.
  * Drop GraphQL.
  * Reword the claim at L1056-1057.

### 🟡 R-M9. `client.ts`, `repo.ts` and `markdown.ts` have no tests, and the planned fake cannot test them

* **Raw:** CD-M12, IR-M-9
* **Affected Scope:** items 19, 41
* **Discrepancy Description:**
  * Item 19's fake replaces `repo.ts` entirely, so paging, filtering PRs out of the issues list, `mergeable` and the probes are never exercised.
  * The adversarial Markdown tests (H-51) stay behind in review-bot.
* **Rationale & Recommendation:**
  * Adapt review-bot's fetch-level `src/platform/github-fake.ts`, which already does Link paging and `afterEffect`/`network` fault injection.
  * Add `repo.test.ts`.
  * Copy the H-51 cases from `publish.test.ts` into a `markdown.test.ts`.

### 🟡 R-M10. The plan has no phases, and many stated rules have no test

* **Raw:** IR-M-11
* **Affected Scope:** the whole plan, item 41
* **Discrepancy Description:**
  * The standard requires phases that each leave the build testable. The plan is one flat list.
  * These have no tests:
    * `prompt.ts`, `routing.ts`, `config.ts`, `fix.ts`, `record.ts`;
    * the pi command;
    * the import rules (core has no pi, GitHub or process imports; G-8);
    * a partial failure in the plan stage;
    * the mapping from `endedBy` to an outcome;
    * the `terminated` stop.
  * L1477's claim that every outcome is tested is false for `timed-out` and `not-fixed`.
* **Rationale & Recommendation:**
  * Group the items into about five phases, each ending with `npm test` passing:
    1. schemas, `mend.ts`, markers, planner;
    2. the GitHub client and the plan stage;
    3. the ACP runner and the fix stage;
    4. publish;
    5. the action, the workflow and cassandra-sidecar.
  * Add the missing test rows.

### 🟡 R-M11. One failed GitHub call in the plan stage cancels the night's fix work

* **Raw:** IR-M-10
* **Affected Scope:** item 27, item 39 fix condition
* **Discrepancy Description:** The stage exits 1 after any failed call, and the fix job's `if:` has no `!cancelled()`. So one failed comment blocks every fix that night.
* **Rationale & Recommendation:** Decide and document which way it goes:
  * fix work runs when only comment or label calls failed; or
  * the current behaviour is intended.

  Add a test either way.

### 🟡 R-M12. The launcher's flags and environment are incomplete

* **Raw:** CD-M3
* **Affected Scope:** item 33
* **Discrepancy Description:**
  * review-bot also passes `-ns -np --no-themes -nc -na --no-session` and `-p "<command>"` (print mode). Without `-p`, pi starts its interactive UI and the command does not set the exit code.
  * It also sets `PI_CODING_AGENT_DIR`, `PI_OFFLINE`, `PI_SKIP_VERSION_CHECK` and `PI_TELEMETRY`, and calls `assertIsolatedLocation`.
  * `prepareLaunch` depends on `review.ts`.
* **Rationale & Recommendation:**
  * List the full argument vector and environment.
  * Name vuln-bot's own option table and its list of path options.
  * Say whether `assertIsolatedLocation` is copied.

### 🟡 R-M13. Killing bob's process group is unspecified, and review-bot already has the code

* **Raw:** CD-M6
* **Affected Scope:** item 20
* **Discrepancy Description:**
  * `connection.ts close()` signals only the child, and returns early if bob has already exited. Gradle JVMs then outlive the session.
  * review-bot's `src/setup/installer.ts:128-185` already does `detached`, then `kill(-pid)`, then a 2-second drain.
* **Rationale & Recommendation:**
  * Copy that pattern, and always kill the group when the session ends.
  * Say whether `close()` changes or `fix-step` bypasses it.
  * Cite `installer.ts` as the source.

### 🟡 R-M14. The JSON-block parser misreads messages that contain other fenced blocks

* **Raw:** CD-M8
* **Affected Scope:** item 24
* **Discrepancy Description:**
  * The `extractCalls` regex (`outputs.ts:62`) treats the closing fence of an earlier ```diff block as an opening fence.
  * A fixer that sums up its edits in code blocks will often lose its JSON this way, and use up its one correction round.
* **Rationale & Recommendation:**
  * Walk the fences in pairs, as `markdown.ts readBlocks` (L282-314) does, and take the last `json` block.
  * Add a test with a diff block before the JSON block.

### 🟡 R-M15. Untrusted text in PR-body and summary tables can break cells

* **Raw:** CD-M9
* **Affected Scope:** items 11, 12
* **Discrepancy Description:** `markdown.ts` does not escape `|`. A pipe in a library name or a version splits the cell and makes code-span content live. review-bot tests exactly this (`publish.test.ts:67-68`).
* **Rationale & Recommendation:**
  * Add a `tableCell()` helper that replaces `|` with `&#124;`, and use it for every cell.
  * Add tests.

### 🟡 R-M16. Marker JSON can close its own HTML comment, and review-bot has a hardened parser

* **Raw:** CD-M10 (extends Z8)
* **Affected Scope:** item 9
* **Discrepancy Description:**
  * `JSON.stringify` does not escape `-->`, and `fixText` comes from Mend. A fix text containing `-->` would end the comment early.
  * review-bot's `src/core/marker.ts` already enforces the rules a marker parser needs:
    * a marker on its own line, outside fences;
    * a bounded length;
    * each key once;
    * a rejection when more than one marker matches;
    * `neutralizeMarkers`.
* **Rationale & Recommendation:**
  * Escape `<`, `>` and `-` as `<`, `>` and `-`, or use base64url.
  * Copy `marker.ts`'s rules and `markdown-testing.ts`, with provenance notes.

### 🟡 R-M17. The default agent directory's `<action>` placeholder and merge behaviour are undefined

* **Raw:** CD-M14, IR-N-2, ST-8
* **Affected Scope:** items 26, 37
* **Discrepancy Description:**
  * The design does not say which module resolves `<action>`, or with what syntax.
  * `"command": "node"` depends on `PATH`.
  * It does not say whether a repository's agent directory replaces the defaults or is merged over them.
* **Rationale & Recommendation:**
  * `config.ts` replaces a literal `${ACTION_ROOT}`.
  * `"node"` becomes `process.execPath`.
  * A repository's settings are merged key by key over the defaults.
  * Reuse `readAcpAgents`'s validation.

### 🟡 R-M18. The App's commit identity and push are unspecified

* **Raw:** CD-M15, IR-N-6
* **Affected Scope:** item 30
* **Discrepancy Description:**
  * The design does not give the author or committer name and email (`<id>+<slug>[bot]@users.noreply.github.com`), or where the ID comes from.
  * It does not say how the push authenticates, or whether commits are local (unsigned) or made through the API (signed).
* **Rationale & Recommendation:**
  * Specify the identity and the remote and credential set-up.
  * Pass `-c commit.gpgsign=false -c core.hooksPath=/dev/null`.
  * Say what happens if the branch requires signed commits.

### 🟡 R-M19. `yaml` is missing from the dependencies

* **Raw:** CD-M13, IR-N-1
* **Affected Scope:** item 1, item 41
* **Rationale & Recommendation:**
  * Pin `yaml` 2.9.0, as review-bot does.
  * Name `review-bot/src/ci/workflow.test.ts` as the source for the workflow test (its SHA-pin regex and types).

### 🟡 R-M20. Absolute claims the design does not enforce

* **Raw:** ST-2, ST-5, ST-4
* **Affected Scope:**
  * L1246-1247: "No secret value is written";
  * L1467-1468: Mend "is the check that a fix worked";
  * L1464-1465: "after `full` mode works".
* **Rationale & Recommendation:**
  * Limit the secret claim to what `writeRecord` controls, or state the redaction step (Z11).
  * Say that Mend checks that the IDs are gone, and CI checks that the build passes.
  * Make the gate for removing Dependabot "E2E steps 3-6 pass".

### 🟡 R-M21. Undefined or clashing terms in the plan

* **Raw:** ST-6, ST-7, ST-3
* **Affected Scope:** L974-975, L1429, L1453
* **Discrepancy Description:**
  * "the executor" (L974-975) is never defined.
  * "orphan branch" (L1429) means something different in git.
  * L1453 predicts what bob will do.
* **Rationale & Recommendation:**
  * Name `stages/plan.ts` and `stages/publish.ts` instead of "the executor".
  * Write "the branch exists without an open PR".
  * Write "Without the jar, `./gradlew test` fails".

### 🟢 Nits

| # | Raw | Scope | Finding and recommendation |
| --- | --- | --- | --- |
| N1 | CD-N1 | item 21 | Prefer `allow_once` over `allow_always`, in review-bot's order. The field is `clientCapabilities`; the method is `session/set_model { sessionId, modelId }`. |
| N2 | CD-N2 | item 21 | Say where `AcpAgentConfig` is defined, and that `agent.env` is merged after the allowlist. |
| N3 | CD-N3 | item 22 | The fake agent already has a `deaf` scenario. It logs `GH_TOKEN`, and its first prompt uses the `fs/*` methods. Say which scenarios are kept. |
| N4 | CD-N4 | item 11 | Use `safeSummary` for `jobSummary`. |
| N5 | CD-N5 | item 27 | Reuse `writeOutputs` from `cli/ci.ts`. |
| N6 | CD-N6 | item 39 | Reuse review-bot's pinned SHAs for create-github-app-token, upload-artifact and download-artifact, and sidecar's checkout SHA. Choose SHAs for setup-java and cache/restore. Add `runs-on: ubuntu-24.04`. |
| N7 | CD-N7 | item 42 | Give the dtest cache `path` and `key` verbatim. Add `mkdir -p` and `apt-get install ant` on a miss. |
| N8 | CD-N8 | item 42 | Default `commitPrefix` already matches dependabot's `chore(deps):`. Say whether bob's prompt skips the ticket key and the `CHANGES.txt` line that AGENTS.md asks for. |
| N9 | CD-N9, IR-N-9 | item 40 | The fixture source is not in the repository, and the excerpt has only asm 5.0.3. Add synthetic cases: a High ID with no fix, a non-`UPGRADE_VERSION` fix type, and a `topFix` that differs between nodes. |
| N10 | CD-N10 | item 15 | Name `vulnerabilities[].severity`, which is lower case. Say a library name is a file name with a version. Take the fix from `topFix.fixResolution`, not `fixResolutionText`. |
| N11 | CD-N11 | item 25 | Copy the `ACP_PROVIDER` constant. |
| N12 | CD-N12 | item 32 | Only the doc comments of `command-args.ts` change. |
| N13 | IR-N-3 | item 17 | Say which environment variable the client reads, and whether `assertInstallationToken` is kept. |
| N14 | IR-N-4 | item 8 | Store `firstSeen` in the marker, or use the issue's `created_at`. |
| N15 | IR-N-5 | Verification step 2 | "A second run changes nothing" fails if "last seen" is rewritten. Skip unchanged bodies. |
| N16 | IR-N-7 | item 29 | Read the patch's paths with `git apply --numstat -z`. Test a rename into `.github/`. |
| N17 | IR-N-8 | Verification step 6 | A dispatch on an old branch needs the workflow file committed there. Confirm which IDs that tree reports. |
| N18 | IR-N-10 | items 9, 15 | Give IDs one canonical form for markers, the branch hash and titles. |
| N19 | IR-N-11 | items 10, 18 | List the labels and their colours, and say when `ensure-labels` is emitted. |
| N20 | IR-N-12 | items 31, 33, 7 | Make the run ID `GITHUB_RUN_ID` plus `GITHUB_RUN_ATTEMPT`. Mention the Actions access setting for a private vuln-bot repository, and `assertIsolatedLocation`. |
| N21 | ST-9, ST-10, ST-11 | L1149, L862, L1290, L955, L1351 | Fix "which win", the filler "itself", and "This is" openings. |
| N22 | ST-12, ST-13, ST-14, ST-18 | L879, L895, L1360, L1391, L1457 | Vague wording, "bad report", an unclear "it", a missing verb. |
| N23 | ST-15, ST-16, ST-17 | L995, L1228, L1422 | Define "inert" and "adopt". Write out "dedupe", "damaged markers" and "human text" in full. |
| N24 | ST-19, ST-20 | L1473-1478, L1481-1497 | A requirement is stated twice. The E2E wording mixes severity case, has an unnamed known case, and does not say who computes G-4. |
