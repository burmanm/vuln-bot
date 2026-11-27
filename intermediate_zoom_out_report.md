# Stage 8: Intermediate Zoom Out

**Target:** `docs/designs/vuln-bot.md`, the full file (L1-1498). The design has not been edited since the earlier stages.

**Reviewer:** `egm-zoom-out`, using the zoom-out standard. The reviewer read the Stage 5, 6 and 7 reports and `concepts_brief.md`. It spot-checked review-bot's workflow (`review-bot.yml`) and `markdown.ts`, and cassandra-sidecar's CODEOWNERS and its workflows' use of caches and secrets.

**Status:** completed.

**Verdict:** Both critic blockers are real, but the critic's fixes are larger than they need to be.

- About half of the critic's additions are needed, in a smaller form.
- About a third over-build the design.
- Three conflict with decisions the user already made.

One change to which job holds which credential (Z1) removes several findings at once.

## Findings

### Z1. 🔴 Blocker: keep three jobs, use the job's own token for the plan stage, and hand the code to the fix job as a tarball

**Concerns:** Critic B1, B2 and M2(a); S5-N5; S6-10; Alternative H.

**Judgment:**

- **B1 is real.** A job with `permissions: {}` cannot check out a private repository.
- **B2 is real.** The App's private key sits in runner memory while Gradle, the snapshot dependencies and an unpinned Mend CLI run in the same job.
- **The critic's fix for B2 is too big.** Adding a fourth job reopens Alternative H, which the user decided against. There is a smaller fix:
  - The plan stage needs only `issues: write` and `pull-requests: read`. The job's own `GITHUB_TOKEN` can grant both through job-level `permissions:`.
  - The App's identity is needed only in publish, because only PRs opened by the App trigger CI (U-10). Moving the App key into publish alone fixes B2 without a new job.
- **For B1, one option conflicts with U-3.** Giving the fix job `contents: read` would mean bob holds a GitHub token. The tarball hand-off is review-bot's existing prepare pattern (`review-bot.yml` L195-222) and is consistent with U-3.

**Recommendation:**

- **scan-plan job.**
  - Permissions: `contents: read`, `issues: write`, `pull-requests: read`. The plan stage uses `github.token`, and the job holds no App key.
  - Check out with `persist-credentials: false`.
  - Before the Mend step, tar the checkout and upload it with `retention-days: 1`. The tarball must include `.git`: fix.ts checks that `HEAD == scanSha` and runs `git diff --cached <scanSha>`, and `git archive` would break both.
  - Write down what remains exposed: during the scan, anything that runs could use a token that can write issues on this one repository.
  - Issues and comments will be authored by github-actions[bot] instead of the App. That only changes how they look, because lookup goes by label and marker.
- **fix job.** Unpack the tarball. Keep `permissions: {}`.
- **publish job.**
  - The only job that holds the App key.
  - In `dry-run` it uses `github.token` with `contents: read` and creates no App token.
  - It checks `plan.json` against a sha256 that scan-plan publishes as a job output.
- **Consequences.** Alternative H's stated reason now holds. Pinning the Mend CLI can stay an open question.

### Z2. 🟡 Major: Gradle cache poisoning is real and wider than the critic said; record it as an accepted risk instead of building against it

**Concerns:** Critic M2(b).

**Judgment:**

- The fix job cannot be stopped from saving a cache, because bob can read the Actions runtime token through sudo.
- A cache saved by a scheduled run lands in the default branch's scope.
- In cassandra-sidecar, `publish-test-artifacts.yml` (L31-54):
  - restores the Gradle cache (`cache: 'gradle'`);
  - holds `contents: write` and `packages: write`;
  - runs on `workflow_run` on `trunk`, or on `workflow_dispatch`.
- So a poisoned Gradle cache could reach a job that writes packages, without any human review. The accepted risk at L756-762 assumes a person reviews the PR before merge, so it does not cover this path.
- Nothing cheap fixes this in the current shape.

**Recommendation:**

- Add this path to the accepted risk, naming `publish-test-artifacts.yml`, and get the owner's explicit decision on it.
- Name the structural fix for later: run bob outside the default branch's cache scope.
- Make scan-plan and publish restore no caches. This costs nothing.
- Build nothing else in v1.

### Z3. 🟡 Major: map each way the fix job can end to a recorded outcome; do not add an attempt counter

**Concerns:** S5-M3, S6-1, Critic M4.

**Judgment:**

- The contradiction in how outcomes are recorded must be fixed.
- The critic's automatic retries for `timed-out` would over-build the design, and they conflict with U-11 (retry only when the fix text changes, or when someone adds the label).
- At about 2 IDs a night, the retry label is the intended way to recover.

**Recommendation:**

- Use S5-M3's table: decide the outcome before checking the result's schema. Plain code writes `endedBy` into a file of its own.
- Add one rule for a missing fix artifact, for example when the job timeout killed the fix job:
  - every requested ID gets `timed-out`;
  - publish runs on `!cancelled()` and takes the requested IDs from scan-plan's outputs.

  Recording `timed-out` stops the same 60-minute attempt from repeating every night.
- Note that the outcome classification comes from bob's VM, so it cannot be fully trusted. At worst it records the wrong outcome, which is acceptable.
- An optional simplification: `not-fixed`, `timed-out` and `refused` follow the same retry rule. One `failed` outcome with a reason would make the schema and the tests smaller.
- Reword G-3 to match.

### Z4. 🟡 Major: a scheduled run should do nothing until the schedule is turned on

**Concerns:** S5-M1, Critic M1.

**Judgment:** This change is needed. Without it, every night costs a full bob session, and CUJ 7 is contradicted.

**Recommendation:**

- Add a job-level condition that skips the run when the event is `schedule` and `VULN_BOT_MODE` is unset.
- Add one sentence saying that G-1 to G-3 apply only in the `issues` and `full` modes.
- Nothing more is needed.

### Z5. 🟡 Major: find bot PRs and issues by fixed rules, without lists or counters in the marker

**Concerns:** Critic M10 and M7; S6-7; Critic N2 and N3.

**Judgment:**

- **Two problems must be fixed:**
  - PRs can be missed. The REST pulls endpoint cannot filter by label, and adding the label is a separate call that can fail. So `listBotPrs()` as written can miss a PR, and the bot would then open a duplicate.
  - A single `lastAttempt` slot alternates between two closed PRs.
- **The critic's fixes over-build.** Its fixes are a list of PRs in the marker, an attempt number in the branch name, and re-applying labels on every run. Together with the counters proposed in M4 and M8, these would turn the issue marker into a state store.

**Recommendation:**

- Find bot PRs through the pulls list, by head-branch prefix plus the PR marker. Labels then only matter for display, so drop "re-apply labels".
- Filter items that have a `pull_request` field out of the issues list.
- Record `declined` only for a PR whose number is higher than `lastAttempt.pr`. The record then never moves backwards.
- Name branches `vuln-bot/<hash>-<run_id>`:
  - a re-run of the same run keeps its `run_id`, so it can still adopt a branch left by a crash;
  - a new attempt never overwrites the branch of a declined PR.

  Fix-work rule 2 already excludes IDs that have an open PR, so the bot never needs to adopt another run's branch.
- publish lists the bot issues again itself. This answers S6-7 (how publish maps IDs to issue numbers) and N2 (stale issue bodies). An ID that has no issue gets no `Fixes` line, which settles N3.

### Z6. 🟡 Major: define how `not-fixed-after-merge` is detected, and guard against a merge racing the scan

**Concerns:** Critic M5.

**Judgment:** This is needed. The planner row is undefined, and both G-4 and the blocking of retries depend on it. The timeline API is not needed.

**Recommendation:**

- Use the bot PR list the bot has already fetched: a merged PR whose marker names the ID.
- Record the outcome only when that PR's merge commit is in the scanned history. Either one call to the compare API, or `merged_at` being no later than the scanned commit's date, is enough to check this.

### Z7. 🟡 Major: one normalisation rule for the fix text and for merging findings

**Concerns:** Critic M6.

**Judgment:**

- The narrow form of this is needed. If the order of the trees changes which node supplies the fix text, the bot regenerates the same declined PR every night.
- A hash is not needed. Comparing the sorted tokens is still a string comparison, so U-5 and U-11 hold.

**Recommendation:** Add three rules to mend.ts:

- the fix text is the sorted, de-duplicated set of comma-separated tokens from every node for the ID;
- the severity is the highest one;
- the fix is available if any node has `UPGRADE_VERSION` with non-empty text.

### Z8. 🟡 Major: closing keywords and fake markers need a narrower fix

**Concerns:** Critic M3.

**Judgment:**

- `markdown.ts` turns `<` into `&lt;` in prose, so a fake marker survives only inside code. Its marker guard at L51 knows only `review-bot:`.
- Closing keywords are a real problem. `#N` stays live (L22-24), so "fixes #7" in bob's note would close issue #7 when the PR merges.
- Rendering Mend's text in issue bodies the same way is not needed for this, because issue bodies never close issues.

**Recommendation:**

- Read only the marker at the position where the bot writes it. That alone defeats fake markers, whatever the escaping does.
- In the PR body, break every `#<digits>` in bob's text with a zero-width space, as `markdown.ts` already does for mentions. Alternatively, keep bob's note out of the PR body.

### Z9. 🟡 Major: measure G-4 with a count, not a new planner row

**Concerns:** S5-M6, S6-6, Critic M21.

**Judgment:** The critic's `confirmed-fixed` row would need state recording which PRs were already counted, which over-builds the design. Only failures need recording, and Z6 already records them.

**Recommendation:**

- Define G-4 as:
  - 1 − (IDs recorded `not-fixed-after-merge`) ÷ (IDs in the `Fixes` lines of merged bot PRs).
- Both numbers can be counted from the PR markers and the reopen comments, by a person from time to time or by a small script.
- Replace "tracked from the run records" with this definition.

### Z10. 🟡 Major: binary patches can be refused with no new code

**Concerns:** Critic M9.

**Judgment:**

- This change is needed.
- It does not conflict with U-3: it filters by kind of change, not by file path.
- It keeps U-3's own premise true, that humans review every PR.

**Recommendation:**

- Drop `--binary` from `git diff`. `git apply --check` then fails on any binary change, and the existing `refused` path handles it.
- Optional, a nit: point out changes under `gradle/wrapper/` in the PR body.

### Z11. 🟡 Major: redact the transcript

**Concerns:** Critic M12.

**Judgment:** This is needed and takes about two lines.

**Recommendation:**

- Remove the value of `BOB_API_KEY` from the transcript and the record before writing them.
- Set a short `retention-days`.
- Note that bob could deliberately get around the redaction. A dedicated key with a spending limit covers that case.

### Z12. 🟢 Nit: do not add "two clean scans before closing" in v1

**Concerns:** Critic M8.

**Judgment:**

- The brief deferred this explicitly (in its table of dropped findings and in Alternatives).
- A minimum tree count would change what "usable" means in U-12.
- A wrong close costs one close and one reopen, which is the same cost U-4 accepts.

**Recommendation:** Leave it out. Optionally, log the tree count in the run record.

### Z13. 🟢 Nit: CODEOWNERS

**Concerns:** Critic M11.

**Judgment:**

- Confirmed: cassandra-sidecar has no CODEOWNERS file, so the design's statement that "CODEOWNERS applies" (L552) is false.
- Flagging bot PRs that have been open too long would over-build the design.

**Recommendation:** Either add one optional `reviewers` setting, or state that the bot requests no reviewer.

### Z14. 🟢 Nit: the design's handling of the retry label departs from U-19

**Concerns:** Critic M15, S5-N3.

**Judgment:**

- U-19 says the label is removed "when it starts the attempt".
- The design removes it in publish, after the attempt is recorded. The design's version is better, but it changes a decision the user made.

**Recommendation:**

- Ask the user to confirm amending U-19.
- For a label added while a run is in progress: `plan.json` lists the labels the plan stage saw, and publish removes only those.

### Z15. 🟢 Nit: the documentation fixes should move text, not add it

**Concerns:** Critic M13, M14, M16-M20, N14.

**Recommendation:**

- **The Risks section (M13).** Build it from material that already exists:
  - the accepted risk;
  - Z2 (cache poisoning) and Z11 (the transcript);
  - the `session/cancel` question and pinning the Mend CLI.

  Delete the scattered copies, which also deals with N14. Add no new risks and no owners.
- **CUJs (M17).** Prefer Z3's outcome table to a new CUJ. Add at most one short CUJ.
- **Numbers (M20).** Use only the numbers that are known: 2 IDs, and 4 of 6 being one-property edits.
- **"The user chose" (M14).** Cite the U-number instead. Alternative H's reason changes after Z1.

### Z16. 🟢 Nit: two earlier findings against over-building still stand, and fixing them removes several critic nits

**Concerns:** S5-M4, S5-M5, Critic N5 and N12, and S6-7 (the ecosystem part).

**Recommendation:**

- Drop `FindingSource`, `go.ts`, detection of several ecosystems, and `routing.ts`.
- That also removes N5, N12, and the confusion about the `ecosystem` field.
- G-8 stays enforced by one test on imports.

### Z17. 🟢 Nit: the design departs from the brief on pinning the Mend CLI without saying so

**Concerns:** Brief R9.

**Judgment:**

- The brief's R9 lists pinning the CLI by version and checksum as work to do. The design turned it into an open question.
- After Z1, pinning no longer protects the App key.

**Recommendation:** Say explicitly in the design that it departs from the brief here.

## Proposals that conflict with settled decisions

| Proposal | Conflicts with |
| --- | --- |
| Critic B1, option of giving the fix job `contents: read` | U-3 |
| Critic B2, a fourth job | the user's choice of three jobs (Alternative H) |
| Critic M4, automatic retries | U-11 |
| Critic M8, two clean scans or a minimum tree count | the brief's deferral, and U-12 |

Two more points:

- The design's handling of the retry label already departs from U-19 (Z14).
- M4's counter, M7's list and M8's counter would together turn the issue marker into a state store.

## The necessary changes, ranked

1. **Z1.** The plan stage uses `github.token`. The App key is only in publish. The fix job gets the code as a tarball that includes `.git`. publish checks `plan.json` against a hash.
2. **Z3.** A table from each way the fix job can end to its recorded outcome, plus the rule for a missing artifact.
3. **Z5.** Find PRs by branch prefix and marker. Filter PRs out of the issues list. Record `declined` only for newer PRs. Add a run ID to branch names. publish lists the issues again itself.
4. **Z4.** Scheduled runs do nothing while `VULN_BOT_MODE` is unset.
5. **Z2.** Record cache poisoning as an accepted risk, including the `publish-test-artifacts.yml` path. No cache restores in scan-plan or publish.
6. **Z6 and Z7.** Detect `not-fixed-after-merge` with the merge-in-scan check, and normalise the fix text and the merge rule.
7. **Z8, Z10 and Z11.** Read markers only at their fixed position and break `#N` in bob's text. Drop `--binary`. Redact the transcript.
8. **Z9.** Reword G-4 as a count.
9. **Z14.** Ask the user to confirm amending U-19.

Everything else is documentation, or optional.
