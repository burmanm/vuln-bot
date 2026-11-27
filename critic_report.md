# Stage 7: Critic Review

**Target:** `docs/designs/vuln-bot.md`, FeatureRange (lines 1-829)

## Reviewer Status

| Reviewer | Standard | Status |
| --- | --- | --- |
| `egm-design` | feature-spec-standard | completed |
| `egm-structural` | feature-spec-standard | completed |
| `egm-style` | the style persona's own audit vectors | completed |

**Severity breakdown after removing duplicates:** 2 Blocker, 21 Major, 23 Nit.

Findings that repeat Stage 5 or Stage 6 are marked "(also S5/S6)". They are kept here only where this stage adds something new.

## Prioritized Findings (Blockers, then Major, then Nits)

### 🔴 B1. The fix job cannot check out a private repository with `permissions: {}`

* **Reviewer Lens:** `design`
* **Affected Scope:** diagram (L255-258), "Why each job holds what it holds" (L286-289), the NFR credentials table (L746), G-5 (L86-88). Confirmed by plan L1372.
* **Discrepancy Description:**
  * `riptano/cassandra-sidecar` is private (U-15).
  * `actions/checkout` with a `GITHUB_TOKEN` that has no `contents: read` cannot clone a private repository. The first real fix job would fail at step 1.
  * Adding `contents: read` puts a read token in runner memory, which bob can reach through sudo. That makes G-5 ("bob never holds a GitHub token") false.
* **Rationale & Recommendation:**
  * Use review-bot's prepare pattern (`review-bot.yml` L195-222, L255-269). scan-plan, which already has `contents: read`, packs a tarball of the scanned commit as an artifact. The fix job unpacks it and keeps `permissions: {}`.
  * If `contents: read` is chosen instead, reword G-5 and the credentials table.

### 🔴 B2. Everything the scan runs can read the App's private key in scan-plan

* **Reviewer Lens:** `design`
* **Affected Scope:** L244-252, L279-285, L745, Alternative H (L660-668)
* **Discrepancy Description:** The design's protections are "the token is created after the scan" and "the Gradle daemon is off". Neither protects the key, because:
  * Actions sends the runner every secret the job uses, including the App private key, when the job starts.
  * Hosted runners allow passwordless sudo, so any process from the scan can read the runner's memory. This is the 2025 tj-actions technique.
  * Processes other than Gradle daemons also outlive their step.

  These run in scan-plan:
  * Gradle plugins and build logic;
  * `0.5-SNAPSHOT` artifacts from a snapshot repository;
  * a Mend CLI downloaded unpinned, with no checksum.

  The private key can mint tokens with all of the App's permissions (`contents: write`, `pull-requests: write`) on every repository the App is installed on. That makes it the most powerful credential in the system.

  The reason given for rejecting Alternative H rests on these two protections, so it fails with them.
* **Rationale & Recommendation:**
  * Split scan from plan:
    * the scan job holds only the Mend secrets and uploads the report;
    * the plan job holds the App key and runs no build.

    The cost stated at L664-665 is about one minute and one more hand-off between jobs.
  * If three jobs stay, the design must say plainly that the scan's dependency chain can reach the App key. Pinning the Mend CLI with a checksum then becomes a requirement, not an open question.

### 🟡 M1. Scheduled `dry-run` runs bob every night, and the schedule has no "off" state (also S5-M1)

* **Reviewer Lens:** `structural`, `zoom-out`
* **Affected Scope:** CUJ 7 (L218-219), the Modes table (L450-454), rollout (L786-791), run time and cost (L774-777), G-1 and G-7
* **Discrepancy Description:**
  * Rollout step 1 leaves `VULN_BOT_MODE` unset, so the schedule is live in `dry-run` from day one. CUJ 7 says "not yet on".
  * `dry-run` runs bob and records no attempts, so every night repeats a full session for the same IDs.
  * The cost section counts only `full` mode.
  * The Technical Plan never says how a scheduled run picks its mode.
  * G-1 cannot hold in the default mode.
* **Rationale & Recommendation:**
  * Define in the Technical Plan how the mode is chosen for scheduled and for dispatched runs.
  * Decide whether a scheduled dry run starts bob.
  * Scope G-1 to G-3 to the modes they apply in.

### 🟡 M2. bob can write to this run's artifacts and to the repository's Actions cache

* **Reviewer Lens:** `design`
* **Affected Scope:** L286-289, L264-270, L382-383, L452
* **Discrepancy Description:** `permissions: {}` does not remove the Actions runtime token. The fix job needs that token to upload artifacts and to restore caches, and bob can read it from runner memory. This allows two attacks.

  **(a) Tampering with `plan.json`.** publish downloads `plan.json` after the fix job has run, and takes the mode, the IDs and `scanSha` from it. A tampered file can:
  * turn a dry run into a push and a PR, including a forced dry run on a non-default branch;
  * change the IDs and the base commit that publish checks against.

  **(b) Poisoning the Gradle cache.** "Saves no cache" cannot be enforced.
  * bob knows the hash of the merged build files, which is setup-java's Gradle cache key.
  * It can save a cache entry under that key in the default branch's scope.
  * The PR's CI, and CI after merge, then restore it.
  * A reviewer sees only a version change, so human review does not catch this.
* **Rationale & Recommendation:**
  * publish takes `mode`, `ids` and `scanSha` from `needs.scan-plan.outputs`, or checks a `plan.json` sha256 that scan-plan published as a job output.
  * scan-plan and publish never restore caches.
  * Either add cache poisoning to the accepted risks, or keep CI caches away from `vuln-bot/**` runs.

### 🟡 M3. bob's text can close unrelated issues and can fake a marker

* **Reviewer Lens:** `design`
* **Affected Scope:** L546-551, L751-755
* **Discrepancy Description:** `markdown.ts` cannot stop either of these:
  * **Closing keywords.** It leaves `#N` live by design. If bob's note says "fixes #7", merging the PR closes issue #7. That can be any issue in the repository, including issues filed by people, and vuln-bot will never reopen it.
  * **Fake markers.** Its marker guard knows only `<!-- review-bot:`. A `<!-- vuln-bot:pr … -->` inside bob's note survives. If the parser reads the raw body, the fake marker's IDs can block fix work or record `declined` on IDs it names.
* **Rationale & Recommendation:**
  * Neutralise closing keywords (fix, close, resolve) before `#N` or an issue URL in every untrusted string.
  * Extend the marker guard to `vuln-bot:`.
  * Parse only the marker at the position the bot places it, and reject a body that has more than one.
  * Render Mend's text in issue bodies the same way.

### 🟡 M4. The way a fix session ends never reaches the recorded outcome (also S5-M3, S6-1)

* **Reviewer Lens:** `structural`, `design`
* **Affected Scope:** G-3 (L78-81), L265, L385-388, L437-446, L514-515, L553-554
* **What this stage adds:**
  * If the 60-minute job timeout kills the fix job, no artifact exists. publish then does not run, and the issue gets no record. That breaks G-3's "records why it did not".
  * The rule that early failures are not recorded also contradicts G-3's wording.
  * Temporary failures that are recorded as `timed-out` park the ID with no end date. Under U-11, only a change in Mend's fix text or a retry label frees it. Those failures include slow Gradle runs, the dtest-jar build, network stalls, and provider outages after bob has started editing.
* **Rationale & Recommendation:**
  * Add a session-end field, or a separate fix-status artifact written by plain code.
  * Define what happens when the fix job produced no artifact.
  * Reword G-3.
  * Make `timed-out` and transport errors retryable up to a limit, for example three nights counted in the marker. Keep U-11 for `not-fixed` and `declined`.

### 🟡 M5. `not-fixed-after-merge` is recorded wrongly when a merge races the scan, and its detection is undefined

* **Reviewer Lens:** `design`
* **Affected Scope:** CUJ 3 (L175-184), L415
* **Discrepancy Description:**
  * **The race.** The scan resolves 240 project trees before the plan step reads GitHub. If a bot PR is merged in that window, its issue is already closed while the scan, taken before the merge, still reports the ID. The planner reopens the issue and records `not-fixed-after-merge`. That blocks retries and corrupts the G-4 measurement.
  * **Undefined detection.** "Closed by a merged bot PR" is not defined, and the issues list endpoint does not say which PR closed an issue.
* **Rationale & Recommendation:**
  * Record `not-fixed-after-merge` only when the PR's merge commit is an ancestor of `scanSha`.
  * Find the closing PR either through the timeline `closed` event, or as a merged bot PR whose marker names the ID and whose merge commit is in the scanned history.

### 🟡 M6. Comparing Mend's fix text, and merging findings, depend on order

* **Reviewer Lens:** `design`
* **Affected Scope:** L343, L421-428, CUJ 4 (L186-195)
* **Discrepancy Description:**
  * **Fix text order.** Mend's `fixResolution` lists versions in no stable order. In the excerpt, the jackson entry interleaves the 3.x and 2.x versions. If the order changes between scans, a declined PR is generated again every night.
  * **Merge rule.** Nothing says which node's `topFix`, `severity` or "fix available" wins when one ID appears on several library versions, as asm does.
* **Rationale & Recommendation:**
  * Normalise the fix text before comparing: split it, trim, remove duplicates, sort. Store the result or its hash.
  * Define a fixed merge rule: the union of fixes, the highest severity, and "available" if any node has `UPGRADE_VERSION`.

### 🟡 M7. One `lastAttempt` slot cannot track several PRs for the same IDs, and branch reuse overwrites closed PRs

* **Reviewer Lens:** `design`
* **Affected Scope:** L352-357, L380, L418, L543-545
* **Discrepancy Description:**
  * **The single slot.** Say PR #41 was declined, and after a fix-text change PR #57 is opened for the same IDs. The planner then records `declined` for #41 over #57's `pr-opened` record. Once both are closed, the two records overwrite each other every night.
  * **Branch reuse.** "Branch exists without an open PR, so replace it" force-pushes over a closed PR's branch. The old PR can then no longer be reopened, and its review history no longer matches. Alternative F rejected closing PRs for exactly this reason.
* **Rationale & Recommendation:**
  * Track processed PRs by number: either a list in the marker, or a label on each processed PR.
  * Use the branch name `vuln-bot/<hash>-<n>` with an attempt number, so a new attempt never reuses a closed PR's branch.

### 🟡 M8. A partial scan counts as usable and closes issues wrongly

* **Reviewer Lens:** `design`
* **Affected Scope:** L74, L348-350, CUJ 5 (L197-205)
* **Discrepancy Description:**
  * "Usable" means only "a non-empty list", and the scan ignores Mend's exit code.
  * If one Gradle project fails to resolve (the `0.5-SNAPSHOT` dependencies or `mavenLocal()`), its trees vanish, but the scan still counts as usable.
  * IDs reachable only through that project are then closed, and reopened the next night with comments.
* **Rationale & Recommendation:** Close an issue only after its ID is missing from two usable scans in a row, counted in the marker. Alternatively, set a minimum tree count in settings.

### 🟡 M9. Binary patches cannot be reviewed

* **Reviewer Lens:** `design`
* **Affected Scope:** L517-522, L530-534
* **Discrepancy Description:**
  * `git diff --binary` lets bob replace `gradle/wrapper/gradle-wrapper.jar`, or add jars.
  * The wrapper jar runs in every PR job that runs Gradle, including the PR's Mend run, which holds `MEND_USER_KEY`.
  * A reviewer cannot read a binary diff.
* **Rationale & Recommendation:**
  * Refuse `GIT binary patch` hunks, and point out any `gradle/wrapper/` change in the PR body.
  * This is much narrower than the path allowlist U-3 rejected. It is what keeps "humans review every PR" true.

### 🟡 M10. A bot PR can become invisible to the bot, and lookup by label is underspecified

* **Reviewer Lens:** `design`
* **Affected Scope:** L392-400, L546-552
* **Discrepancy Description:**
  * Creating a PR does not set its labels; that is a separate API call. If that call fails, the PR has no `vuln-bot` label, the lookup misses it, and bob opens a duplicate PR.
  * The REST list of PRs cannot filter by label.
  * Listing issues with `labels=vuln-bot` returns PRs as well as issues.
* **Rationale & Recommendation:**
  * Find bot PRs by the head-branch prefix plus the marker.
  * Re-apply missing labels on every run.
  * Filter PRs out of the issues list.

### 🟡 M11. cassandra-sidecar has no CODEOWNERS file, so bot PRs get no reviewer

* **Reviewer Lens:** `design`
* **Affected Scope:** L552
* **Discrepancy Description:** "CODEOWNERS applies" means that nobody is asked to review. An open bot PR blocks new attempts for its IDs, so a forgotten PR silently holds up a Critical fix.
* **Rationale & Recommendation:**
  * Make the reviewers or team configurable in `settings.json`.
  * List bot PRs older than N days in the summary and in the issue's status block.

### 🟡 M12. The ACP transcript can leak `BOB_API_KEY`

* **Reviewer Lens:** `design`
* **Affected Scope:** L89-92, L523, L559-568
* **Discrepancy Description:**
  * Actions masks secrets in logs, not in uploaded files.
  * If bob prints the environment, the key ends up in `transcript.jsonl`.
  * That file is kept for 90 days and anyone with read access to the repository can download it.
* **Rationale & Recommendation:** Strip known secret values from the transcript before uploading it, and shorten its retention.

### 🟡 M13. There is no Risks & Mitigations section

* **Reviewer Lens:** `structural`, `design`
* **Affected Scope:** L135-146, L114-115, L630, L739-770, L207-214
* **Discrepancy Description:**
  * The standard requires the spec to call out failure modes, security implications and scalability limits, and how each is handled.
  * Here that material is spread across Open Questions, Non-Goals, Alternative D, NFR > Security and CUJ 6.
  * Both open questions are really accepted risks.
  * The prompt-injection risk has no owner and no trigger for revisiting it.
* **Rationale & Recommendation:**
  * Add an H2 "Risks & Mitigations" table with these columns: risk, likelihood and impact, mitigation, status (accepted, mitigated or deferred), and the trigger for revisiting it.
  * Point the NFR and Non-Goals sections to it.

### 🟡 M14. Rejections rest on "the user chose" instead of reasons (also S6-12)

* **Reviewer Lens:** `structural`, `style`
* **Affected Scope:** L620, L668, L686-688, L714-716, L762
* **Discrepancy Description:**
  * The standard requires "specific, documented reasons".
  * At L668 and L714 the technical reason is already in the text, so "the user chose" adds nothing.
  * At L762 it is the only justification given for an accepted security risk.
* **Rationale & Recommendation:** State the technical reason, and cite the decision ID (U-n) instead of "the user".

### 🟡 M15. The retry label's removal is described two ways, and a request can be lost (also S5-N3)

* **Reviewer Lens:** `structural`, `design`
* **Affected Scope:** CUJ 4 (L193-195), L430-431, L553-555
* **Discrepancy Description:**
  * CUJ 4 says the label is removed "when it starts". The Technical Plan says publish removes it after recording the attempt.
  * In `issues` or `dry-run` mode, when the fix job produces no output, or after an early failure, publish never runs and the label stays.
  * If someone adds the label during a run, publish removes it and the request is lost.
* **Rationale & Recommendation:**
  * Align CUJ 4 with the Technical Plan.
  * State that the label persists until publish runs.
  * Remove the label only if it was present when the plan read the issues.

### 🟡 M16. The Problem's main hard case is outside the launch scope

* **Reviewer Lens:** `structural`
* **Affected Scope:** L47-52, L593-595, L606-607, L817-819
* **Discrepancy Description:**
  * The asm alignment from `88e88afa` is the Problem's example of what Dependabot cannot do, and Alternatives A and B are rejected partly on it.
  * But the asm CVEs are Medium, so the case is excluded at launch, which covers High and Critical only.
* **Rationale & Recommendation:** Either say in the Problem section that asm-type cases are a target after launch, and base the A and B rejections on reasons that hold at launch (Mend is the compliance list; the PSIRT work reuses the code). Or give a High or Critical example of a hard fix.

### 🟡 M17. No user journey shows a failed fix

* **Reviewer Lens:** `structural`
* **Affected Scope:** CUJs (L148-226) versus G-3 and the outcomes table
* **Discrepancy Description:** No CUJ covers bob reporting `not-fixed`, timing out, or publish refusing the patch.
* **Rationale & Recommendation:** Add a CUJ for "bob cannot fix, or the patch is refused". It should show the comment, the recorded outcome and the conditions for a retry.

### 🟡 M18. The Overview and two goal headings claim more than the design does

* **Reviewer Lens:** `style`
* **Affected Scope:** L11-12, L78, L94
* **Discrepancy Description:**
  * The Overview says vuln-bot "keeps a repository's dependencies free of known vulnerabilities". In fact it tracks them and proposes fixes, and some have no fix.
  * G-3's heading drops the "or a recorded reason" half of its own body.
  * G-7 says "Safe to test", but `full` mode opens PRs and the design accepts a security risk.
* **Rationale & Recommendation:** Rewrite:
  * the Overview as "tracks known vulnerabilities … as issues and opens PRs that fix them";
  * G-3 as "Every fixable finding gets a PR or a recorded reason";
  * G-7 as "Testable in stages in the target repository".

### 🟡 M19. Claims about the agent's quality are stated as fact

* **Reviewer Lens:** `style`
* **Affected Scope:** L59-60, L619-620
* **Discrepancy Description:** "can read it the way a person does" and "judgment the agent does well" are stated as fact. G-4 treats the same thing as still to be measured, and Alternative C is rejected on the strength of these claims.
* **Rationale & Recommendation:** Say "is expected to … G-4 measures whether it does."

### 🟡 M20. Quantities used as reasons have no numbers

* **Reviewer Lens:** `style`
* **Affected Scope:** L54, L57, L504-505, L613, L647, L705-706, L780-782
* **Discrepancy Description:** These are used as reasons, but none has a number:
  * "Most fixes are mechanical";
  * "in seconds";
  * "longer than a full Gradle build";
  * "Conflicts are rare at this volume", which is used to reject Alternative F;
  * "a few dozen … far below any rate limit", which is used to dismiss the rate-limit risk.
* **Rationale & Recommendation:** Replace each with the number behind it, for example "four of six fixes in `88e88afa`", "2 IDs at High", or "about N calls against 5,000 per hour".

### 🟡 M21. G-4 cannot be measured (also S5-M6, S6-6)

* **Reviewer Lens:** `structural`
* **What this stage adds:** When a fix works, `Fixes #N` has already closed the issue. The planner has no row for "ID not in scan, bot issue closed", so a success produces no action and no record. Only failures are counted.
* **Rationale & Recommendation:** Add a planner row that records `confirmed-fixed` for the IDs of merged PRs that are absent from the scan, and derive G-4 from those rows.

### 🟢 Nits

| # | Lens | Scope | Finding and recommendation |
| --- | --- | --- | --- |
| N1 | design | L242 | "Never cancelled" is inaccurate: with `cancel-in-progress: false`, a pending run is still replaced by a newer one in the same group, so a waiting manual dispatch can be dropped. State this, or use separate groups. |
| N2 | design | L359-372, L553-555 | The issue body is read, changed and written back over a window of about 100 minutes, so a person's edit can be overwritten. Re-read the body just before each write. |
| N3 | design | L413-428 | If opening an issue fails, the ID can still become fix work with no `#N` to reference. An ID without an issue must not be fix work. |
| N4 | design | L417, L404-407 | A severity drop below the threshold is closed as "no longer reported"; give it its own reason. Also say that IDs outside the `--ids` filter are left alone. |
| N5 | design | L486-488 | Ecosystem detection should also match `settings.gradle.kts` and `build.gradle.kts`. |
| N6 | design, structural | L158, L396-398 | The title names one library and is also the fallback key. Define a title template, and say whether it changes when the libraries or severity change. |
| N7 | design | L419 | `mergeable` is often null on first read. Define the handling: retry once, or report "unknown". |
| N8 | structural | L801, L815 | Additional Resources and Future Improvements are H3s under NFR. Promote them to H2. |
| N9 | structural | L7, L735, L799, L828 | Horizontal rules are used inconsistently. |
| N10 | structural | L259-271 | Some of the diagram's right borders are off by one column. |
| N11 | structural | L409-419 | The planner table mixes per-ID and per-PR rows. Split it, and list the rows where nothing happens. |
| N12 | structural | L383 vs L486-488 | The single `ecosystem` field conflicts with the "runs both paragraphs" rule. (also S5-M4, S6-7) |
| N13 | structural | L89-93, L559-568, L778 | The run-record contents are listed three times, and the lists differ (prompt, tool-call count). Keep one list as the source of truth. |
| N14 | structural | multiple | The same facts are repeated in several places: the credentials three times, the `.github/` refusal six times, the time limits twice, the daemon setting three times, and the Overview against "The proposal". Keep one canonical statement and cross-reference it. |
| N15 | structural | L750, L755, L107, L648 | "See the implementation plan" is a dangling reference, H-51 is unexplained, and "Bob desktop" is capitalised differently from `bob`. |
| N16 | structural | L588-733 | The 15 alternatives mix product-level and internal choices. Group them, or add an index. |
| N17 | style | L93, L212, L140, L515, L30, L598, L19, L64, L41, L454, L764, L233 | Idioms such as "turn the run red", "the last stop", "machinery", "in step", "when someone looks", "Does everything" and "if wanted". Replace each with the plain term. |
| N18 | style | L37 | "late" is not supported by anything in the document. Write "in batches", or give a time to fix. |
| N19 | style | L603, L639, L684 | "Mature", "is clearer" and "for no gain" have no stated basis. |
| N20 | style | L281-282, L666-667 | "trusted because it was merged" is a design assumption. Say "which the design treats as trusted". |
| N21 | style | L332-385 | "This is" is repeated after each bold contract label. Drop it. |
| N22 | style | L190, L159-160 | The CUJ 4 "When" line has no verb, and "checks that the build still works" is vague. |
| N23 | style | L594, L733, plus about 15 uses | "No known licence" and "current" are ambiguous, and "plain code" is never defined. |
