# Scan isolation and typed pipeline: rollout

The plan for [ADR 0007](../adr/0007-typed-pipeline-and-scan-isolation.md). It
holds the order of the milestones, what each must show before it merges, and
where its record is. The ADR holds the decision and the boundaries.

## Rules for every change

- **Parity gate.** `python tools/parity.py P B --bundles <frozen sets>` runs the
  test suite, then verify, replay, table and serve on the frozen sets. The
  gate's report on the change equals its report on the master it starts from:
  every verdict, deciding row and reason is unchanged unless the change says
  otherwise. The frozen sets stay outside the repository (ADR 0003 amendment
  1); a change cites their manifest hashes.
- **Before and after record.** One file under `docs/scoring/`, as ADR 0003 §7
  requires, with no extension named.
- **Verdict changes.** A change that can move a verdict lists every affected
  package by hash, with its old and new deciding row, for the owner's approval
  before it merges. It bumps `DECISION_VERSION`.
- **Rollback.** One setting or a plain revert. A rollback never lowers the
  coverage floor (ADR 0005 §1.4).
- **Inherited code.** A change that removes, replaces or reuses inherited code
  updates `docs/NOTICE` in the same change.
- **One change, one purpose.** No unrelated refactoring, formatting or cleanup.
- **Nothing is turned on by merging.** A new path starts off or in compare or
  shadow mode. Turning it on in production is its own approval.

## Settings

| Setting | Values | Default | Introduced in |
|---|---|---|---|
| `SCAN_PIPELINE` | None. Nothing reads it since the workflow was removed | None. Production keeps `typed`, because the build before the removal reads it | I7 |
| `WORKER_MODE` | `off`, `shadow`, `enforce` | `off`, then `shadow` in I9 and `enforce` in I10 | I9 |

A private upload is never narrated, and no setting changes that (ADR 0007 §8).

## Order and state

| Order | Change | State | Record |
|---|---|---|---|
| I1 | Model text only after the verdict, none for private uploads, a permit on every model call | Merged, #439 | [narration after the decision](2026-12-narration-after-decision-diff.md) |
| I2 | A run record for every analyzer run, reported only | Merged, #440 | [run records](2026-12-analyzer-run-records-diff.md) |
| S1 | Semgrep started with a fixed environment | Merged, #442 | [Semgrep environment](2026-12-semgrep-environment-diff.md) |
| I4 | SHA-256 of the package at intake, before parsing | Merged, #441 | [intake hash](2026-12-intake-hash-diff.md) |
| I5 | Evidence record version 1 | Merged, #443 | [evidence record](2026-12-evidence-record-diff.md), [format](evidence-record-v1.md) |
| | Stable rule ids and evidence text | Merged, #444 | [stable ids](2026-12-evidence-stable-ids-diff.md) |
| I3 | Deadlines that stop work, and incomplete runs become coverage gaps | Not started | one record per part |
| I6 | Independent verifier and conformance cases | Merged, #448 | [verifier](verifier.md), [record](2026-12-independent-verifier-diff.md) |
| I7 | Typed coordinator beside the workflow, compare mode | Merged, #449. The workflow and compare mode were removed after the cutover | [typed pipeline comparison](2026-12-typed-pipeline-compare.md) |
| I8 | Cutover to the typed coordinator, in three steps: I8a, the production windows, the cutover by the setting. Then the removal of the workflow | I8a merged, #452. The window and the cutover were on 2026-12-22. LangGraph is removed. The dates are under I8 | [compare mode evidence](2026-12-compare-mode-evidence.md) |
| I9 | Workers in the same container, shadow mode | I9a merged, #456: the launcher, the profile and the self-test, which no scan uses. Shadow mode not started | [worker self-test](2026-12-worker-selftest.md) |
| I10 | Workers enforced | Not started | |

I3 waits on a count from production run records, which is a production read
and needs its own approval. I6 and I7 did not depend on I3 and merged before
it. I8 needs I6 and I7. I9 needs I7, and I10 needs I9.

## I3. Deadlines that stop work

ADR 0006 §7.3 already requires it and ADR 0005 §2.2 requires one change and
one verdict diff per part, so it is a series.

| Part | Change |
|---|---|
| 3a | A hard deadline for Semgrep that ends its whole process group |
| 3b, 3c | A deadline for each other analyzer that reads the package, one part each |
| 3d | A deadline for the whole scan, which ends it as an open failure with no verdict |

In every part, a run that is stopped or fails becomes a coverage gap (ADR 0006
§7.3), so a part can move a verdict from allow to review, and 3d can end a late
scan as a failure instead.

**Evidence required to authorize each part.** A count from production run
records over a period the owner chooses: how many scans that ended in allow had
a late or failed run of that analyzer. The list of those packages by hash, with
the old and new deciding row. The frozen sets replayed under the new mapping,
with every change listed. The before and after report of ADR 0003 amendment 1
§A2, because the policy document changes.

**Acceptance tests.** An injected timeout in each analyzer ends as a coverage
gap and row R5, never as a clean result. After a Semgrep deadline, no process
of its group is left. A scan past the whole-scan deadline ends as failed,
releases its slot and leaves the previous report in place.

**Rollback.** Return to the previous policy document version. Decisions made
under the stricter mapping keep their recorded version and hash.

**Owner decisions.** The required runs per dimension. The deadline values.
Whether a whole-scan deadline gives a failure or a review.

## I6. Independent verifier

**Change.** `tools/verifier/`: a program in plain JavaScript on Node with no
packages, sharing no code with the scanner. It reads one evidence record and
the policy file the record pins, checks the record, derives the decision from
the record's inputs and the policy, and reports every difference. Public
conformance cases with synthetic data in `tests/conformance/cases/`, a new
parity check, and a CI step that runs the public cases. Documentation in
`verifier.md`.

**Acceptance tests.**

- It needs no database, network, model, key or scanner run, and it imports
  nothing from the repository's Python code. It runs and passes from a copy
  that holds only its own folder, the cases and the policy files.
- It checks the record's kind and version, both record hashes (RFC 8785), the
  policy file's hash and the pinned policy hash (the sorted, compact JSON form
  the scanner uses for the policy). It supports policy versions 0, 1 and 2 and
  refuses any other, and it refuses version-0 records.
- It derives the observations, findings, grades, assessments, deciding row,
  ordered reasons and verdict from the inputs and the policy alone. What the
  record states about them is checked, never used.
- It agrees with the scanner on every version 1 record in the frozen sets, for
  the verdict, the deciding row and the ordered reasons (claim, level and
  finding ids). The change cites each set's manifest hash.
- Positive and negative cases: a valid record; an altered verdict, deciding row
  or reason; an invalid hash; an unsupported policy version; a policy hash that
  does not match; missing inputs; a malformed record; an unknown record version;
  a version-0 record.
- Cases for the paths the frozen sets do not reach: rows R1 and R2, including an
  organization exception against a violation, marked undecided (ADR 0006
  decision D4); the bases `static_flow`, `runtime_observed` and `asserted`,
  with the policy's cap on asserted evidence; every registry claim the frozen
  sets never produce; every grading cell; an unmapped rule match (ADR 0006
  §7.4); a derived finding; one observation repeated many times (ADR 0006 §10);
  coverage `none`; a scan where nothing was analyzed; monotonicity. Each case
  gives the same result in the verifier and in the scanner's `evaluate()`.
- Changing any single grading cell or row in a copy of the policy makes at
  least one case fail.
- Its output is deterministic and machine-readable. It exits nonzero on any
  disagreement or refusal.

**Verdict effect.** None. It changes no scanner code. **Rollback.** Remove the
folder, the cases and the CI step.

## I7. Typed coordinator beside the workflow

This section describes the change as it merged. The workflow, the setting and
compare mode were removed after the cutover (I8).

**Change.** `pipeline/`: the typed coordinator, the step list, the
`SCAN_PIPELINE` setting and compare mode (ADR 0007 §4). The workflow stays the
default. The step functions are shared: they return a plain `Step`, and the
workflow turns it into the framework's command. The API's scan runner chooses
the path through one function and is otherwise unchanged. Nothing in the change
sets `typed` or `compare` in any deployed environment.

**Acceptance tests.** Two comparisons, run outside the repository on the frozen
packages. Neither substitutes for the other.

*Comparison A, deterministic orchestration.* Both paths scan through the API's
scan runner with identical inputs: the same package bytes; the saved store
listings; Semgrep's output recorded once per package with the current rules and
given to both paths; stubs for store downloads, the chrome-stats.com lookup and
the model clients; the same policy, rulepacks, configuration, source tree and
start folder; and a fixed `PYTHONHASHSEED`, then the whole comparison again with
two other seeds. Every outside connection is refused and counted. Compared:
intake identity, the inputs each analyzer was called with, analyzer outcomes and
reasons, findings, coverage, the evidence record, governance inputs, the
decision table's inputs, verdict, deciding row, ordered reasons, rejection and
failure behavior, the saved report, the results file, the scan history entry,
and side effects (files written, programs started, connection attempts, model
requests). The failure cases are included: a package refused for too many
files, an injected analyzer error, an injected timeout, the bad-archive cases, a
failed download, the rate-limit path, an analysis step that fails, an input that
is not a package, and the store route with a saved listing and a stubbed
download.

Pass: zero differences outside a list of volatile fields written before the run
(scan id, timestamps, durations, run ids, and the record hash that covers
them). Where a list's order or numbering follows the order in which parallel
work finishes, so that two runs of the same path on the same input differ, the
list is compared by content, and injected changes show that the comparison
still finds a real difference.

*Comparison B, live integration.* Both paths scan the same packages with the
real analyzers, no keys, no model and no network, in containers limited to 4
CPUs, 3 GiB of memory with no swap and 512 processes, built from the change's
commit, one scan at a time. The passes run old, new, new, old, so each path is
also compared with itself. Recorded for each scan: limits, concurrency, Semgrep
version and thread count, rulepack hashes, timing, each Semgrep call's return
code and time, the container's memory events and confirmed out-of-memory kills,
timeouts, findings, coverage, verdict and deciding row, and rejection and
failure.

Pass, for this change: the verdict and the deciding row are equal for every
package in every pair, and any difference in either, in any pair, goes to the
owner with its recorded cause for a decision. Every difference in findings or
coverage between old and new has a recorded analyzer cause (a timeout, a kill
or a nonzero return), and the old-old and new-new pairs show the same kinds of
difference at a similar rate. A difference without a recorded cause fails the
change. Comparison B covers the local-package path; the store path's live
comparison is the production sample of I8.

**Record.** `2026-12-typed-pipeline-compare.md`: counts only, no extension
named.

**Verdict effect.** None. The workflow serves. **Rollback.** `SCAN_PIPELINE=langgraph`,
or remove `pipeline/`.

**After both comparisons passed, each as its own change with its own record.**
The store listing fetch moved out of the decision step into a lookup step
before it (ADR 0007 §4.8, ADR 0005 §4.5;
[record](2026-12-listing-lookup-diff.md)). Then I8.

## I8. Cutover

Three steps, each with its own approval: I8a, the production windows, and the
cutover by the setting. The removal of the workflow followed. All are done. The
first two parts below describe the plan. The dates, and what differed from the
plan, are at the end.

### I8a. Compare mode produces the evidence

**Change.** In compare mode the typed run seals its own evidence record from its
own state, with the function cleanup uses. Cleanup's file work is not done
twice: its input is compared, and the typed run is given the workflow's file
list. The two records are compared field by field, and their content hashes
must be equal. Record version `1.1` adds `scan.coordinator`, the path that
wrote the record, `langgraph` or `typed`, written by both paths and outside the
content hash. A rule of its own checks that each record compare mode sealed is
version `1.1` and whole on its own, with a valid record hash, that the served
record names `langgraph` and that the typed record names `typed`. The verifier
refuses a `1.1` record that names neither, with its own reason, and reads `1.0`
records as before.

Compare mode logs one line for each scan, at warning level. It holds how each
path ended, whether each sealed a record, the time each took and the
comparison's own time, step names from the fixed list, an error's type and the
step that raised it, the places that differ with every name outside a fixed
list written as `*`, the served and typed record hashes, and when the typed
record was sealed. It holds no scan id, extension or upload id, file name, path,
setting value or error message. The typed run's own log records are kept out of
the logs and counted in the line. The service logs the path it runs when it
starts, from the fixed set. Nothing sets `typed` or `compare` in any deployed
environment, and the setting's default stays `langgraph`.

**Acceptance tests.** The parity gate on each commit, with every difference
from master limited to the code pins, the record version, the new field and the
hashes that cover them. The verifier on the frozen sets. Compare mode over every
frozen package, as an upload and as a store scan where a listing is saved, from
recorded answers only, with program starts and outside connections refused:
every comparison the same; every served and typed record checked by the verifier
on its own; every typed record rebuilt from the served record and the compare
line, and equal to the record the typed run sealed; planted differences in the
typed record, the typed decision draft and the coordinator value each found;
each compare line checked against its fields and for ids, paths, file names and
package text, and every other log record the same as the workflow's alone. The
workflow and the typed coordinator alone, before and after, identical apart
from the code pins, the record version, the new field and the hashes that cover
them.

**Record.** `2026-12-compare-mode-evidence.md`: rules and counts only, no
extension named.

**Verdict effect.** None. **Rollback.** A plain revert. Nothing is turned on.

### Production windows

**Change.** None in code. Compare mode in production for one window, a
coverage pilot. The workflow serves every scan.

**The window.** No mode change, compare or typed, happens before a date the
owner sets; until then the workflow serves alone. Before that date, a merge to
master may land when no scan is running, up to 24 hours before the date. In
those last 24 hours nothing merges and nothing restarts. An emergency rollback
to the workflow (`SCAN_PIPELINE=langgraph`) is always allowed. The
window's size is chosen only after the baseline query
(`2026-12-scan-baseline.sql`) has been read. The window must hold each of
these, or it is inconclusive, never passed:

- a store scan with a live store listing;
- an upload of the owner's own;
- two of the owner's scans started together;
- one input that ends without a decision.

The owner's own scans run as this list needs, within the normal daily limits.
Users' private uploads are never exported. If a user's upload runs in the
window, the window is run again.

**Evidence required.**

- Zero verdict and deciding-row differences, and every evidence difference
  explained.
- Every typed record a window sealed, rebuilt offline from the stored served
  record and the compare line, and the verifier agreeing with each. A record
  that cannot be found, rebuilt or verified is counted as missing, incomplete,
  refused or disagreeing, never as agreement.
- Scans that end without a decision counted by how each path ended.
- Time and memory against scans the workflow serves alone.
- A rollback drill: the setting is set back, and the next scan's record names
  `langgraph` and no compare line is logged.

Each production step is its own approval: setting compare mode, reading the
compare lines, exporting the window's stored records, checking that the scan
history holds every scan of the window, and the rollback drill.

The reads are SQL files in `scripts/sql`, each read-only, for a window set on
one line, and each refuses to run unless every read of the scan tables goes
through an index condition; `2026-12-history-window-indexes.sql` adds the
indexes they need. `2026-12-history-reconcile.sql` checks that the scan
history holds every scan of the window. `2026-12-window-export.sql` exports the
record each store scan of the window stored, and
`2026-12-window-export-uploads.sql` those of the uploads named on its UPLOAD
line only, for the offline rebuild; that line is empty in the repository and
is filled in only in the copy that is run.
`2026-12-scan-baseline.sql` counts a window's scans by route, day and hour,
with their times, and holds no ids.

**Rollback.** The setting.

### Cutover by the setting

**Change.** Production set `SCAN_PIPELINE=typed` on 2026-12-22. The code default
stayed `langgraph` until the change that removed the workflow. Records name the
path that wrote them, so mixed history stays readable. LangGraph stayed
installed as the rollback until the removal.

**Evidence required to authorize it.**

- Both I7 comparisons passed.
- I8a merged.
- The production windows passed, as above.
- The typed path has run live in staging.

**Rollback.** Until the removal, the setting. Since then, see below.

### Removal of the workflow

**Change.** The workflow graph, compare mode and the `langgraph` dependency are
gone, with the four packages only it needed. Nothing reads `SCAN_PIPELINE`. The
steps, the rules, the decision policy and the format of the record do not
change. `docs/NOTICE` is updated in the same change. The LangChain packages stay
for as long as narration uses them.

**The removal gate.** It first asked for three things: the typed path has served
the same coverage list as the window; at least 50 clean typed scans over at
least 3 days; and a tagged rollback build with its Railway deployment recorded.
The owner decided:

- The floor of 50 scans is dropped. Both paths had been compared on the frozen
  packages and in the window. Test scans right after the removal take its place,
  among them two started together and one input that ends without a decision.
- The upload of the coverage list is left out, because the website sends no
  upload to the API. Uploads ran on the typed path in staging.
- The rollback build is the tag `last-with-langgraph`. The deployment that is
  live before the removal is noted before the merge.

**Acceptance tests.** Every test, with LangGraph not installed. The API starts
without it. Saved scans replayed on the typed path, equal to the results from
before the removal in status, verdict, deciding row, coverage and findings, with
the verifier agreeing on every decided record. CI builds the server image
without LangGraph and starts it.

**Verdict effect.** None. **Rollback.** The noted deployment, or a build of the
tag. Production keeps `SCAN_PIPELINE=typed`, because that build reads it and
runs the workflow when it is not set.

### Dates and what differed from the plan

Times are UTC.

| Date and time | What happened |
|---|---|
| 2026-12-22 07:39 | Staging in compare mode. One store scan compared, the same on both paths |
| 2026-12-22 08:20 | Staging on the typed path. Store scans and uploads ran on it |
| 2026-12-22 08:42 | Production in compare mode for the window. Four scans compared by 09:22, the same on both paths |
| 2026-12-22 09:50 | Rollback drill: production back on the workflow, which served the scan at 10:03 alone |
| 2026-12-22 10:15 | Cutover: production on the typed path. It has served every scan since |
| 2026-12-27 03:40 | The owner dropped the floor of 50 scans |

- **The coverage list.** The window held a store scan with a live listing, two of
  the owner's scans started together and one input that ended without a decision.
  It held no upload of the owner's own. By the rule above, a window without it is
  inconclusive. The owner authorized the cutover without it.
- **The baseline.** The owner sized the window as one sitting for the coverage
  list. The baseline query was not run before it, and time and memory were not
  compared.

## I9. Workers in the same container, shadow mode

**Change.** Unpacking and each analyzer get a worker entry point that takes the
staged bytes and limits and writes one run record to a pipe. A launcher applies
the profile of ADR 0007 §12: an explicit environment, handles closed, its own
process group, resource limits, no new privileges, filesystem and socket
restrictions, and a deadline that ends the group. A self-test runs the checks
and writes the attestation. In shadow mode the in-process result is served and
the worker's result is compared with it.

**Acceptance tests.** Every required check passes in CI and on the built image.
A hostile set (an oversized archive, too many entries, a path that escapes,
links, nested archives, a damaged header, a file that hangs an analyzer, a
process that forks, one that allocates without bound) ends each case as a typed
`error` run inside the deadline, with the API still serving and no file written
outside the worker's scratch folder. Every frozen package gives identical
findings restricted and unrestricted. Scan time and peak memory are recorded for
both modes.

**Verdict effect.** None. Shadow results are not served. **Rollback.** Setting
`off`.

## I10. Workers enforced

**Change.** The setting becomes `enforce`. Only a worker with a valid
attestation reads package bytes. Enforce mode has no in-process path to fall
back to.

**Evidence required to authorize it.**

- The self-test attestation from the production runtime, with every required
  check passing. This is a production check and needs the owner's approval
  before anyone runs it.
- Shadow mode in production on a sample the owner sizes: zero verdict
  differences, every evidence difference explained.
- Measured overhead the owner accepts: scan time at the median and 95th
  percentile, and memory.
- Failure drills on the built image: a killed worker, a memory limit hit, a
  deadline. Each ends as an `error` run with its class, and the API stays up.
- A rollback drill back to `shadow`.

If the production attestation fails, I10 does not merge. The options are then a
runtime that passes, or stage 2 (ADR 0007 §12). Until one is in place, every
record says `isolation: none`.

**Verdict effect.** A worker that fails gives an `error` run and a coverage
gap, which can move an allow to review. Each such
package is listed by hash for approval, from the shadow sample, before the
switch. **Rollback.** Setting back to `shadow`.

**Owner decisions.** Running the production isolation check. Accepting the
overhead. Stage 1 or stage 2 if a check fails.
