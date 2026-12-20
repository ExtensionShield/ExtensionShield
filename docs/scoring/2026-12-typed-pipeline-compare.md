# The typed pipeline beside the workflow (December 2026)

No verdict, deciding row, rule, gate, table, policy or rulepack change.
ScoringEngine, the decision version, the bundle format and the evidence record
version are unchanged. Every scan still runs through the LangGraph workflow:
`SCAN_PIPELINE` is `langgraph` unless it is set, and nothing sets `typed` or
`compare` in any deployed environment.

## Change

- Each workflow step returns a `Step` (`workflow/node_types.py`): the step to
  run next and the state it changes, with no LangGraph type in it.
  `workflow/graph.py` turns each `Step` into the `Command` LangGraph received
  before, and is now the only module that imports LangGraph. The list of steps
  moves to `pipeline/steps.py`.
- `pipeline/coordinator.py`: the typed coordinator. It runs the same step
  functions in plain Python and keeps the scan's state as the workflow keeps it:
  fields outside `WorkflowState` are dropped, each step works on its own copy of
  the state's top level, and an exception reaches the caller. The coordinator
  and the steps import nothing from LangGraph or LangChain. Narration still
  reaches a model through `llm/clients`, which uses LangChain, and only for
  store scans.
- `pipeline/select.py`: `SCAN_PIPELINE` picks `langgraph` (the default, and any
  value it does not know), `typed` or `compare`. The API's scan runner gets its
  pipeline from it and is otherwise unchanged.
- `pipeline/compare.py`: compare mode. The workflow serves the scan, and the
  typed coordinator runs beside it on the same state. The steps that read the
  store, download or unpack a package, run the analyzers, ask chrome-stats.com
  or a model, or delete a file give the typed run the workflow's answer instead
  of running twice. One log line per scan names the places that differ, never
  their values.
- `docs/NOTICE`: both coordinators use the inherited step names and state
  fields.
- `tests/pipeline/`: the coordinator's state rules, the setting, compare mode,
  the same scan down every route on both paths, that the typed path and the
  steps import no LangGraph, and that an upload asks no model on either path.

## Comparison A: the same recorded inputs on both paths

Both paths scanned through the API's scan runner from the same inputs: the
package's bytes; saved store listings; Semgrep's output recorded once per
package with the current rules and given to both paths; stubs for store
downloads, chrome-stats.com and the model clients; the same configuration,
source tree and start folder; every outside connection refused and counted;
and a fixed `PYTHONHASHSEED`, checked to be in effect, for three seeds. Each
item was scanned four times, old, new, new, old, so each path was also
compared with itself.

Compared: intake identity, the inputs each analyzer was called with, analyzer
outcomes and reasons, findings, coverage, the evidence record, governance
inputs, the decision table's inputs and result, verdict, deciding row, ordered
reasons, rejections and failures, the saved report, the results file, the scan
history entry, and side effects (files written and left, programs started,
connection attempts, model requests). Set aside, in a list written before the
run: clock fields, durations, the `late` flag that follows a duration, and the
record hash that covers the scan time. Lists whose order follows the order in
which parallel work finishes were compared by content.

The items: the 156 frozen packages, and 18 failure cases: nine bad archives, an
analyzer error, a Semgrep timeout, the rate-limit path, an analysis step that
fails, the store route with a saved listing and a stubbed download, a download
that raises, a download that returns nothing, a bare extension id, and an input
that is not a package. The package refused for too many files is one of the
156.

| Hash seed | Items identical in all four scans | Verdict and deciding row equal in all four scans |
|---|---|---|
| first | 174 of 174 | 174 of 174 |
| second | 173 of 174 | 174 of 174 |
| third | 173 of 174 | 174 of 174 |

2,088 scans: no outside connection attempt, no program started, no recorded
Semgrep answer missing, and model requests only from store scans, the same
number on both paths.

In each of the two other items, one scan differed from the other three, once on
each path, with the same verdict and deciding row. Each was reproduced exactly
on both paths, so neither is a difference between the paths. The cause is in
code both paths share, which this change does not touch, and is tracked
separately.

A further run held that cause fixed and changed nothing else. 521 of 522
items were identical in all four scans, both of those among them, and the
verdict and deciding row were equal in all 2,088 scans. In the one other item,
an injected Semgrep timeout, one scan on the old path recorded a different
error message from the other three, with everything else the same. In 1,500
more scans of that item, 750 on each path, the message varied in 67 on the old
path and 65 on the new, and the verdict, the deciding row and the evidence
record's content never changed.

**Exception.** The pass criterion of Comparison A is unchanged: no difference
outside the list written before the run. Three items did not meet it: the two
above and the one in the further run. In each, one of its four scans differed
from the other three, and the verdict and deciding row were equal in all
twelve of their scans. On 2026-12-20 the owner passed rollout step I7 with an
exception for these three items only. They are not counted as meeting the
criterion, and each is tracked separately.

Injected changes showed the comparison still catches a real difference: in a
copy of one scan, each changed, removed or added entry of a content-compared
list was found and a reordering was not; a changed verdict, deciding row,
content hash, reason, evidence entry, decision-table input, analyzer argument,
program start or connection attempt was found; a changed clock field was not.
224 of 224 checks held.

## Comparison B: real analyzers, one container per scan

Each of the 156 frozen packages was scanned four times with the real
analyzers, in the order old, new, new, old, so each path was also compared with
itself. Every scan ran in its own container from one image built from this
change's source and lockfile, one container at a time: 4 CPUs, 3 GiB of memory
with no swap, 512 processes, no network, no keys and no model. Every record
names the same Semgrep version, rules, rulepacks, policy and decision version.

| Pair | Verdict and deciding row equal | Evidence records equal |
|---|---|---|
| old and old | 156 of 156 | 128 of 156 |
| new and new | 156 of 156 | 132 of 156 |
| old and new, four pairs | 156 of 156 in each | 125 to 130 of 156 |

A record that differs within a pair differs in findings and coverage only, and
each such difference goes back to an event recorded in that scan: Semgrep's
time limit for one rule on that file, or a Semgrep run that ended early. The
two paths differ from each other in the same ways, and about as often, as each
differs from itself. The package refused for too many files was refused the
same way in all four passes.

The independent verifier (rollout step I6, `tools/verifier/`) agrees with all
620 evidence records the four passes wrote, on both paths.

Scanned back to back, alternating which went first, 31 of the packages took
the same time on both paths: 438.8 seconds of Semgrep analysis on the old path
and 439.7 on the new, and 444.8 and 445.9 seconds for the whole scan.

## Verification

The parity gate on this change, run on 2026-12-20 against master `d759e69`, on
commit `fa9160b` (this record is the only file added after it), and again on
the commit that adds this record:

| Check | Result |
|---|---|
| `tools/parity.py P` | 2,890 passed, 1 skipped: the 2,831 tests of master and 59 new ones. Each outside connection the tests attempted was refused and recorded; none is new against master, and none comes from a new test. |
| `tools/parity.py B`, set `7aa4a08-c3` | passes |
| `tools/parity.py B`, set `b28b353` | the same report as on master |

Set `b28b353` was captured under policy version 0. Its bundle check fails on
master before this change, on the stored table comparison alone, with no
verdict or deciding row different. This change leaves that report identical.

pylint, as configured, gives the changed modules the same messages as on master
and the new pipeline modules none. black leaves every new file unchanged; in
the five changed files it would reformat, it would change the same lines as on
master.

Both comparisons scanned the packages of `7aa4a08-c3`, byte for byte. The sets,
by the SHA-256 of their manifests:

| Set | `cohort96` | `trusted60` |
|---|---|---|
| `7aa4a08-c3` | `18244c66fc6909f9241890a81da1f056842d7bd6570d597c4267c01e1fa5fad3` | `ba378c9294463525434df7fb2283aa3811fcaa73c62154d1c47602503f80f659` |
| `b28b353` | `eb3e38950772ddabfa3b24eeabeb26d680a3d536cbd9454da2487da899762ef8` | `afa9fec5034801b96c75b5ba5c0336362245ac753a2872314d351ed782ea719e` |
| `819ce13`, the saved store listings | `ca5fb62e25ce20fd80b4817f8a157129b95eef35a3fce9bc5b3f25ba5555afd1` | `0dc10be3a98d2f15d1bbdb729cf8e782dfcbb7340f396c7c96cb2ab7760c1037` |

## What this does not show

- The store route live. It needs the network and downloads; its live
  comparison is compare mode on a production sample, which is its own
  decision (rollout I8).
- That the analyzers are accurate, or the scanner calibrated. Both paths call
  the same analyzers; the comparisons show they are coordinated alike.
- Scans running at the same time. Production runs up to three at once;
  Comparison B ran one at a time.
- Anything about the deployed service, which runs the workflow as before.
