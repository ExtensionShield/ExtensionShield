# Compare mode checks the typed path's own record (December 2026)

No verdict, deciding row, rule, gate, table, policy or rulepack change.
ScoringEngine, `DECISION_VERSION`, the bundle format, the API, the database
schema and the analyzers are unchanged. Every scan still runs through the
LangGraph workflow: `SCAN_PIPELINE` is `langgraph` unless it is set, and nothing
sets `typed` or `compare` in any deployed environment. This is I8a, the first of
the three steps of I8 ([rollout plan](scan-isolation-rollout.md)).

## Change

- `governance/evidence_record.py`: record version `1.1`. `scan.coordinator`
  names the path that wrote the record, `langgraph` or `typed`. It is outside
  the content hash, so both paths' records of the same evidence have the same
  content hash. A `1.1` record that does not name one of the two is not whole.
- `workflow/nodes.py`, `pipeline/steps.py`, `pipeline/coordinator.py`: cleanup
  seals the record in the name of the path that runs it, with one sealing
  function for both paths.
- `pipeline/compare.py`: in compare mode the typed run seals its own record
  from its own state, with the same function. Cleanup's file work is done once:
  its input is compared, and the typed run is given the workflow's file list.
  The two records are compared field by field, and by the record rule below.
  The comparison's line and its log handling are described below.
- `pipeline/select.py`, `api/main.py`: the service logs the path it runs when
  it starts, named from the three values, never the setting's own text.
- `tools/verifier/verifier.js`: a `1.1` record without a valid
  `scan.coordinator` is refused, with the reason `coordinator`. A `1.0` record
  is read as before.
- `tests/conformance/`: four new cases, two that agree (`1.1` records written by
  each path) and two refused (the field missing, or naming neither path). Every
  existing case expects what it did; the monotonicity case gains rows for the
  two new agreeing cases.
- `docs/scoring/evidence-record-v1.md`, `docs/scoring/verifier.md`, ADR 0007
  §4.5 to §4.7 and §14, and the rollout plan: the field, the refusal, the line
  and I8's three steps.

## The record rule

In compare mode, each record sealed must be version `1.1`, whole on its own
with a valid record hash, and name its own path: the workflow's record
`langgraph` and the typed run's `typed`. A value that is missing, unknown,
swapped or the same on both fails the comparison, by its own named place
(`record.served.*`, `record.typed.*`). Apart from the clock fields every
comparison leaves out, the coordinator field is the only field of the two
records left out of the field-by-field comparison; this rule checks it instead.
The content hashes must be equal.

## The compare line

One line for each scan, `[PIPELINE_COMPARE]`, at warning level. It holds only:

| Field | Values |
|---|---|
| `same` | whether the comparison found no difference and no error |
| `served`, `typed` | how each path ended (`decided`, `no_decision`, `failed`, or `not_run` for the typed run when the workflow raised), whether it sealed a record, its time in milliseconds, and an error as its exception type and the step that raised it |
| `typed.logs` | the typed run's own log records, counted by level |
| `compare_ms` | the comparison's own time: the copies of each step's state and every check |
| `old_steps`, `new_steps`, `rerun`, `replayed` | step names from the coordinator's fixed list, any other written as `other` |
| `differences`, `where` | the number of places that differ, and the first 20, with every name outside a list fixed in the code (the scan state's fields, the step names, the evidence record's field names and the comparison's own words) written as `*` and every list position as `#` |
| `served_record`, `typed_record`, `typed_as_of` | the record hash of each record, and when the typed record was sealed |

A later change adds `compare_error`: a failure of the comparison's own work, as
its exception type and the stage it came from (`served`, `typed`, `finish` or
`line`), or empty. When it is set, `same` is false and the workflow's result is
served all the same (ADR 0007 §4.6).

It holds no scan id, extension or upload id, file name, path, setting value,
error message, or value from a record or a package. The three record values let
the typed record be rebuilt offline from the stored record: when the comparison
is the same, the two records differ only in the coordinator, the time each was
sealed and the record hash, and the record hash covers every field, so a
rebuilt record whose record hash holds is the record the typed run sealed.

The steps the typed run runs again log what the workflow's steps logged a
moment earlier. Those records are dropped at every logger and handler and
counted in the line. Log lines outside the comparison are unchanged.

## Comparison: compare mode over the frozen packages

Every scan ran through the API's scan runner from recorded inputs, held as in
the typed pipeline's Comparison A ([record](2026-12-typed-pipeline-compare.md)):
the package's bytes; saved store listings; Semgrep's output recorded once per
package and given to every scan; stubs for store downloads, chrome-stats.com
and the model clients; a fixed `PYTHONHASHSEED`, checked to be in effect; and,
in the scanning process, every program start and every outside connection or
name lookup refused. No store page was fetched and nothing was downloaded. Each
frozen package was scanned as an upload and, where a store listing was saved
for it, as a store scan: 266 items, 110 store scans and 156 uploads. Each
upload's file name and the folder the packages were unpacked under held a
marker word, so that the compare lines could be searched for it.

In compare mode, on this change:

| | Store scans | Uploads |
|---|---|---|
| Comparisons | 110 | 156 |
| The same | 110 | 156 |
| Both paths decided and sealed a record | 109 | 155 |
| Both paths ended before a decision and sealed none | 1 | 1 |
| Exactly one compare line | 110 | 156 |
| The line holds only the fields above, and no id, path, file name, marker word or package text | 110 | 156 |
| Served the same scan state as the workflow alone, verdict and deciding row included | 110 | 156 |
| Logged what the workflow alone logged, and the compare line | 110 | 156 |
| Made the same model requests (to stubs) as the workflow alone | 110 | 156 |

The two items without a decision are one package, scanned both ways, that both
paths end before a decision.

The independent verifier (rollout step I6, `tools/verifier/`) checked every
record the two passes wrote, each on its own. A record is expected wherever a
path decided:

| Pass and path | Expected | Agree | Disagree | Refused | Incomplete | Missing | No decision, no record |
|---|---|---|---|---|---|---|---|
| Compare mode, the workflow's record | 264 | 264 | 0 | 0 | 0 | 0 | 2 |
| Compare mode, the typed run's record | 264 | 264 | 0 | 0 | 0 | 0 | 2 |
| The workflow alone, before and after | 264 each | 264 each | 0 | 0 | 0 | 0 | 2 each |
| The typed coordinator alone, before and after | 264 each | 264 each | 0 | 0 | 0 | 0 | 2 each |

No record was written where a path did not decide. Master's verifier gives the
same results on the same records, `1.1` records included.

Every typed record was then rebuilt from the workflow's stored record and the
compare line alone, as a production window would rebuild it: 264 rebuilt, each
identical to the record the typed run sealed, and the verifier agrees with all
264. The two scans without a decision have no record on either path and are
counted apart; none is counted as agreement.

Planted differences showed that compare mode still finds a real difference, on
four items that decide, two uploads and two store scans: in the typed record as
sealed (a reason added), in the typed run's decision draft (a coverage gap
added), and in the coordinator value (missing, unknown, `langgraph` on the typed
record, `typed` on the workflow's record, and the two swapped). All 28 were
found, each at its own place, and each such comparison's line held only the
fields above. On the item that ends before a decision, the same seven plants
left the comparison the same, as intended: nothing is sealed there to change.
In the 264 comparisons that sealed two records, the coordinators and the record
hashes differed in every one, and the seal times in 43 (the others were sealed
within the same second); the content hashes were equal, and every comparison
was the same, as intended.

All 1,330 scans of the two passes: no outside connection attempt, no program
started and no recorded Semgrep answer missing.

## Before and after

Each item was also scanned on master (`7bb2cf20`) and on this change, by the
workflow alone and by the typed coordinator alone: 532 pairs. They were compared
field by field with the normalization every comparison of the migration uses,
which sets aside the fields that depend on the clock: the record hash among
them, with the time each record was sealed and the analyzers' run times. In the
528 pairs that hold a record, the only differences left are the record version,
the new `scan.coordinator` field, the code pins and the content hash, which
covers the version and the pins. The raw record hashes differ in all 528 pairs,
as expected, because the record hash covers every field. The other 4 pairs, the
items without a decision, hold no record and show no difference. No verdict or
deciding row changed.

## Verification

The parity gate on this change, run on 2026-12-20 against master `7bb2cf20`,
on commit `28dbc78` (code, tests, the record format, the verifier's page and
ADR 0007) and again, with the same results, on the commit that adds this record
and the rollout plan:

| Check | Result |
|---|---|
| `tools/parity.py P` | 3,056 passed, 1 skipped: the 3,019 tests of master and 37 new ones. Each outside connection the tests attempted was refused and recorded: 48, as on master, none new. |
| `tools/parity.py B`, set `7aa4a08-c3` | passes, the same report as on master |
| `tools/parity.py B`, set `b28b353` | the same report as on master |
| `tools/parity.py C`, the verifier's tests | 105 passed: master's 101 and the four new cases |

The existing tests that changed name the path when they seal a record, expect
version `1.1` and the new field, compare two scans' states without the
coordinator field (which the record rule checks instead), or expect an error in
the comparison as its type and the step that raised it.

Run from this change's tree on the frozen sets, the verifier gives the same
result for every record as on master, byte for byte: 893 records agree, the
same as before. Master's verifier also agrees with each of the 1,056 `1.1`
records the comparison wrote on this change, since it reads the major version
only.

The comparison scanned the packages of `7aa4a08-c3`, byte for byte, with the
saved store listings of `819ce13`. The sets, by the SHA-256 of their manifests:

| Set | `cohort96` | `trusted60` |
|---|---|---|
| `7aa4a08-c3` | `18244c66fc6909f9241890a81da1f056842d7bd6570d597c4267c01e1fa5fad3` | `ba378c9294463525434df7fb2283aa3811fcaa73c62154d1c47602503f80f659` |
| `b28b353` | `eb3e38950772ddabfa3b24eeabeb26d680a3d536cbd9454da2487da899762ef8` | `afa9fec5034801b96c75b5ba5c0336362245ac753a2872314d351ed782ea719e` |
| `819ce13`, the saved store listings | `ca5fb62e25ce20fd80b4817f8a157129b95eef35a3fce9bc5b3f25ba5555afd1` | `0dc10be3a98d2f15d1bbdb729cf8e782dfcbb7340f396c7c96cb2ab7760c1037` |

## What this does not show

- Production. The comparison ran from recorded answers; compare mode has not
  run in production, and turning it on is its own approval
  ([rollout plan](scan-isolation-rollout.md)).
- That production keeps every record a window needs: that is checked in the
  production windows, where a record that cannot be found, rebuilt or verified
  is counted as missing, incomplete, refused or disagreeing, never as agreement.
- Scans running at the same time, and time and memory in production.
- That the scanner is accurate or calibrated. Both paths call the same
  analyzers on the same recorded answers.
