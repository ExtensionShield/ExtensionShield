# The store listing is read before the decision (December 2026)

No verdict, deciding row, rule, gate, table, policy or rulepack change.
ScoringEngine, the decision version, the bundle format and the evidence record
version are unchanged. Every scan still runs through the LangGraph workflow:
`SCAN_PIPELINE` is `langgraph` unless it is set, and nothing sets `typed` or
`compare` in any deployed environment.

## Before

The store page step reads a store scan's listing first. When that read failed
and no other source gave the extension's details, the decision step read the
store page itself, in its listing stage, before it decided. That was the one
request the decision step made, and the reason compare mode gave the typed run
the workflow's decision in those scans instead of running the decision step
again.

## Change

- `workflow/nodes.py`: `listing_lookup_node`, a step between the privacy step
  and the decision step (ADR 0007 §4.8). It reads the store page in exactly the
  cases the decision step read it, with the same request and timeout. An upload,
  a local file and a bare extension id are never looked up.
- A page the lookup cannot read gives a listing marked failed, with the reason
  the decision step gave before. The report states the listing as not read, as
  before: a gap in context, never in code coverage.
- `workflow/governance_nodes.py`: the decision step takes the listing from the
  scan state and makes no request. A scan state with no lookup result is
  decided as one whose listing could not be read.
- `workflow/state.py`: the result is kept in the scan state as
  `listing_lookup`. The scan runner does not store or return it: reports,
  results files, the scan history and the API's answers are as before.
- `pipeline/compare.py`: compare mode gives the typed run the workflow's lookup
  result and runs the decision step again in every scan.
- The lookup writes no run record yet (ADR 0007 §7.1). That comes later, as its
  own change with its own record.
- `tests/pipeline/test_listing_lookup.py`, `tests/api/test_listing_lookup_not_stored.py`:
  a page read, not read, refused, timed out and read at the second attempt; the
  routes that never look up; the decision step and replay making no request;
  both coordinators and compare mode; and the lookup's result neither stored
  nor shown.

One difference in requests: when the decision step fails before it reaches the
listing, an internal error that ends in the verdict `ERROR` either way, the
lookup has read the page by then, so such a scan reads it once more than
before.

## Comparison: before and after, from recorded answers

Both versions scanned through the API's scan runner from the same recorded
inputs, held as in the typed pipeline's Comparison A
([record](2026-12-typed-pipeline-compare.md)): the package's bytes; saved store
listings; Semgrep's output recorded once per package and given to every scan;
stubs for store downloads, chrome-stats.com and the model clients; every
outside connection refused and counted; and a fixed `PYTHONHASHSEED`, checked
to be in effect. No store page was fetched and nothing was downloaded: each
read of the store page was answered from a saved listing, or as a page that
could not be read.

Each frozen package named by a store id was scanned as a store scan with both
reads failing and, where a listing was saved for it, with the listing present
and with only the second read succeeding. Every package was also scanned as an
upload:

| Condition | Packages | Each read of the store page returned |
|---|---|---|
| Listing present | 110 | the saved listing |
| Both reads fail | 118 | nothing, as a page that cannot be read |
| Second read succeeds | 110 | nothing the first time, then the saved listing |
| Upload | 156 | no read expected |
| The decision step fails before its listing stage | 1, with both reads failing and with the second read succeeding | as in those conditions |

Each item ran on the workflow, on the typed coordinator and in compare mode:
496 items on each path, 1,488 scans in a pass. Four passes ran at the same
time, two of each version, so each version was also compared with itself.

Compared: everything Comparison A compares, from intake to cleanup, with each
step's input and output, the decision table's inputs and result, the verdict,
deciding row and ordered reasons, the evidence record, the saved report, the
results file, the scan history entry and side effects; every read of the store
page, with the step that made it; and compare mode's own summary. Set aside:
the clock fields of Comparison A's list; after the move, the lookup step's own
entry and the field that holds its result; in compare mode, the typed run's
decision step and its call of the decision table, which run again after the
move; and each evidence record's two code pins, which name the code that wrote
it and change with any code change. The rules below check the lookup step, its
result and compare mode's second run of the decision step. The record's content
hash was computed again with the code pins written alike, so any other
difference in the record still shows.

| Pair | Items identical | Rules below held |
|---|---|---|
| before and after, first pair | 1,488 of 1,488 | in 1,488 of 1,488 |
| before and after, second pair | 1,488 of 1,488 | in 1,488 of 1,488 |
| before and before | 1,488 of 1,488 | |
| after and after | 1,488 of 1,488 | |

In a pair of one version, identical means no difference outside the clock
fields, the lookup's read time among them, with the same reads, the same
summary from compare mode and the same content hash in each evidence record.

5,952 scans: no outside connection attempt, no program started and no
recorded Semgrep answer missing. Each rule below held in every item of both
pairs:

- Each read the decision step made before, the lookup step made after, and no
  other read changed, except in the two items described next.
- After the move the decision step made no read in any scan. An upload made no
  read in either version.
- The lookup step ran once, just before the decision step, in every scan that
  reached the decision step, and in no other. It read the page wherever the
  decision step had, and otherwise only in the two items described next.
- The decision step was given the listing the lookup read, and decided with it,
  read time included. The saved reports, results files and scan history
  entries were identical, so the lookup's result is in none of them.
- Compare mode found no difference in any scan, in either version. After the
  move it gave the typed run the workflow's lookup result and ran the decision
  step again wherever the workflow ran it, and both runs called the decision
  table with the same inputs and result. Before the move it gave the typed run
  the workflow's decision exactly where a read was due.

Reads of the store page: 1,698 in a pass before the move and 1,704 after. The
six more are the two items whose decision step fails before its listing stage,
on each of the three paths: two reads after the move, one before, and the
verdict `ERROR` in both.

Planted changes showed the comparison still catches a real difference. In
copies of the after side of one item on each path, each of these was caught: a
changed verdict, deciding row, reason, finding, policy pin, saved verdict,
decision-table input or analyzer argument; the lookup's result in a results
file or the scan history; a read by the decision step, a lookup read missing,
or a changed read time or status of the listing; an outside connection; a
recorded answer missing; and, in compare mode, a reported difference, another
decision-table result on the typed run, or the decision step not run again. A
changed code pin or clock field was not caught. 60 of 60 checks held, on a
trial of two packages and on the first pair of full passes.

## Verification

The parity gate on this change, run on 2026-12-20 against master `d43efc9`, on
commit `64667be` (after it come only this record and the links to it), and
again on the commit that adds this record:

| Check | Result |
|---|---|
| `tools/parity.py P` | 2,996 passed, 1 skipped: the 2,966 tests of master and 30 new ones. Each outside connection the tests attempted was refused and recorded: 48, against 57 on master. None is new, and none comes from a new test. The nine fewer were lookups of the store page's host that the decision step made in the scans of `tests/api/test_scan_freshness_gate_integration.py`. |
| `tools/parity.py B`, set `7aa4a08-c3` | passes |
| `tools/parity.py B`, set `b28b353` | the same report as on master |
| `tools/parity.py C`, the verifier's tests | 101 passed |

Set `b28b353` was captured under policy version 0. Its bundle check fails on
master before this change, on the stored table comparison alone, with no
verdict or deciding row different. This change leaves that report identical.

pylint, as configured, gives the seven changed modules the same messages as on
master. black leaves the two new test files unchanged; in the changed files it
would reformat, it would change the same lines as on master.

The independent verifier (rollout step I6, `tools/verifier/`) agrees with all
5,880 evidence records the four passes wrote, before and after the move. The
other 72 scans end before a decision and write no record: the package refused
at unpacking as over the extraction limits, in each of its four conditions, and
the two items whose decision step fails, on each path. Run from this change's tree on the frozen
sets, it gives the same result for every record as when it merged.

The comparison scanned the packages of `7aa4a08-c3`, byte for byte, with the
saved store listings of `819ce13`. The gate's bundle checks use `7aa4a08-c3`
and `b28b353`. The sets, by the SHA-256 of their manifests:

| Set | `cohort96` | `trusted60` |
|---|---|---|
| `7aa4a08-c3` | `18244c66fc6909f9241890a81da1f056842d7bd6570d597c4267c01e1fa5fad3` | `ba378c9294463525434df7fb2283aa3811fcaa73c62154d1c47602503f80f659` |
| `b28b353` | `eb3e38950772ddabfa3b24eeabeb26d680a3d536cbd9454da2487da899762ef8` | `afa9fec5034801b96c75b5ba5c0336362245ac753a2872314d351ed782ea719e` |
| `819ce13`, the saved store listings | `ca5fb62e25ce20fd80b4817f8a157129b95eef35a3fce9bc5b3f25ba5555afd1` | `0dc10be3a98d2f15d1bbdb729cf8e782dfcbb7340f396c7c96cb2ab7760c1037` |

## What this does not show

- The store page live. Every read was answered from a saved listing or as a
  failed read.
- Scans running at the same time.
- That the analyzers are accurate, or the scanner calibrated. Both versions
  call the same analyzers on the same recorded answers.
- Anything about the deployed service, which runs the workflow as before.
