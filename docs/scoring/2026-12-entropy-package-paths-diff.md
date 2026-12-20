# Entropy library paths are read inside the package (December 2026)

No rule, gate, table, policy or rulepack change. The entropy analyzer's library
path list, thresholds and code shapes are unchanged, and so is the entropy
adapter's own list. ScoringEngine, the bundle format, the evidence record
version and `DECISION_VERSION` are unchanged.

## Change

The entropy analyzer skips a script whose path matches its library path list:
bundled libraries and minified builds, such as `node_modules/`, `vendor/`,
`lib/`, `.min.js` and a few named libraries. It now computes each script's path
inside the package once, relative to the root it is given, and uses that one
path both for the match and as the `file_path` the report shows.

- `core/analyzers/entropy.py`: the path inside the package, from
  `Path.relative_to()`, for the match and for `file_path`.
- `tests/core/test_entropy_library_paths.py`: a fixed result for one package,
  in folders with fixed names. Library paths inside the package are skipped,
  and the result is the same for equivalent and relative spellings of the
  root, for repeated folder names and for other names outside the package.
- `tests/pipeline/test_same_scan.py`: both coordinators give the same scan,
  with the same fixed entropy result, under fixed folder names.

The analyzer run record's rules are unchanged. `docs/NOTICE` is unchanged: the
inherited list is unchanged.

## `DECISION_VERSION` is not bumped

The rollout plan's rule for a change that can move a verdict
([scan-isolation-rollout.md](scan-isolation-rollout.md)) has two parts. The
first applies as written: every package whose verdict or deciding row the
comparison below moves is listed by hash, with its old and new row, for the
owner's approval before merge.

The second, bumping `DECISION_VERSION`, does not fit this change.
`DECISION_VERSION` names the decision logic that replays a stored report's
decision from its stored inputs (`governance/decision_refresh.py`): the
rulepacks, the gates, the precedence between them and the replay itself. This
change leaves that logic as it is, and it leaves every stored input as it is,
so a replay could not move any stored verdict. A bump would replay every stored
report when it is read, and leave every stored report out of the public verdict
counts until it is rescanned, with no verdict to gain. A stored report keeps
the analyzer result it was scanned with; a rescan gives the new one.

## Comparison: before and after, from recorded answers

Both versions scanned through the API's scan runner from the same recorded
inputs, held as in the typed pipeline's Comparison A
([record](2026-12-typed-pipeline-compare.md)): the package's bytes; saved store
listings; Semgrep's output recorded once per package and given to every scan;
stubs for store downloads, chrome-stats.com and the model clients; every
outside connection refused and counted; and a fixed `PYTHONHASHSEED`, checked
to be in effect. The entropy analyzer ran for real on each package. No store
page was fetched and nothing was downloaded.

Each frozen package was scanned in two conditions, as an upload and, where a
store listing was saved for it, as a store scan:

| Condition | What is outside the package | Store scans | Uploads |
|---|---|---|---|
| N | fixed neutral names, the same before and after | 110 | 156 |
| T | other names outside the package, the same before and after | 110 | 156 |

Each item ran on the workflow and on the typed coordinator: 532 items on each
path, 1,064 scans in a pass. Four passes ran, before, after, after, before, in
two time slots with one pass of each version in each, so each version was also
compared with itself. A package's pass before the change and its pass after it
used the same names outside the package.

Compared: everything Comparison A compares, from intake to cleanup, with each
step's input and output, the decision table's inputs and result, the verdict,
deciding row and ordered reasons, the findings, the coverage, the analyzer run
records, the evidence record, the saved report, the results file, the scan
history entry and side effects; every read of the store page, with the step
that made it; and the names outside the package each scan used. Set aside: the
clock fields of Comparison A's list, and each evidence record's two code pins,
which name the code that wrote it and change with any code change. The
record's content hash was computed again with the code pins written alike, so
any other difference in the record still shows. When a T item is compared with
its N item, its names outside the package are written as the N item's.

| Pair | N items identical | T items equal to their N item, after the change |
|---|---|---|
| before and after, first pair | 532 of 532 | 532 of 532 |
| before and after, second pair | 532 of 532 | 532 of 532 |

| Pair of one version | Items identical |
|---|---|
| before and before | 1,064 of 1,064 |
| after and after | 1,064 of 1,064 |

In a pair of one version, identical means no difference outside the clock
fields, with the same reads, the same names outside the package and the same
content hash in each evidence record.

All 4,256 scans: no outside connection attempt, no program started and no
recorded Semgrep answer missing, and each scan ran under the names its
condition sets.

Each difference between before and after in a T item was listed with its
cause, and each verdict or deciding-row change by package hash with its old and
new row, for the owner's approval before merge.

Planted changes showed the comparison still catches a real difference, in copies
of one item on each path and in each condition. 104 planted differences were
each detected. Before and after: a changed verdict, deciding row, reason,
finding, policy pin, coverage gap, saved verdict, decision-table input or
analyzer argument; a changed count, path or risk in the entropy result, or scope
in its run record; a read of the store page; a changed name outside the package;
an outside connection; and a recorded answer missing. Against its N item: a T
item with a changed entropy result, run record outcome, verdict, reason or file
path. In the item checks: a scan run under the other condition's names. 16
controls, a changed code pin or clock field, were ignored, as intended. All 120
behaved as expected, on the first pair of full passes.

## Verification

The parity gate on this change, run on 2026-12-20 against master `af39047`, on
commit `23f9641` (after it come only this record), and again on the commit that
adds this record:

| Check | Result |
|---|---|
| `tools/parity.py P` | 3,019 passed, 1 skipped: the 2,996 tests of master and 23 new ones. Each outside connection the tests attempted was refused and recorded: 48, as on master, none new. |
| `tools/parity.py B`, set `7aa4a08-c3` | passes, the same report as on master |
| `tools/parity.py B`, set `b28b353` | the same report as on master |
| `tools/parity.py C`, the verifier's tests | 101 passed |

Of the 23 new tests, 18 fail on master's code and the other 5 pass on both.

pylint, as configured, gives `core/analyzers/entropy.py` the same messages as
on master. black leaves the new and changed test files unchanged; in
`entropy.py` it would change the same lines as on master.

The independent verifier (rollout step I6, `tools/verifier/`) agrees with all
4,224 evidence records the four passes wrote, before and after the change. The
other 32 scans end before a decision and write no record: the package refused at
unpacking as over the extraction limits, in each of its conditions. Run from
this change's tree on the frozen sets, the verifier gives the same result for
every record as when it merged.

The comparison scanned the packages of `7aa4a08-c3`, byte for byte, with the
saved store listings of `819ce13`. The gate's bundle checks use `7aa4a08-c3`
and `b28b353`. The sets, by the SHA-256 of their manifests:

| Set | `cohort96` | `trusted60` |
|---|---|---|
| `7aa4a08-c3` | `18244c66fc6909f9241890a81da1f056842d7bd6570d597c4267c01e1fa5fad3` | `ba378c9294463525434df7fb2283aa3811fcaa73c62154d1c47602503f80f659` |
| `b28b353` | `eb3e38950772ddabfa3b24eeabeb26d680a3d536cbd9454da2487da899762ef8` | `afa9fec5034801b96c75b5ba5c0336362245ac753a2872314d351ed782ea719e` |
| `819ce13`, the saved store listings | `ca5fb62e25ce20fd80b4817f8a157129b95eef35a3fce9bc5b3f25ba5555afd1` | `0dc10be3a98d2f15d1bbdb729cf8e782dfcbb7340f396c7c96cb2ab7760c1037` |

## What this does not show

- Stored reports. Each keeps the result it was scanned with until it is
  rescanned.
- The store page live, or a real download. Every read was answered from a saved
  listing.
- Scans running at the same time.
- That the entropy analyzer, or its library path list, is accurate, or the
  scanner calibrated. Both versions call the same analyzers on the same
  recorded answers.
