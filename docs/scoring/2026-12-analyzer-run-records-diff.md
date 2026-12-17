# One record for each analyzer's run (December 2026)

No verdict, rule, gate, table or coverage change. ScoringEngine stays `2.4.20`,
the decision version stays `2.3.0` and the bundle format stays `1`.

## Before

A scan kept what each analyzer returned and nothing about the run itself. How
long an analyzer took was not stored. An analyzer that failed left a log line
and an empty result. When the analyzer step was rate limited, the scan went on
with empty results and a note.

## Change

- Each of the four analyzers leaves one record per scan
  (`core/analyzer_runs.py`): the permission review, the code scan, the
  obfuscation check and the chrome-stats.com lookup.
- A record holds one of the typed outcomes of ADR 0005 §4.3, under the field
  names of ADR 0006 §3, with how much of its subject the analyzer read and how
  long it took.
- A run that takes longer than 30 seconds is recorded as late. It is not
  stopped and its result is used, as before.
- A scan always has exactly four records, also when the analyzer step is rate
  limited or fails as a whole, and when the scan ends before its analyzers are
  started.
- The records are kept beside the analyzer results, under `analyzer_runs`: in
  the scan's state, in the report file and in the scan history
  (`scan_records.result`), for a completed and for a failed scan. A capture
  made by `scripts/scoring/evidence_bundles.py` holds them too. They are kept
  to be counted: the `scan_results` row does not hold them, and a served
  report leaves them out.
- Nothing that decides reads them. The governance step is handed the analyzer
  results, as before. No module under `scoring/` or `governance/` names the
  records, and a test keeps it so.

## What a record holds

| Field | Value |
|---|---|
| `analyzer_id` | `manifest.permissions`, `semgrep.bundled`, `entropy` or `chrome_stats` |
| `result_key` | the analyzer's key in the analyzer results |
| `method` | `declaration`, `pattern` or `lookup` |
| `outcome` | `match`, `no_match`, `verified_negative`, `skipped`, `error` or `not_attempted` |
| `reason` | why there is no result, for `skipped`, `error` and `not_attempted` |
| `error` | for `error` only: `class`, how the work `ended`, and the type of an exception |
| `scope` | `unit`, and how many units were `expected`, `analyzed` and left `unaccounted` |
| `duration_ms` | time spent in the analyzer |
| `soft_deadline_ms`, `late` | the soft deadline, and whether the run passed it |

An error's `class` is one of `timeout`, `crash`, `tool_missing`,
`invalid_output`, `invalid_input` and `limit`. Its `ended` is `returned` when
the work came back by itself, with a result or an exception, and `killed` when
its process was killed. `abandoned` is reserved for work that is no longer
waited for; nothing produces it yet. No analyzer produces `verified_negative`
yet either.

## How an outcome is read

The record is read from what the analyzer returned, so the two cannot disagree.

| Analyzer | `match` | Other outcomes |
|---|---|---|
| Permission review | a known permission, a host permission or a capture ability is declared | `not_attempted` without a manifest |
| Code scan | Semgrep reported a finding | `error` when the scan failed, classed by the failure it reports; `skipped` when no file was analyzed |
| Obfuscation check | a file is flagged as obfuscated or suspicious | |
| chrome-stats.com lookup | the provider's record lists a risk | `skipped` without an API key; `not_attempted` without an extension id; `error` when the lookup fails or the record holds no assessment |

An analyzer that raises is an `error` of class `crash`. When the analyzer step
fails before an analyzer could report, that analyzer's record is an `error`
with the step's class: `limit` for a rate limit, `crash` otherwise. When the
scan ends before the analyzer step, for example because the package could not
be downloaded, all four are `not_attempted`.

The scope of the code scan is its own coverage record. The scope of the
obfuscation check counts the files it left out by name or could not read as
unaccounted. The other two analyzers have one unit: the manifest, or the
extension.

## Verification

The frozen sets are the 96 saved packages and the 60 benign ones. One of the 60
has no decision to replay, which leaves 155 cases.

| Check | Result |
|---|---|
| Replay of the 155 frozen cases | every verdict and deciding row the same: 127 NEEDS_REVIEW, 13 ALLOW, 15 BLOCK |
| The 156 packages scanned with the new code and with the old code, on the same recorded Semgrep output | the same content for all 156 once the order in which code findings are merged is set aside; 111 are identical as captured; the only addition is `analyzer_runs` |
| The records of a fresh scan of the 156 packages with the real Semgrep | four records for every scan; each agrees with the analyzer result stored beside it; the one package that cannot be downloaded has four `not_attempted` |
| An analyzer that sleeps past the soft deadline | recorded as late; its result is the one the scan uses |
| An analyzer that raises | an `error` of class `crash`; the other three still report |
| The governance step with records that say every analyzer failed, was clean or was late | nothing it stores differs |
| An upload through the API | four records in the report file and in the scan history, where one query counts them; a failed scan keeps its records too; the report and batch routes serve none of them |
| Test suite | 2,601 pass, 79 of them new; no test reaches a host it did not reach before |

## Not in this change

- No run is stopped and no deadline is enforced. A late run is only recorded.
- Coverage does not read the records. A failed run changes coverage only where
  it already did.
- The records name no package hash, analyzer version or rule set. Those belong
  to the evidence record of ADR 0005 §4.
- Reading the listing, downloading and unpacking the package, reading the
  manifest and building the privacy snapshot leave no record.
