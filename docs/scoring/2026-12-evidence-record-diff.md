# An evidence record is written beside each scan's bundle (December 2026)

No verdict, rule, gate, table or coverage change. ScoringEngine stays `2.4.20`,
the decision version stays `2.3.0` and the bundle format stays `1`. No database
change.

## Before

A completed scan stored its governance bundle: the signal pack, the gate and
rule results and the decision. A gate's result was stored with its reasons and
without the items it rested on. The bundle named versions (decision, scoring,
inventory, policy) and held no hash of the policy document, the rulepacks, the
rule file, the configuration or the code. The record of the package's bytes and
the analyzer run records were stored beside the bundle, each on its own, and
nothing held them together with the decision.

## Change

- A scan that completes with a decision writes an evidence record,
  [version 1](evidence-record-v1.md): the subject, the analyzer runs, what the
  decision table was given, what it derived, the decision, and a hash or a
  version of every input that can move a verdict.
- The decision step writes the decision part from the arguments and the result
  of the call that decided. The scan's last step adds the subject and the runs
  and hashes the whole (`governance/evidence_record.py`).
- The record carries two SHA-256 hashes over its RFC 8785 form. One covers the
  whole record. The other leaves out the scan's id and time and how long each
  run took, so two scans that gathered the same evidence from the same bytes
  have the same content hash.
- The record is kept under `evidence_record`: in the scan's state, in the
  report file and in the scan history (`scan_records.result`). A capture made
  by `scripts/scoring/evidence_bundles.py` holds it too. The `scan_results` row
  does not hold it, and a served report leaves it out.
- The policy document is exported as data, `scoring/policy/policy-0.json`. A
  test fails when the file and the document in the code differ. The hash of
  policy version 0 is unchanged, so stored `policy_version` values stay valid.
- A scan stored before the record existed is not rewritten. A reader presents
  it in the same shape as version 0, with `not recorded` where the old format
  holds nothing.
- A decision can be made again from a record and the policy document alone.
- The code scan already asks the installed Semgrep for its version before it
  runs. The answer is now kept and pinned in the record. No call is added.
- Nothing that decides reads the record, and a test keeps it so. The reports
  the API serves are decided as before, from the stored bundle.
- `EVIDENCE_RECORD=off` turns the writer off.

## What changes for a scan

| | Before | Now |
|---|---|---|
| A completed scan | stores its bundle | stores its bundle and the record |
| A scan that fails or makes no decision | stores no decision | the same, and no record |
| A record that cannot be written | | the scan completes without one, and a warning is logged |
| A served report | | unchanged |
| The stored scan history | | holds the record: 22 kB more for each scan at the median of the frozen sets, 200 kB at most |
| The time a scan takes | | on a development machine, about 5 ms more at the median of the frozen sets and 50 ms for the largest record; the first record a process writes takes about 20 ms more, to hash the build's files once |

## Verification

The frozen sets are the 96 saved packages and the 60 benign ones. One of the 60
has no decision to replay, which leaves 155 cases.

| Check | Result |
|---|---|
| The 156 packages scanned with the new code, on recorded Semgrep output | 155 records, one for each scan that made a decision; the package that cannot be unpacked has none. Each record verifies and states the stored verdict, deciding row, reasons and assessments. Its subject is the hash of the package file, and its runs are the stored run records |
| A decision made again from each record and the policy document alone | the same decision, findings and observations for all 155, with no network call |
| The same scan with the starting code | the same verdict, deciding row and status for all 156, and the same content once the order in which code findings are merged is set aside; 116 are identical as captured; the only addition is `evidence_record` |
| The 156 packages scanned a second time with the new code, on the same recorded Semgrep output and with the same hash seed | the same content hash for all 155, and byte-identical content. The two records of a package differ only in the scan's time and in how long each run took. In 50 packages the stored bundle differs in merge order between the two scans; the record does not |
| The same scan with two other hash seeds | the same verdict, deciding row and status for all 156. Between any two of the three seeds, 8 to 11 of the 155 records have another content hash, and they differ only in the file names one sentence of evidence text lists |
| The 156 packages scanned twice with the real Semgrep, one pass after the other | the same verdict, deciding row and status for all 156 in both passes, and the same as on recorded output. Every record verifies, and a decision made again from it is the one it states. 117 of the 155 records have the same content hash in both passes. Where it differs, the two scans' code matches or coverage differ, or only the file names in that sentence do |
| 14 of the packages scanned inside the API image, with no network | the same verdict and deciding row as on the host for all 14, and the same decision, findings and observations once the path Semgrep puts in front of a rule's id is taken off. The image starts the scanner in another directory, so 10 of the 14 content hashes differ from the host's |
| A check written in JavaScript from the [format document](evidence-record-v1.md) alone, with none of the scanner's code | both hashes of all 155 records, the policy document's hash, each pinned file hash and the three code hashes come out as recorded |
| Replay of the 155 frozen cases | every verdict the same: 127 NEEDS_REVIEW, 13 ALLOW, 15 BLOCK |
| Scans stored before the record existed | all 775 bundles with a decision in the five frozen captures read as version 0, and so do 58 results the API stored on a development machine. Reading changes nothing in them, and a replay from version 0 is refused |
| One changed byte in a record, the policy file, a rulepack, the rule file, a configuration file or a code file; a file added, removed or renamed | detected |
| A record of an unknown major version, and a damaged record | refused; a damaged record is not read as an older scan |
| The 156 packages scanned with the writer off | no record in any of them; against the starting code the same verdict, deciding row and status for all 156, and the same content once merge order is set aside |
| An upload through the API | the record is in the report file and in the scan history, and verifies when read back from either; the report, batch and enforcement routes do not serve it; a failed scan stores none |
| 78 faults put into the new code, one at a time | the tests fail for each; 10 of the tests were added for faults the first run did not catch |
| Test suite | 2,781 pass, 116 of them new; no test reaches a host it did not reach before |

Two scans of the same package do not always gather the same evidence, with or
without this change. Semgrep finishes a file, or a rule on a file, inside its
time limit in one scan and not in the other. And the sentence that says in
which files external endpoints were found names up to three files of an
unordered set, so another process names other files, or the same ones in
another order. A record states what its scan gathered, so the content hashes
of two such scans differ. The verdict and the deciding row were the same in
every pair of scans above.

A record names each code match by the id Semgrep reported. When the rule file
lies under the directory the scanner was started in, Semgrep puts the path to
it in front of the rule's own id, so the same build started in another
directory records other ids, and the ids of the observations and findings
derived from them differ too. The gates read the last part of the id, and the
verdict does not depend on it. This was so before this change; the content hash
makes it visible.

The image check used an existing local build of the repository's Dockerfile
with this change's source mounted over the image's. No fresh image was built,
and nothing was read from or written to production.

## Not in this change

- The verdict is decided from the same inputs as before. Nothing reads the
  record to decide, and the replay the API runs when a report is read still
  reads the stored bundle.
- No database column or table is added. The record is stored inside the scan
  result that the history already keeps.
- No route serves the record, and no route reads an older scan through the
  version 0 reader yet.
- The package's bytes are not kept. A rerun of the analyzers needs them from
  elsewhere, and the record says so.
- The record is hashed and not signed.
- Nothing is done here about scans that gather other evidence from the same
  bytes: the file names in that sentence, the path in front of a rule id and
  Semgrep's time limits are as they were.
- The program that derives a verdict from a record without the scanner's code
  is a later change.
- The run-record test that lists which modules may name the run records now
  lists `governance/evidence_record.py`: it copies them into the record and
  decides nothing.
