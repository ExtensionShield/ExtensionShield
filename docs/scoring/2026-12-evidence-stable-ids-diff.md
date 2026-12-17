# Stable rule ids and evidence text in the evidence record (December 2026)

No verdict, deciding row, rule, gate, table, policy or rulepack change.
ScoringEngine stays `2.4.20`, the decision version stays `2.3.0`, the bundle
format stays `1` and the evidence record stays version `1.0`: no field of the
record changes, only two values the scanner puts in it.

## Before

Two scans of the same package could gather different evidence for two reasons
that have nothing to do with the package:

- Semgrep puts the dotted path from the folder it is started in to the rule
  file's folder in front of each rule id it reports. The same rule was recorded
  as `src.extension_shield.config.<id>` by a scan started in the repository's
  root or in the API image, and as `<id>` by a scan started elsewhere. The ids
  of observations and findings derived from it differed with it. One rule id
  the scanner writes itself was always bare, so one scan could hold both forms.
- The sentence that says in which files external endpoints were found named up
  to three files taken from a set, so another process could name other files,
  or the same ones in another order. Two rules repeat the sentence in their
  matched text and explanation.

The verdict depended on neither.

## Change

- Semgrep's report is decoded in one place (`core/analyzers/sast.py`). Each
  reported rule id is matched against the ids of the rule file Semgrep was
  given, and the rule's own id is recorded. An id that names no single rule is
  kept as reported, counted and logged. The rule file's ids hold dots
  themselves, so no fixed prefix is cut and no id is split at a dot. How
  Semgrep is started is unchanged.
- The external endpoints sentence names the first three files in sorted path
  order (`governance/signal_extractor.py`). The count and the trailing `...`
  are unchanged.
- Scans stored before this change are not rewritten. Their records verify and
  replay as written, whichever form of rule id they hold.

Two things a report shows change for new scans: the endpoints sentence may name
other files, and a rule id is shown without the path, for example in the rule
column of the PDF report. The titles the web report gives code findings are
built from the last part of the id and do not change.

## Readers of a rule id

The gates read the last part of a rule id, and the check for the retired test
rule accepts both forms. About ten other places look for words or patterns
anywhere in a rule id: in the signal extractor, three gates, the protected
services check, the impact and privacy analyzers and the code scanner itself.
None of their words, patterns or domains occurs in either path Semgrep put in
front of an id before this change, and for each of the 38 rules each of them
sees the same thing with and without the path. No verdict depended on the path.

## Verification

The frozen sets are the 96 saved packages and the 60 benign ones. One of the 60
has no decision to replay, which leaves 155 cases. "Recorded output" means the
code scanner's output recorded once and given again, so that two scans see the
same scanner output.

| Check | Result |
|---|---|
| Replay of the 155 frozen cases | every verdict the same: 127 NEEDS_REVIEW, 13 ALLOW, 15 BLOCK |
| The 156 packages on recorded output, with three hash seeds | the same content hash for all 155 records between every pair of seeds; before, 8 to 11 differed between two seeds |
| The 156 packages on recorded output, with and without a path in front of each rule id | the old code gives the same verdict and deciding row for both forms, and different records in the 120 scans with a code match; the new code gives the same content hash for all 155 |
| The new code against the old, on the same recorded output | the same verdict, deciding row and status for all 156. Apart from the code's own hashes, 144 records are the same, and the other 11 differ only in the file names of the endpoints sentence |
| 14 of the packages scanned with the real Semgrep from the repository's root, from `src/`, from a scratch folder and inside the API image | the same content hash for all 14 in all four places; before, 10 of the 14 differed between the host and the image |
| The 156 packages scanned twice with the real Semgrep, one pass started where Semgrep puts a path in front of rule ids and one where it does not | the same verdict, deciding row and status for all 156, and bare rule ids in both passes. 112 of the 155 records have the same content hash. In each of the other 43, Semgrep ran out of time on a file in one pass and not in the other, and the code scan's evidence differs with it. None differs in the file names of the endpoints sentence or in the form of a rule id |
| Records written before this change, with ids in either form | all verify, and a decision made again from each is the one it states |
| Scans stored before the record existed | all 775 bundles with a decision in the five frozen captures still read as version 0 |
| Test suite | 2,797 pass, 16 of them new; each change has tests that fail without it; no test reaches a host it did not reach before |

## Not in this change

- Semgrep's time limits. Two scans can still finish different files, or a rule
  on a file, and then gather different evidence.
- The stored bundle keeps the order in which code findings were merged from
  Semgrep's parallel runs, and one gate's details name up to five rule ids taken
  from a set. Neither reaches the evidence record or a decision.

## Rollback

Revert the commit. Records written with it hold bare rule ids, which every
version of the reader accepts.
