# The evidence record, version 1

One document for each completed scan. It holds what a verdict rests on: which
bytes were scanned, how each analyzer's run ended, what the decision table was
given, what it derived, what it decided, and a hash or a version of every input
that can move a verdict.

The record is made to be checked without the scanner: it is plain JSON, its
hashes are defined over a published canonical form, and the decision can be
made again from the record and the policy document alone.

Nothing that decides reads it. It is written after the decision
(`governance/evidence_record.py`) and stored beside the bundle a scan already
keeps. [ADR 0005](../adr/0005-scan-evidence-model.md) §4 is the contract it
follows, and [ADR 0006](../adr/0006-evidence-graded-decision-table.md) defines
the decision it records.

## Where it is

| | |
|---|---|
| Written | By a scan that completes with a decision. The decision step writes the decision part. The scan's last step adds the subject, the runs and the path that ran the scan, and hashes the whole. |
| Stored | Under `evidence_record` in the scan's result: the report file and the scan history (`scan_records.result`). The `scan_results` row does not hold it. In compare mode the record the workflow wrote is the one stored; the typed run seals its own, which is compared with it and not stored ([ADR 0007](../adr/0007-typed-pipeline-and-scan-isolation.md)). |
| Served | Nowhere. A served report leaves it out. |
| Absent | For a scan that failed or made no decision, and while the writer is off. |
| Captures | `scripts/scoring/evidence_bundles.py` stores it under the same key. The bundle format stays `1`. |

## Shape

| Key | Holds |
|---|---|
| `record_kind` | `extensionshield.evidence_record` |
| `record_version` | `1.1` |
| `scan` | `scan_id`, `extension_id`, `as_of`: when the scan ended, in UTC, and `coordinator`: the path that ran the scan |
| `subject` | the package's bytes |
| `runs` | how each analyzer's run ended |
| `inputs` | what the decision table was given |
| `observations` | what the table took from its inputs, each with where it came from |
| `findings` | the claims the table derived, each with its grade |
| `decision` | the verdict, its deciding row, its reasons and its assessments |
| `pins` | a hash or a version of every input that can move a verdict |
| `checks` | which checks the record supports |
| `hashes` | two SHA-256 hashes over the record |

A value the scan does not have reads `"not recorded"`.

### `scan`

`coordinator` names the path that ran the scan and wrote the record:
`langgraph` (the LangGraph workflow) or `typed` (the typed coordinator). Version
`1.1` added it; a `1.0` record does not have it. Like the rest of `scan`, it is
outside the content hash and inside the record hash, so the two paths' records
of the same evidence have the same content hash.

### `subject`

| Field | Value |
|---|---|
| `id` | `sha256:` and the hash of the package as it was received |
| `sha256`, `size_bytes` | the same hash in hex, and the number of bytes |
| `acquisition` | `source`, `host` and `hashed`, from the [intake record](2026-12-intake-hash-diff.md) |
| `container` | `type` (`crx3`, `crx2` or `zip`), `signature`, `key_id` and `payload_sha256` |

The container is read from the bytes after they were named. It describes the
subject and is not its identity.

A record names one subject. `inputs.subject_id` is the subject the decision was
made about, and a record in which the two differ is refused.

### `runs`

One entry for each analyzer, as the
[run records](2026-12-analyzer-run-records-diff.md) define them: `analyzer_id`,
`result_key`, `method`, `outcome`, `reason`, `error`, `scope`, `duration_ms`,
`soft_deadline_ms` and `late`.

### `inputs`

The arguments of `decision_table.evaluate`. `coverage.basis` is added for the
reader; the table does not read it.

| Field | Value |
|---|---|
| `subject_id` | the subject the decision is about |
| `gates` | for each gate: `gate_id`, `decision`, `triggered`, `reasons`, and `conditions`: the items the gate rested on, under each condition's code |
| `rules` | for each rule that was evaluated: `rule_id`, `rulepack`, `verdict`, `advisory`, `has_evidence`, `finding`, `recommended_action`, `explanation` and `matched` |
| `code_matches` | for each code match: `check_id`, `file_path`, `line_number` and `severity` |
| `coverage` | `gaps`, `analyzed`, and `basis`: the counts the gaps were worked out from |
| `org_policy` | `null`, or an organisation's `allow_ids` and `block_ids` with the `extension_id` they were looked up by |

`has_evidence` says whether a rule rests on located evidence. The table reads
that and not the references.

A code match's `check_id` is the rule's own id in the bundled rule file. When
the rule file lies under the directory the scanner was started in, Semgrep puts
the dotted path from that directory to the rule file's directory in front of
each id it reports. The scanner matches each reported id against the rule
file's ids and records the rule's own id, so a scan records the same ids
wherever it was started. An id that names no single rule is recorded as Semgrep
reported it. The ids of observations and findings are derived from `check_id`.

Records written before this was so may hold ids with a path in front, such as
`src.extension_shield.config.` for a scan started in the repository's root or
in the API image. They verify and replay as written.

A scan whose decision is given an argument that has no place here writes no
record. A record never leaves out an input.

### `observations`, `findings`, `decision`

What the table derived, under the names of ADR 0006 §3.

| Part | Fields |
|---|---|
| an observation | `id`, `kind`, `method`, `source`, `item`, `locator` |
| a finding | `id`, `claim`, `dimension`, `impact`, `basis`, `level`, `grant`, `observations`, `qualifiers`, `derived_from`, `derivation_rule` |
| the decision | `verdict`, `authority`, `deciding_row`, `policy_version`, `decision_version`, `insufficient_data`, `reasons`, `assessments` |
| an assessment | `dimension`, `level`, `coverage`, `deciding`, `missing` |

A finding's `level` is the level the decision counted. From policy version 2 a
claim can be report-only: it is recorded with level `none` and counted by no
assessment. In policy version 2 the two flow claims are report-only, and policy
version 3 counts them. A flow claim's observations are of kind `flow_match`, from
`semgrep.flow`, and the gate conditions it comes from are in `inputs.gates`; the
flow matches themselves are not inputs.

The decision is the one the scan stored. It is stated as it was made when the
scan ended. Deciding a stored scan again when a report is read does not read or
change the record.

### `pins`

| Field | Value |
|---|---|
| `policy.version` | the version of the policy document the table decided with |
| `policy.sha256` | SHA-256 of that document's canonical form |
| `policy.file_sha256` | SHA-256 of the data file that holds it, `scoring/policy/policy-<version>.json` |
| `rulepacks` | SHA-256 of each rulepack file, by file name |
| `bundled_rules_sha256` | SHA-256 of the bundled Semgrep rule file |
| `config` | SHA-256 of each file in `config/`, by file name |
| `code.build` | one hash of the scanner's whole package, `extension_shield/` |
| `code.scoring`, `code.governance` | one hash each of `scoring/` and `governance/`, the code that turns evidence into a verdict |
| `versions.decision`, `versions.scoring` | the decision version and the scoring engine version |
| `versions.inventory`, `versions.inventory_required` | the code inventory version of this build, and the version a complete inventory must have |
| `versions.semgrep` | the version the installed Semgrep reported when the scanner last asked it, in this scan or an earlier one by the same process. The run `semgrep.bundled` says how the code scan ended in this scan |

A code hash is SHA-256 over one line for each file under the folder:

    <path>\0<SHA-256 of the file, in hex>\n

The path is relative to the folder, with `/` between names, and the text is
encoded as UTF-8. The lines are in code point order of the path. Files ending
in `.py`, `.yaml`, `.yml` and `.json` count; `__pycache__` folders do not. A
test fails when the package holds any other kind of file.

Analyzers carry no version of their own. `code.build` changes when any of them
does.

### `checks`

| Check | What it is | Version 1 |
|---|---|---|
| `verdict_replay` | decide again from the stored inputs, with the pinned policy | `supported` |
| `independent_derivation` | derive the verdict with other code, from the inputs and the policy document | `supported` |
| `analyzer_rerun` | run the analyzers again on the package | needs the package bytes, which are not kept with the record |

Gate conditions are inputs to the first two. Whether a gate should have fired is
not derived again. [The independent verifier](verifier.md) is the second.

For a rerun the bytes come from elsewhere. `subject.sha256` says whether they
are the bytes that were scanned, and the pins say whether the scanner is the
same.

## Hashes

Both hashes are SHA-256 over the canonical JSON form of
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785): UTF-8, no white space, the
members of an object ordered by the UTF-16 code units of their names.

A record holds whole numbers only, each between -(2^53 - 1) and 2^53 - 1.
Readers disagree on other numbers, so a record that would hold one is not
written.

| Hash | Covers |
|---|---|
| `hashes.content` | the record without `scan` and `hashes`, and without `duration_ms` and `late` in each entry of `runs` |
| `hashes.record` | the whole record, with `hashes` holding the content hash alone: `{"content": "<hash>"}` |

`hashes` holds `algorithm` (`sha256`), `canonical_form` (`RFC 8785`), `content`
and `record`, and nothing else.

The content hash leaves out the scan's id and time, how long each run took and
whether it passed its soft deadline. Lists whose order means nothing are
written sorted, so the order in which analyzers finished does not change it.
The coverage gaps keep the order they were given in.

Two scans by the same build of the same bytes, received the same way, have the
same content hash when they gathered the same evidence, in any process and
whatever directory the scanner was started in. The evidence of two such scans
differs, and their content hashes with it, when Semgrep finishes a file, or a
rule on a file, in one scan and runs out of time on it in the other.

### Checking a record

1. Read it as JSON. Refuse it when `record_kind` is not
   `extensionshield.evidence_record`, or when the part of `record_version`
   before the dot is not `1`.
2. Take the record without `scan` and `hashes`, and remove `duration_ms` and
   `late` from each entry of `runs`. The SHA-256 of its canonical form must be
   `hashes.content`.
3. Take the record with `hashes` replaced by `{"content": "<hashes.content>"}`.
   The SHA-256 of its canonical form must be `hashes.record`.
4. `hashes` must hold the four fields above and no other.
5. When both are recorded, `subject.id` must be `inputs.subject_id`.
6. From version `1.1`, `scan.coordinator` must be `langgraph` or `typed`. A `1.0`
   record has no such field and is read as before.

A record that fails a step is refused. It is never read as an older scan.

The hashes show that a record is whole. They are not a signature: they do not
say who wrote it, and a change that also rewrites them is not detected. A
signature or an outside timestamp belongs in an envelope around the record,
which version 1 does not define.

## Versions

- A later `1.x` may add fields anywhere except `hashes`. A reader of `1.0`
  reads it, because both hashes cover fields the reader does not know.
- A `1.x` does not change the canonical form, what the content hash leaves out,
  or the meaning of a field. Such a change is a new major version.
- A reader refuses a major version it does not know.
- `1.1` adds `scan.coordinator`. A record of version `1.0` is read as before;
  which path wrote it is not recorded.

## An older scan, read as version 0

A scan stored before the record existed has none. `evidence_record.read`
presents it in the same shape with `record_version` `"0"`. It is built from the
stored bundle each time and never written back: stored reports are not
rewritten.

| Part | What version 0 shows |
|---|---|
| `subject` | the stored package identity and intake record; without them, the hash the decision was stored with |
| `runs` | the stored run records, when the scan has them |
| `inputs.gates` | each gate's id, decision, reasons and whether it fired. `conditions` reads not recorded |
| `inputs.rules`, `inputs.code_matches` | as stored |
| `inputs.coverage` | the gaps and `analyzed`. `basis` reads not recorded |
| `inputs.org_policy`, `observations` | not recorded |
| `findings` | as stored when the decision table made the verdict, without `impact` and `observations`. Not recorded for a scan another engine decided |
| `decision` | as stored |
| `pins` | the versions the scan stored. Every hash reads not recorded |
| `hashes` | not recorded |
| `checks` | what an older scan can and cannot support |

## Replay

`evidence_record.replay` decides again from a version-1 record. It reads the
record's `inputs` and the policy document, and nothing else: no stored bundle,
no file of the scan, no network. `replay_differences` lists where the result
differs from what the record states.

It refuses a record that does not pass the checks above, a version-0 record, a
policy document whose hash is not `pins.policy.sha256`, and a record whose
inputs or decision are not in the version-1 form.

The reports the API serves are decided as before, from the stored bundle
(`governance/decision_refresh.py`, `api/commercial_replay.py`). They do not
read the record.

## The policy document as data

`scoring/policy/policy-<version>.json` holds the policy document the code
decides with. `scripts/scoring/export_policy.py` writes it, and a test fails
when the file and the document in the code differ. Earlier documents stay beside
it unchanged (`policy-0.json` since policy version 1, `policy-1.json` since
policy version 2, `policy-2.json` since policy version 3), so a record pinned to one
can be replayed with it.

The document's hash is the SHA-256 of its canonical form. For this document the
form the code already used and the RFC 8785 form are the same bytes, so
existing `policy_version` values stay valid.

## What the record does not hold

- The package's bytes, or any file from the package.
- What each analyzer returned. The stored scan keeps that beside the record.
- The answers of lookups, such as the store listing, beyond what the gates and
  the rules state.
- Subjects other than the package. The files inside it, the release and the
  listing of ADR 0005 §4.1 are not separate subjects in version 1.
- The Python runtime and the libraries the scanner ran with. `code.build`
  covers the scanner's own files.
- Settings read from the environment.

## Turning the writer off

Set `EVIDENCE_RECORD=off`. A scan then stores `evidence_record` as `null` and
everything else as before, and reads as version 0.
