# The independent verifier

`tools/verifier/` reads one [evidence record](evidence-record-v1.md) and the
policy document the record pins, checks that the record is whole, derives the
decision again from the record's inputs and the policy alone, and lists every
place where what it derives differs from what the record states.

It is written in plain JavaScript for Node, with no package, and shares no
code with the scanner. A second implementation in a second language finds
behavior that depends on the scanner's Python code rather than on the
documents. It runs offline: it uses no database, network, model, key or
scanner.

The contract it follows is this page, the [record](evidence-record-v1.md),
[ADR 0005](../adr/0005-scan-evidence-model.md) §4 and
[ADR 0006](../adr/0006-evidence-graded-decision-table.md).

## Running it

    node tools/verifier/cli.js [--policy-dir DIR] [--allow-missing] [--summary] PATH...

`PATH` is an evidence record, a stored scan result that holds one under
`evidence_record`, as `.json` or `.json.gz`, or a folder of such files. The
policy files are read from `src/extension_shield/scoring/policy/` unless
`--policy-dir` names another folder.

Each file gives one line of JSON:

| Field | Value |
|---|---|
| `file` | the file read |
| `verifier`, `verifier_version` | `extensionshield-verifier`, `1` |
| `result` | `agree`, `disagree`, `refused`, or with `--allow-missing`, `no_record` |
| `record` | the record's version, its two hashes and its pinned policy version |
| `derived` | the verdict, deciding row, reasons and assessments the verifier derived |
| `differences` | for each disagreement: `path`, `recorded`, `derived` |
| `refusal` | for a refusal: `code` and `detail` |

`--summary` adds a last line with the count of each result.

The exit status is 0 when every record agrees, 1 when any disagrees, 2 when
any is refused and none disagrees, and 3 for a usage error. The same input
gives the same output, byte for byte.

## What it checks

### The record

The steps of [Checking a record](evidence-record-v1.md#checking-a-record), in
order. The record must name `extensionshield.evidence_record`, its major
version must be `1`, both hashes must match their RFC 8785 forms, `hashes` must
hold its four fields and no other, `subject.id` must be
`inputs.subject_id` when both are recorded, and from version `1.1`
`scan.coordinator` must be `langgraph` or `typed` (refused as `coordinator`). A
`1.0` record is read without that field, as before.

A version-0 record is refused: it does not hold the gate conditions the
derivation reads. So is any other version.

### The policy

`pins.policy.version` must be `0`, `1` or `2` followed by `+` and twelve hex
characters. Any other policy version is refused. Then:

1. The SHA-256 of the bytes of `policy-<version>.json` must be
   `pins.policy.file_sha256`.
2. The SHA-256 of the document's compact form must be `pins.policy.sha256`, and
   its first twelve characters must follow the `+` in `pins.policy.version`.
   The compact form is Python's `json.dumps` with sorted keys, no spaces and
   text outside printable ASCII escaped as `\uXXXX`. For these three documents
   it is the same bytes as the RFC 8785 form.
3. The document must satisfy ADR 0006: no grading row falls from left to right,
   an assertion reaches at most `concern`, every claim names a known dimension
   and impact, `report_only` is `true` or absent, a grant names a level, a
   basis and a justification, a derivation requires only the presence of base
   claims and names the rule that establishes it, and every source names a
   base claim, a known method and a known kind of item.
4. Its `rows` must be R1 to R6, each giving the verdict the verifier applies.

### The decision

The verifier derives, from `inputs` and the policy, the observations, the
findings with their grades, the three assessments, the deciding row, the
verdict, the authority and the ordered reasons. The recorded observations,
findings, assessments, row, reasons and verdict are what it checks; it never
reads them to derive anything.

It compares `decision.verdict`, `authority`, `deciding_row`, `policy_version`,
`insufficient_data`, `reasons` (in order) and `assessments`, and every finding
and observation by id. `decision.decision_version` is a version of the
scanner's code and is not derived.

## The derivation

The steps of ADR 0006 §3, with the details a second implementation needs.

**Observations** (ADR 0006 §4). Each gate condition `gate_id.code` fires.
When the policy's `sources` names it, each of its items is observed with the
source's method; the kind and source of the observation follow from what the
items are:

| Items are | Kind | Source |
|---|---|---|
| `rule_id` | `rule_match` | `semgrep.bundled` |
| `flow_rule_id` | `flow_match` | `semgrep.flow` |
| `code_text` | `code_match` | `semgrep.bundled` |
| `manifest` | `manifest_fact` | `manifest` |
| `listing` | `listing_fact` | `store_listing` |

A `rule_id` item is observed once at each place a code match of that rule was
found (`path:line`, or `path` without a line), or once without a place when
there is none. Other items have no place.

A rule whose verdict is `BLOCK` or `NEEDS_REVIEW` is observed under the claim
`rulepack.<class>:<rule id>`. The class is `advisory` for an advisory rule,
otherwise `block` or `review` by verdict. The method is `pattern` when the rule
rests on located evidence (`has_evidence`), otherwise `declaration`.

A code match whose rule no fired condition names is observed under
`unclassified_code_finding.error` when its severity, in capitals, is
`CRITICAL`, `HIGH` or `ERROR`, and `unclassified_code_finding.warning`
otherwise (ADR 0006 §7.4).

An observation's id is the first 16 hex characters of the SHA-256 of the
compact form of `[kind, source, subject_id, item, place]`. Observations with
the same id are one observation (ADR 0006 §10).

**Findings.** One for each claim with observations, in code point order of
the claim id. Its basis is the strongest of its observations' bases on the
chain `declared`, `static_indicator`, `static_flow`, `runtime_observed`, by the
method: `declaration`, `pattern`, `dataflow`, `runtime`; `lookup` gives
`asserted`, which is off the chain. Its id is the claim, `#`, and the first 8
hex characters of the SHA-256 of the compact form of `[sorted observation ids]`.

**Derived findings** (ADR 0006 §6). In code point order of the claim id, each
claim with a `derive` rule whose `established_by` condition fired, whose
`requires` claims all have findings, and, when `any_of` is not empty, one of
whose `any_of` claims has a finding. Its inputs are those findings. Its basis is
the weakest behavioral basis among them (on the chain and not `declared`), or
`declared` when there is none. Its observations are the inputs' observations,
its qualifiers the rule's, `derived_from` the inputs' ids. A derived finding is
never an input to another.

**Grades** (ADR 0006 §5). `asserted` evidence grades to the policy's
`asserted_max`. Otherwise the level is the grading cell of the claim's impact
and the finding's basis, raised to a grant's level when the basis is at or
above the grant's `from` and the grant's level is higher. A `report_only`
claim counts as `none`.

**Assessments.** For each of security, privacy and governance: the highest
counted level among its findings, and when that is above `none`, the ids of the
findings at that level, sorted. Coverage is the same for all three: the gaps
that are not empty, each once, in their first order; `complete` with no gap,
otherwise `partial`, or `none` when nothing was analyzed. Coverage never
changes a level.

**Rows** (ADR 0006 §7), the first that applies:

| Row | When | Verdict | Authority |
|---|---|---|---|
| R1 | an organisation lists the id it was looked up by as blocked | `BLOCK` | `org_block` |
| R2 | an organisation lists it as an exception | `ALLOW` | `org_allow_exception` |
| R3 | any assessment is at `violation` | `BLOCK` | `table_violation` |
| R4 | any assessment is at `concern` | `NEEDS_REVIEW` | `table_concern` |
| R5 | coverage is not `complete` | `NEEDS_REVIEW` | `table_coverage` |
| R6 | otherwise | `ALLOW` | `table_pass` |

`insufficient_data` is true for R5 alone. `policy_version` is the policy's
version, `+`, and the first 12 characters of its hash. Whether an organisation
exception may accept a violation (R2 before R3) is ADR 0006 decision D4, which
is open; the conformance cases record what the table does today.

**Reasons.**

- R1: `Organization policy blocks this extension`
- R2: `Organization policy explicitly allows this extension (exception)`
- R3 and R4: the findings the row's level decides are read in code point
  order of their ids. Each finding from a gate gives the first two reasons of
  each gate it comes from that fired; a derived finding comes from the gate
  its `established_by` names. Each rulepack finding gives the rule's
  `finding`, else its `recommended_action`, else its `explanation`. Each
  unclassified finding adds its observations to a count `n`. The reasons are
  the gates' reasons, then the rules' sentences, then, when `n` is above zero,
  `Static analysis matched n code patterns that need review` (`1 code pattern
  that needs review` for one), each given once. When none results, the
  reasons are one line for each assessment at the row's level:
  `<dimension>: <level> (<its first three deciding ids>)`.
- R5: every gap, once. When there is none, `Required coverage is <coverage>`
  and the first three gaps.
- R6: `No finding above a note in the checks performed`, then the scope note:
  `Limited to the checks performed: static analysis of every code file, plus
  the manifest, permissions and available store listing data. Network behavior
  and threat-intelligence reputation were not assessed.`

## What a record can prove, and what it cannot

- That the record is whole, and that its decision follows from its inputs under
  the pinned policy, by these rules.
- Not who wrote it. The hashes are not a signature: a record from a source the
  reader does not trust is not authenticated, and a change that also rewrites
  both hashes is found only when it makes the decision disagree.
- Not that the inputs are right. Gate results, and the conditions they rested
  on, are taken as given; whether a gate should have fired is not derived.
  Neither are the rule results and code matches.
- Not that an analyzer is accurate. Without the package's bytes no analyzer can
  run again, and the record does not hold them.
- Under policies 0, 1 and 2 no source has the `runtime` or `lookup` method, so
  a record cannot hold `runtime_observed` or `asserted` evidence; the grade
  cases cover those grades. In policies 1 and 2 every critical claim has a
  grant that applies at `static_indicator`, so no record shows the
  critical/`static_indicator` cell; the grade case states it.

## Conformance cases

`tests/conformance/cases/` holds the public cases, made from synthetic data
by `tests/conformance/build_cases.py`. Nothing in them comes from a scan.

| Kind | What it holds |
|---|---|
| record case | a record, and whether the verifier must agree, find given differences, or refuse it with a given code |
| grade case | every grading cell of one policy, its cap on asserted evidence, and every claim's grade at every basis |
| additions | one more input of each kind, added in turn to each agreeing case, with the verdict the table gives |

The cases reach every row, including an organisation exception against a
violation (marked undecided, D4); every claim of each policy; the bases a
record can hold; complete, partial and no coverage; unclassified code matches;
derived findings, with and without their alternatives; one observation found
many times; text outside ASCII; and each way a record is refused.

Both sides check the same files:

- `tests/conformance/test_conformance_cases.py`: each case is what today's
  table builds, the scanner's replay agrees where the verifier must agree and
  differs where it must not, and each refused case is defective as it says.
- `tools/verifier/test/`: the verifier gives each case's expected result;
  every row and every claim is reached; no addition lowers a verdict; changing
  any one grading cell, the cap on asserted evidence, or any one row (its
  verdict, its authority, its place, or removing it) makes at least one case
  fail; and the verifier runs and passes from a copy that holds only its own
  folder, the cases and the policy files.

CI runs the verifier's tests, the same ones `tools/parity.py C` runs. The
Python side runs with the other tests (`tools/parity.py P`). When the decision
table changes, run `python tests/conformance/build_cases.py`, and review the
changed cases with the change.

## Versions

Verifier version 1 reads record version 1, refusing a record of version 1.1 or
later that does not name its coordinator, and policy versions 0, 1 and 2. A
new policy version is added to the verifier, with its grade case, when it is
added to the scanner. A change to the derivation is a change to this page and
to ADR 0006 first.
