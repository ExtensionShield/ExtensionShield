# ADR 0005: Scan Evidence Model — Coverage, Layer Proof, Evidence Contract, Calibration

- **Status:** Proposed (revision 5, for owner review; not yet Accepted)
- **Date:** 2026-12-06 (revision 1 merged with #319 as `4fa2837`; revision 2 was a draft and is superseded by this one; corrected 2026-12-07 after owner review; revision 4 drafted 2026-12-08 with [ADR 0006](0006-evidence-graded-decision-table.md); revision 5 drafted 2026-12-17 with the [evidence record](../scoring/evidence-record-v1.md))
- **Area:** Extraction (`utils/extension.py`), code inventory and analyzers (`core/analyzers/`), gates and rules (`scoring/gates.py`, `config/custom_semgrep_rules.yaml`), decision (`scoring/decision.py`), storage (`api/database.py`), replay (`api/payload_helpers.py`, `governance/decision_refresh.py`)
- **Related:** [ADR 0001](0001-scoring-governance-decision-authority.md) (one decision authority), [ADR 0002](0002-scoring-layer-ownership.md) (§5 static-only ALLOW exception), [ADR 0003](0003-scoring-calibration-corpus.md) (corpus and sign-off), [ADR 0004](0004-controlled-malicious-ingestion.md) (malicious ingestion, **deferred**), [ADR 0006](0006-evidence-graded-decision-table.md) (decision table, Proposed)
- **Baselines:** historical control `eec980a` (#318); engineering baseline `4fa2837f78a2929ee63639e2df5fe0608ace5d13` (#319)
- **Evidence:** [independent review](../scoring/2026-12-independent-review.md), [test-rule removal record](../scoring/2026-12-test-rule-removal-diff.md), [inventory v3 record](../scoring/2026-12-inventory-v3-diff.md)

## What changed from revision 4

1. The record of §4.2 has a format, the
   [evidence record, version 1](../scoring/evidence-record-v1.md). Besides what
   §4.2 listed, it pins the policy document, each rulepack file, the gate
   configuration, the Semgrep version and the scanner's code (§4.2).
2. A record names one byte subject, the package as received. The other subject
   kinds are not separate subjects in version 1 (§4.1).
3. Replay from a record is defined, and so is how a scan stored before the
   record existed is read (§4.5).

## What changed from revision 3

1. The evidence class `inferred_flow` is replaced by the evidence bases of
   ADR 0006 §4. A traced path from source to sink is `static_flow`; code patterns
   found near each other remain `static_indicator` with a `co_located` note.
   "Inferred" invited reading proximity as flow (§2.1).
2. A conflict between §2.1 and current behavior is recorded, not resolved: two
   current blocks rest on manifest declarations alone (§2.1).
3. The rules-and-review policy (P1) is defined in ADR 0006. §2.3 keeps the
   promotion criteria (§2.3).
4. Implementation plan steps 5 to 7 follow the
   [decision-table migration plan](../scoring/decision-table-migration.md).

## What changed from revision 2

1. A real store package is blocked only by the test Semgrep rule. Removing that
   rule is now the first change (§1.1).
2. A version bump does **not** make rollback safe. Older code treats withdrawn
   coverage claims as current. Rollback rules are now part of the decision (§1.4)
   and the history schema (§4.5).
3. Rules-and-review is **not** adopted as the verdict policy. It runs in shadow
   mode until stated evidence exists (§2.3). The weighted thresholds stay.
4. Archives with duplicate or case-colliding member names are unaccounted code
   (§1.2).
5. Provider subject matching is hash-only, and source independence is defined
   (§4.4).
6. HTML decoding is delegated to the parser already in use instead of a new
   sniffing implementation (§1.2).

## Context

`resolve()` (ADR 0001) is sound and remains the single authority. The defects are
in the evidence it receives and in how that evidence is stored.

- **A test rule blocks.** `test.import_scripts` matches any `importScripts()`.
  PURPOSE_MISMATCH classifies rule ids by their last segment and treats
  `import_scripts` as remote code. One of 58 store packages in the saved set is
  blocked for this reason alone; without the rule it is reviewed.
- **Coverage can be wrong.** HTML that is UTF-16 or over 20 MB is read as empty,
  so its inline script is not inventoried and the scan reports complete coverage
  (98 ALLOW on inert fixtures at both baselines). An archive with two entries of
  the same name is extracted last-entry-wins and also reports complete coverage.
- **Most code is not analyzed.** 2,807 code units are inventoried across 96 saved
  packages and 173 are analyzed. No store package reaches ALLOW.
- **Withdrawn claims are not durable.** Coverage eligibility is decided by code at
  read time and the single stored row is overwritten by rescans. Deploying older
  code makes withdrawn ALLOWs current again.
- **The score's authority is unmeasured.** No verdict in the saved set is decided
  by a score threshold alone, but direct controls show the thresholds do decide
  reviews for code findings that match no gate. There are 0 labeled cases.

## Decision

### 1. Coverage and immediate fixes

1.1 **Test rules never reach a gate** (`DECISION_VERSION` `2.2.4`).
`test.import_scripts` is removed from the bundled rules and `import_scripts`
leaves the remote-code class, which no other rule used. A local `importScripts`
of a packaged file is a code reference for the inventory, not remote code.

A saved report is corrected on read, without a rescan, only when its own evidence
proves the cause: the saved signal pack rebuilds, the only block the rebuild no
longer produces is PURPOSE_MISMATCH, that gate's only saved reason is remote
code, and the saved findings include the retired rule. A valid remote-code
finding still blocks the rebuild, so it cannot be withdrawn this way.

A report without a saved signal pack cannot show which rule produced the block.
It **stays BLOCK**, marked as an incomplete replay, until the package is scanned
again. Rescan paths: a store extension is rescanned by the next
`/api/scan/trigger` lookup once `SCAN_FRESHNESS_CUTOFF` is set to the deploy time
of this change, or at once with `force` and the admin rescan token; an uploaded
package is uploaded again.

1.2 **Unreadable or ambiguous content is unaccounted code** (inventory v3,
ScoringEngine `2.3.2`, `DECISION_VERSION` `2.2.5`). Coverage is
`partial`, and the scan is reviewed, when any of these is recorded:

- an HTML file or referenced script that exceeds the size limit or cannot be read
  (`unreadable`);
- an archive with duplicate member names, or names that differ only by case
  (`archive_anomalies`).

HTML is parsed from bytes so the parser's own encoding detection applies. No
separate decoding logic is added.

1.3 **Coverage evidence is versioned.** Each change that finds code previously
missed bumps the inventory version, `ScoringEngine.VERSION` and
`DECISION_VERSION` together. A scan measured under another inventory version is
shown as "Rescan needed" and is never upgraded by replay.

1.4 **Rollback never lowers the coverage floor.** Two numbers are kept apart:
the version the inventory **implements** and stamps on a scan
(`code_inventory.INVENTORY_VERSION`), and the version ALLOW **requires**
(`signal_pack.CODE_INVENTORY_VERSION`). Until §4.5 ships:

- no build older than `4fa2837` is deployed;
- a coverage change ships as two commits: first the required-version bump, then
  the detection change with its stamp. The **rollback build** is the tree after
  the first commit only. It requires the new version and implements the old one;
- the rollback build is tested as built, not by argument. The acceptance test
  runs on that exact tree and proves both: (a) it cannot revive a withdrawn
  ALLOW, because a saved claim under the older version is reviewed; (b) it cannot
  issue complete coverage at the new version, because it stamps only the version
  it implements, so every fresh scan it produces is reviewed;
- a claim stamped by the full build stays valid under the rollback build, since
  the checks did run when it was made.

1.5 **Inventoried is not analyzed.** Reports state analyzed and inventoried counts.
Handing discovered local scripts to Semgrep is a separate change with its own
verdict diff, because it changes findings.

### 2. Layers, evidence and verdict authority

2.1 **Evidence classes** (revision 4): `code_finding`,
`declared_capability`, `declared_data_use`, `static_flow`, `observed_runtime`,
`listing_fact` / `provider_assertion`, `coverage`. Each maps to an evidence basis
in ADR 0006 §4, set by the producing analyzer's method. A blocking gate does not
strengthen the basis of what it consumed, and code proximity is never a flow.
A declared capability alone never blocks. Listing and provider facts are context.

*Recorded conflict.* At `819ce13`, `HardGates.evaluate_tos_violation` blocks in
two cases whose inputs are all manifest declarations: a restricted permission
with `externally_connectable` open to every site, and a protected visa domain in
host permissions or content-script matches with a content script or injection
permission. The rule above is the target. Whether those cases keep blocking is
owner decision D2 in the migration plan, taken after the phase 3 comparison.
Until then current behavior is unchanged and the shadow candidate reproduces it
as a provisional grant.

2.2 **Missing evidence is recorded, never read as a result.** Unknown listing or
privacy-policy state is a coverage note. It does not raise SENSITIVE_EXFIL or
lower a factor. One observation feeds one scored input; where a permission set
currently feeds a factor, a gate and a rulepack, the gate or rule is the verdict
input and the factor is display only. **Each missing-evidence change is its own
PR with its own verdict diff** on the fixtures and the saved set. None is bundled
with a coverage, identity or policy change.

2.3 **Verdict policy.** The current weighted policy (P0) stays authoritative,
including the 30 and 75 thresholds, and `resolve()` stays the single authority. Rules-and-review (P1) is computed inside
`resolve()` in shadow mode and stored beside the verdict. P1 is the
evidence-graded decision table of ADR 0006. P1 may replace the
threshold rungs only when all hold:

- an explicit rule covers unresolved code findings in analyzed code, so cases
  now reviewed by a threshold are not allowed;
- on the labeled set and its holdout (ADR 0003 §6), no NEEDS_REVIEW or BLOCK
  becomes ALLOW without reviewer acceptance, and benign-to-BLOCK is no higher
  than P0;
- every flip lists its driver (ADR 0003 §7);
- `DECISION_VERSION` is bumped.

A revised posture index (P2) is display only until it is implemented and compared
on the same inputs.

2.4 **Organization overrides** stay unwired until they have a distinct report
label, an audit record, and a decision on whether an organization allow may
override a hard gate or incomplete coverage.

### 3. OSS through report-only trials

Engines, rule sets, datasets and dependencies are approved separately. Cleared for
trial with our own rules or data only: tree-sitter with tree-sitter-javascript
(MIT), YARA-X (BSD-3-Clause), wasm-tools or WABT (Apache-2.0), Retire.js
(Apache-2.0) and addons-linter (MPL-2.0). The last two need a Node runtime and are
trialed as a separate process, not added to the API image. Not cleared: rule or
data sets under GPL, DRL 1.1 or non-commercial licences; tools without a licence.
OSV-Scanner is deferred (no lockfiles in the saved set).

Each trial reports incremental findings against the bundled rules, false positives
on a hand-reviewed sample, runtime per package and upkeep. Nothing from a trial
reaches a gate or a score. Order of work: scan discovered scripts with the
existing engine first, then Retire.js, then WebAssembly listing.

### 4. Evidence and replay contract

4.1 **Subjects.** `crx_package`, `zip_payload`, `standalone_zip`, `file`,
`release`, `listing`. Byte subjects carry SHA-256 and size. Parent links carry a
method and `verified`, true only when derived from bytes we hold.
*(revision 5)* Version 1 of the evidence record names one byte subject, the
package as received, with how it was acquired. What is read from those bytes
(container, signature state, signer and payload hash) describes that subject.
The other kinds are not separate subjects yet.

4.2 **Scans are append-only** and record subject root, `as_of`, analyzer build,
bundled-rule hash, inventory version required, policy versions and the decision.
*(revision 5)* The record is the
[evidence record](../scoring/evidence-record-v1.md). It also holds the analyzer
runs of §4.3, what the decision table was given and what it derived, and it pins
the policy document, each rulepack file, the gate configuration, the Semgrep
version and the scanner's code. It carries two SHA-256 hashes over its RFC 8785
form: one over the whole record, and one that leaves out the scan's id and time
and how long each run took.

4.3 **Typed outcomes.** `match`, `no_match`, `verified_negative`, `skipped`
(reason), `error` (class), `not_attempted`.

4.4 **Providers are report-only first.** A provider signal may raise review only
when:

- *Subject:* its SHA-256 equals a hash computed from the scanned bytes. Extension
  id and version alone is context.
- *Freshness:* `observed_at` is within the per-type `max_age` relative to the
  scan's `as_of`.
- *Independence:* each signal names its upstream source; providers sharing an
  upstream count once.
- *Content:* a direct malicious classification, or a store removal for malware
  tied to the exact release.

One provider never blocks alone. A provider is never required for ALLOW and never
grants one, which keeps ADR 0002 §5 intact; provider errors and non-matches leave
the local verdict unchanged. Running a hash provider in shadow mode meets the §5
end condition without giving it authority.

4.5 **History, ordering and rollback.** Original reports are immutable.
`scan_results` becomes a pointer to the current scan, updated by compare-and-set
on scan start time and analyzer build, so a slower older scan cannot replace a
newer report. The required inventory version is stored as data and read by every
build, so a withdrawn coverage claim stays withdrawn under any deployed code.
Replay is a pure function of stored records and pinned versions and performs no
lookups. *(revision 5)* A replay from an evidence record reads the record and
the policy document it pins. It is refused when the record does not verify or
the policy document has another hash. A scan stored before the record existed
is read in the same shape, as version 0, with `not recorded` where the old
format holds nothing. It is never rewritten.

### 5. Calibration

5.1 **Three cohorts, never mixed:** synthetic regression (behavior only),
historical replay (drift and flips), independently labeled accuracy (ADR 0003).

5.2 **Protocol.** All policies run on identical packages, rules and analyzer
versions. A holdout is reserved by first-seen date and by extension family.

5.3 **Reported per policy with intervals:** malicious to ALLOW, benign to BLOCK,
review rate, coverage, flips with drivers, latency and cost. With 0 events in *n*
cases the 95% upper bound is about 3/*n*.

5.4 **Gates.** Weight, threshold and cap changes wait for ADR 0003 §6 and §8.
Malicious-class metrics are "not measured" while ADR 0004 is deferred. Changes
that only add review (§1) need the ADR 0003 §7 before/after report and nothing
more.

## Implementation plan

| Order | Change | Verdict effect | Rollback |
|---|---|---|---|
| PR-1 | Remove test rule from gate input (§1.1) | 1 store BLOCK to REVIEW, fresh and on saved reports; 26 other saved BLOCKs unchanged | Plain revert |
| PR-2 | Inventory v3: unreadable and archive anomalies (§1.2–1.4) | Affected scans to REVIEW; 0 in the saved set | Deploy the tested rollback build; the floor stays |
| PR-3 | Artifact identity, append-only history, ordered current-report pointer (§4.1, 4.2, 4.5). Nothing else. | None | Stop writing; additive migration |
| 4 | Scan discovered local scripts (§1.5) | Yes; diff and hand review required | Rollback build as in PR-2 |
| 5 | P1 in shadow mode (§2.3): shipped as `rule_table`; replaced by the ADR 0006 table, phases 1 to 3 of the migration plan | None while shadow | Flag off |
| 5a… | Missing-evidence changes, one PR each (§2.2) | Each has its own verdict diff | Plain revert |
| 6 | Report-only OSS trials and providers (§3, §4.4) | None | Remove adapter |
| 7 | Labeled benchmark (§5). Weight changes are not planned: ADR 0006 retires the weights | Gated by ADR 0003 | — |

Acceptance criteria for PR-1 to PR-3 are in the independent review; the PR-1
result is in the test-rule removal record.

## Consequences

- One known false BLOCK is removed at once; ALLOW stays rare until more code is
  analyzed.
- Rollbacks become slower by design until history ships, because the coverage
  floor cannot move down.
- The score keeps its current authority until evidence supports changing it.

## Not decided here

Dynamic analysis, any specific provider, weight or threshold values, whether an
organization allow may override a hard gate, and lifting ADR 0004's deferral.
