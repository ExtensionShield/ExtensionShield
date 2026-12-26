# Decision-table migration plan

This is the single plan for moving the verdict from weighted scoring to the
evidence-graded decision table in [ADR 0006](../adr/0006-evidence-graded-decision-table.md).
ADR 0006 holds the decision and the contracts. This document holds everything
needed to carry it out: the starting point, the parity registry, the
migration-impact matrix, the roadmap with each phase's acceptance criteria and
stopping conditions, the cleanup plan, owner decisions and the phase records.
When the two disagree, the ADR wins and this document is corrected.

**Status, 2026-12-12: complete.** The last step, 7.8, merged as #398
(`98ea2bd`). Every verdict now comes from the decision table. The weighted
score, its engine, weights, thresholds, legacy scorecard and the retired API
score fields are gone, and the modules carried over from the original
open-source base are replaced, apart from the API layer and the Semgrep rule
patterns (see `docs/NOTICE`). Production ran policy version 0, the
provisional parity policy. Policy version 1
([record](2026-12-code-claims-graded-diff.md)) changes one thing: a bare
code-pattern match is graded as a note. Policy version 2
([record](2026-12-flow-rules-diff.md)) records traced read-then-send flows as
report-only claims, which change no decision. Policy version 3
([record](2026-12-code-basis-counted-flows-diff.md)) counts them. It is not a calibration: Track R has not
started, and ADR 0003's labeled set is not signed off. The rest of this document is the record of how
the migration was carried out; its status lines are as of the step they
describe.

- **Approved:** 2026-12-08, by the owner, as the single target architecture for
  controlled evaluation. That approves a direction. It does not claim the table
  is more accurate, and it does not authorize promotion or legacy deletion.
- **Pinned commit:** `819ce13eaa8367bd31ddcfe544e62bef3bdf981a` (#352).
  File and line references below are to that commit.
- **Production policy:** unchanged until phase 5, which needs a separate owner
  decision.
- **Sequence revised:** 2026-12-08, by the owner. The architecture is completed
  first, on policy version 0 as a provisional parity policy. Policy calibration
  is an independent research track (§5, Track R) and does not gate any
  architecture phase. The architecture itself is unchanged.

## 1. Starting point

| Item | Value | Where |
|---|---|---|
| Scoring engine | `2.4.19` | `scoring/engine.py:181` |
| Decision version | `2.2.5` | `governance/decision_refresh.py:34` |
| Code inventory | `6` (implemented and required) | `core/analyzers/code_inventory.py:67`, `governance/signal_pack.py:165` |
| Weights | preset `v2`, layers 0.34 / 0.33 / 0.33 | `scoring/weights.py:64-68` |
| Practice mode | `0.1.0`: `current`, `local_only`, `rule_table` | `scoring/shadow.py` |

ADR 0005's PR-1 to PR-3, step 4 (inventory v3 to v6) and step 5 (rules-and-review
in shadow, as `rule_table`) are complete. Steps 6 (report-only trials) and 7
(labeled benchmark) have not started.

Planned work that this plan replaces and that must not be started: a 50/25/25
production preset; ADR 0002's factor reweighting (PR-4) and reputation modifier
(PR-5); one scored owner per duplicated signal; confidence recalibration;
tuning the 30 and 75 thresholds, the 65 and 80 caps, or gate penalties.

Three scoring implementations exist and all are covered by the cleanup phase:
the V2 engine (`scoring/`); the legacy points scorecard
(`governance/scorecard.py`, still computed at `workflow/governance_nodes.py:150-170`
and stored in the bundle); and pre-V2 scoring (`api/scoring_legacy.py`,
imported at `api/main.py:1940`).

## 2. Parity registry (policy version 0)

The shadow candidate's first policy keeps every block and review the current
policy produces, as provisional grants (owner decision D1). This is for
comparison only and does not establish that those decisions are correct. Each
claim keeps the dimension its gate penalizes today. Moving a claim is a later
registry change with its own diff.

| Today's source | Claim (working name) | Dimension | Impact | Basis | Level |
|---|---|---|---|---|---|
| `CRITICAL_SAST`: critical-severity rule matched | Critical code pattern | Security | Critical | Indicator | Violation, grant |
| `CRITICAL_SAST`: credential-interception behavior rule matched | Credential interception pattern | Security | Critical | Indicator | Violation, grant |
| `PURPOSE_MISMATCH`: remote or decoded code | Runs code from outside the package | Governance | Critical | Indicator | Violation, grant |
| `PURPOSE_MISMATCH`: secret read and send, same file, within the window | Secret sent out (derived) | Governance | Critical | Indicator, co-located | Violation, grant |
| `PURPOSE_MISMATCH`: key capture and send, same file, within the window | Keystrokes sent out (derived) | Governance | Critical | Indicator, co-located | Violation, grant |
| `PURPOSE_MISMATCH`: named malicious behavior, located or corroborated | Named malicious behavior | Governance | Critical | Indicator | Violation, grant |
| The same, unlocated and uncorroborated | Named malicious behavior | Governance | Critical | Indicator | Concern, default |
| `PURPOSE_MISMATCH`: secret read alone, key capture alone, send alone, read and send apart, unusual hardcoded domain | One claim each | Governance | High | Indicator | Concern, default |
| `PURPOSE_MISMATCH`: sensitive but common capability use | Sensitive common capability | Governance | Moderate | Indicator | Concern, grant |
| `PURPOSE_MISMATCH`: presents as simple with clipboard and network, or capture | Capability exceeds stated purpose (derived) | Governance | High | Declared | Concern, grant |
| `TOS_VIOLATION`: restricted permission alone, or open `externally_connectable` alone | One claim each | Governance | High | Declared | Concern, grant |
| `TOS_VIOLATION`: restricted permission with open `externally_connectable` | Privileged bridge open to any site (derived) | Governance | Critical | Declared | Violation, grant |
| `TOS_VIOLATION`: restricted permission with a code pattern tied to it | Restricted capability in use (derived) | Governance | Critical | Indicator | Violation, grant |
| `TOS_VIOLATION`: protected visa domain with a content script or injection permission | Protected-service automation capability (derived) | Governance | Critical | Declared | Violation, grant |
| `SENSITIVE_EXFIL`: two of sensitive permission, network capability, no privacy policy | Data exposure without disclosure (derived, counted) | Privacy | High | Declared | Concern, grant |
| `PROTECTED_SERVICE_AUTOMATION` R1, R2 | One claim per rule | Governance | Critical | As its signals | Violation, grant |
| Other rulepack rules, not advisory | One claim per rule | Governance | High | As its signals | Concern |
| Advisory rulepack rules | One claim per rule | Governance | Low | As its signals | Note |
| Any other bundled-rule match | Unclassified code finding | Security | Residual rule | Indicator | Decided by a threshold today |

Two Violations rest on manifest declarations alone (the privileged bridge and
protected-service automation capability). That conflicts with ADR 0005 §2.1 and
is owner decision D2.

Gate parameters other than the evidence conditions above are not carried into
the registry. Where a gate result lacks the detail to project a claim, the gate
is first extended to emit a reason code in a separate PR that changes no
decision.

## 3. Worst-finding aggregation against current combinations

"Today" is the verified current behavior. The other columns follow from ADR 0006
§5 to §7 and are not test results; phase 2 turns each row into a test.

| # | Evidence | Worst finding alone | With derivation rules | Today | Outcome |
|---|---|---|---|---|---|
| 1 | Secret read and send, same file, within the window | Concern | Derived, Violation by grant | BLOCK | Equal; needs a join rule |
| 2 | Secret read and send, different files | Concern | Join fails, Concern | REVIEW | Equal |
| 3 | Secret read and send, positions unknown | Concern | Join not satisfied, Concern | BLOCK | Differs by design (ADR 0006 §4 rule 2); listed in the diff |
| 4 | Named malicious pattern, unlocated, nothing else | Concern | No rule applies | REVIEW | Equal |
| 5 | The same with an unusual hardcoded domain | Concern | Corroborated, Violation by grant | BLOCK | Equal; needs a corroboration rule |
| 6 | Restricted permission with open `externally_connectable` | Concern | Derived, `declared`, Violation by grant | BLOCK | Equal only by a grant that conflicts with ADR 0005 §2.1 |
| 7 | Two of: sensitive permission, network capability, no privacy policy | Note | Counting rule over independent inputs, Concern | REVIEW | Equal; needs a counting rule |
| 8 | Two rules flag one behavior at one place | One finding per claim | One support | Each rule adds to a factor | Unaffected by overlapping rules |
| 9 | Two providers sharing an upstream | Not applicable | One support, Concern at most | No providers | Holds by construction |
| 10 | Several warning-severity matches, none in a claim | Note | No rule applies | REVIEW when the number falls under 75 | Gap: residual rule or counting rule, decided from phase 3 data |
| 11 | A violation with partial coverage | Violation | Unchanged | BLOCK | Equal |
| 12 | Clean files or good reputation added to a package with a concern | Unchanged | Unchanged | The number rises and can cross 75 | Target is immune to dilution |

Worst-finding aggregation is sufficient with three monotone rule kinds: a
conjunction with a join, corroboration of a weak match by a concrete one, and a
count over independent inputs. No current combination needs negation; the
"and not" conditions in `evaluate_purpose_mismatch` choose the sentence shown,
not whether the result is a review.

## 4. Migration-impact matrix

Classifications: **Retain** (unchanged), **Reuse** (with modifications),
**Redesign**, **Context** (move to contextual information), **Temporary**
(retain for compatibility or rollback, then retire), **Retire** (after
successful migration).

### 4.1 Scoring engine, normalizers, weights, severity and confidence

| Component | Where | Class | Change | Removable when |
|---|---|---|---|---|
| Layer and overall arithmetic | `ScoringEngine.calculate_scores` (`engine.py:210`), `_calculate_layer_score` (`563-621`), `LayerScore.compute` | Temporary | Produces the number through shadow and the rollback window; relabeled a descriptive index at promotion | No reader of numeric fields remains and the rollback window has closed |
| Coverage detection in the engine | `engine.py:413-452` | Reuse | Detection moves to `assess()` as coverage state; caps dropped | Caps go with the arithmetic |
| Governance factors | `_compute_governance_factors` (`engine.py:623`) | Retire | Expressed by gates and rulepacks | With the arithmetic |
| Severity and confidence math | `_saturating_severity` (`normalizers.py:122-138`), every `normalize_*` | Temporary | Displayed evidence kept as observations or context; numbers dropped | With the arithmetic |
| Reputation and maintenance | `normalize_chromestats`, `normalize_webstore_trust`, `normalize_maintenance_health` | Context | Shown as context facts | Numeric form goes with the arithmetic |
| Unavailable marker | `SIGNAL_UNAVAILABLE` (`normalizers.py:119`), `engine.py:599-600` | Reuse | Becomes run outcome `not_attempted` or `skipped` | Phase 2 |
| Domain lists | `ANALYTICS_DOMAINS`, `KNOWN_GOOD_DOMAINS` (used at `core/report_view_model.py:1552`) | Retain | Relocated before `normalizers.py` is deleted | Not removed |
| Weights and presets | `weights.py` | Temporary | Frozen; no new preset | With the arithmetic |
| Factor names | `weights.py`; frontend maps on `FactorScore.name` | Reuse | Display group keys during transition | When the frontend renders findings |
| Confidence | `LayerScore.confidence` (`models.py:175-189`), `overall_confidence` (`engine.py:393-398`), `DecisionPolicy.LOW_CONFIDENCE`, `GateResult.confidence` | Retire | Replaced by basis and coverage | Low-confidence rung at promotion; fields with the arithmetic |
| Risk level from score | `RiskLevel.from_score` (`models.py:55`), used in `api/database.py:70`, `core/report_view_model.py` | Redesign | Derived from verdict and worst level | When `risk_level` is written from the new derivation |
| Explanations | `scoring/explain.py`, `scoring/humanize.py` | Redesign | Built from deciding findings and row | When the report view model reads findings |
| Unused helpers | `get_final_decision` (`gates.py:1257`), `evaluate_hard_gates`, `calculate_extension_score` | Retire | No caller outside `scoring/` at the pinned commit | Phase 2, after one confirming search |

### 4.2 Gates, penalties, caps and thresholds

| Component | Where | Class | Change | Removable when |
|---|---|---|---|---|
| Gate detectors | `HardGates.evaluate_*` in `scoring/gates.py` | Reuse | Phase 2 projects their results unchanged; later ported to registry rules one gate per PR | Each gate once its registry form reproduces it on the frozen bundles |
| Gate result type | `GateResult` (`gates.py:61-91`) | Temporary | Stored in bundles; read by replay (`_INDEPENDENT_GATES`) | Replay reads findings |
| Read and send pairing | `PM_PAIR_WINDOW`, `_pm_connected` (`gates.py:369-393`) | Reuse | Becomes a join yielding `co_located` | With the gate port |
| Gate penalties | `_apply_gate_penalties` (`engine.py:810-894`) | Retire | The gate already reaches the verdict directly | With the arithmetic |
| Numeric gate settings | `GateConfig` numeric fields | Retire | Replaced by registry rows | With the gate port |
| Hardcoded visa branch | `evaluate_tos_violation` (`gates.py:549`) | Retire | ADR 0001 marks it a backstop for the rulepack | Rulepack reproduces it (`tests/scoring/test_protected_service_block.py`) |
| Domain constants | `TRAVEL_DOCS_PROTECTED_DOMAINS`, `VISA_SLOT_ECOSYSTEM_DOMAINS`, `domains_in` | Retain | Relocated to protected-services config | Not removed |
| Coverage caps | `INSUFFICIENT_DATA_SCORE_CAP` (`engine.py:74`), the 80 cap | Retire | Coverage is its own field and row | With the arithmetic |
| Thresholds | `DecisionPolicy.BLOCK_SCORE`, `REVIEW_SCORE` (`decision.py:47-51`) | Temporary | Authoritative until promotion; kept for rollback | Rollback window closed |
| Coverage floor | `allow_floor`, `ALLOW_FLOOR_DECISION_VERSION`, `CODE_INVENTORY_VERSION` | Retain | Independent of the decision model | Not removed |

### 4.3 Rulepacks, resolver and practice models

| Component | Where | Class | Change | Removable when |
|---|---|---|---|---|
| Rulepacks and rules engine | `governance/rulepacks/*.yaml`, `rules_engine.py` | Retain | Registry refers to rule ids. A rule cites the opened sources of its row in `docs/rules/register.yaml` | Not removed |
| Legacy points scorecard | `governance/scorecard.py` | Retire | Not a verdict input; bundle keys read by `frontend/src/utils/reportTypes.ts` | That reference and any API reader are gone |
| Pre-V2 scoring | `api/scoring_legacy.py` | Retire | Serves pre-V2 rows | No served row depends on it, or such rows show "rescan needed" |
| Resolver | `resolve()` (`decision.py:111-233`) | Reuse | Optional `assessments` input and table rows | Not removed |
| Decision record | `FinalDecision`, `Decision`, `ALLOW_SCOPE_NOTE` | Reuse | Three fields added | Not removed |
| Organization policy | `OrgPolicy` | Reuse | Later becomes scoped exceptions | Not removed |
| No-threshold policy | `NoThresholdPolicy` (`shadow.py`) | Retire | Superseded by the table policy | Phase 2 |
| Practice slot | `evaluate_shadow`, `scan_records.shadow`, `summarize_shadow`, `shadow_comparison` | Reuse | Gains `decision_table`; remains the slot for later candidates | Not removed |
| Practice models | `rule_table`, `local_only` | Retire | `rule_table` replaced; `local_only` answered its question | Phase 2 and after phase 3 |

### 4.4 Evidence, storage, replay and history

| Component | Where | Class | Change | Removable when |
|---|---|---|---|---|
| Signal pack | `governance/signal_pack.py` | Reuse | Gains analyzer run records; remains replay input | Not removed |
| Evidence records | `ToolEvidence`, `EvidenceItem`, `EvidenceIndex` | Reuse | Become observations; the path-hash fallback in `EvidenceIndexBuilder._get_file_hash` is not allowed for observations | Not removed |
| Facts, signals, retired evidence | `governance/schemas.py`, `retired_evidence.py` | Retain | | Not removed |
| Stored bundle | `governance_bundle` (`workflow/governance_nodes.py:394`) | Reuse | Additive keys; old rows never rewritten | Not removed |
| Scan history | `scan_artifacts`, `scan_records`, `current_reports` | Retain | `score` and `scoring_version` stay as history | Columns stay |
| Report table | `scan_results.security_score`, `risk_level`, `idx_risk_level` | Temporary | Kept for old rows | Computing code goes with the arithmetic |
| Statistics | `avg_security_score` (`api/database.py:82`) | Redesign | Counts by verdict and level | New statistics shape ships |
| Decision replay | `replay_final_decision`, `_NUMERIC_SCORES`, `recompute_final_decision` | Redesign | Table replay from saved signal pack; numeric path kept for rollback | Rollback window closed |
| Saved-pack rescoring | `_saved_pack`, `score_saved_pack` (`api/commercial_replay.py`) | Reuse | Also returns findings and assessments | Numeric part with the arithmetic |
| Payload refresh | `api/payload_helpers.py` | Reuse | Carries new fields | Not removed |

### 4.5 API, website and browser extension

| Component | Where | Class | Change | Removable when |
|---|---|---|---|---|
| Decision fields | `decision.final_verdict`, `final_authority`, `final_reasons`, `decision_version` | Retain | Three fields added beside them | Not removed |
| Numeric fields | `scoring_v2.overall_score`, the three `*_layer` objects, `security_score`, `risk_level` in results, report, history, recent, statistics and enforcement-bundle responses | Temporary | Documented as a descriptive index, then deprecated with notice; layer shape is an ADR 0002 compatibility contract | No website or extension reader remains and the deprecation period has passed |
| Website report code | `utils/normalizeScanResult.ts`, `signalMapper.js`, `reportTypes.ts`, `scanDecision.ts`, `services/realScanService.js`, `ReportDetailPage.jsx`, `ScanResultsPageV2.jsx`, `SummaryPanel.jsx` and nine smaller readers | Redesign | Verdict and three assessments lead; findings replace factors | Old readers go once the new view is default |
| Website copy | `MethodologyPage.jsx`, `ExtensionRiskScorePage.jsx`, `IsThisChromeExtensionSafePage.jsx`, `ExtensionGovernancePage.jsx`, `seoLongFormContent.js`, `HomePage.jsx`, `AboutUsPage.jsx`, `README.md` | Redesign | Rewritten at promotion, not before | Promotion |
| Extension decision | `packages/extension/src/scan-decision.js` | Reuse | Reads the added fields | Not removed |
| Extension popup | `popup.js:329` (score line), `popup.js:630-633` (sort) | Redesign | Shows worst assessment; sorts by verdict then level | Needs a store release; sets the earliest date the API number can go |
| Command line | `cli/main.py` | Removed | The command-line tool and the MCP server were removed in 7.8 | Removed |

### 4.6 Tests, fixtures and tooling

| Component | Where | Class | Change | Removable when |
|---|---|---|---|---|
| Verdict contract | `tests/fixtures/consumer_verdicts.json`, `test_consumer_verdict_contract.py`, `test_decision_authority.py` | Retain | Pins what must not move | Not removed |
| Golden snapshots | `tests/test_golden_snapshots.py`, `generate_snapshots.py`, `tests/fixtures/*_results.json` | Temporary | Pin the arithmetic while live; a parallel set pins table decisions | With the arithmetic |
| Property tests | `test_scoring_monotonicity.py`, `test_no_double_count.py`, `test_partial_coverage_matrix.py` | Reuse | Rewritten against ADR 0006 §10 | Old versions with the arithmetic |
| Arithmetic tests | `test_scoring_saturation.py`, `test_scoring_confidence.py`, `test_scoring_correctness.py`, `test_missing_signals.py`, `test_scoring_recompute_consistency.py` | Temporary | Guard the number while live | With the arithmetic |
| Gate tests | `tests/test_scoring_gates.py`, `test_purpose_mismatch_calibration.py`, `test_sast_rule_precision.py`, `test_protected_service_block.py` | Reuse | Become the registry parity suite | Not removed |
| Practice-model tests | `tests/scoring/test_shadow_models.py` | Reuse | Cover `decision_table` | Not removed |
| Corpus tooling | `scripts/scoring/compare_scoring_corpus.py`, `extract_signal_pack.py`, `tests/fixtures/scoring_corpus/` | Reuse | Compare policies, not presets | Not removed |
| Evidence bundles | `scripts/scoring/evidence_bundles.py` (phase 1) | Retain | Capture and replay for every later phase | Not removed |
| Frontend tests | 24 files under `frontend/src` reading score fields | Reuse | Follow the report redesign | With old readers |

62 of 114 Python test files mention scores, weights, thresholds, penalties,
severity or confidence.

### 4.7 Dependency chains that gate removal

1. **Promotion** needs the table validated in shadow (phases 1 and 2, and the
   parity record of phase 3) and the new
   fields stored and served (phase 4).
2. **Thresholds, penalties and caps** go only after the rollback window,
   because rollback switches `resolve()` back to them.
3. **Engine arithmetic, normalizer mathematics and weights** go only after every
   reader of the number is gone: the website (17 source files), the extension
   popup (store release), `RiskLevel.from_score` in two modules, the statistics
   query and numeric replay.
4. **Numeric replay** goes when old rows no longer need it: an old row either
   re-derives from its saved signal pack or shows "rescan needed". Both paths
   exist today.

Historical reports keep their stored verdict, number and version throughout and
are never recomputed.

### 4.8 What still depends on the scoring arithmetic

Listed at phase 4 (`1352a89` plus the phase 4 change). Every row must be closed
before phase 7 starts. "Table path" rows are places where the new architecture
itself still passes through the old engine; the rest are readers of the number.
The matrix above says what replaces each one.

| # | Dependency | Where | Kind | Closed in |
|---|---|---|---|---|
| 1 | Gate results are produced inside `calculate_scores`. The gates read only the signal pack and the manifest | `scoring/engine.py` (`self.gates.evaluate_all`) | Table path | Phase 6: closed. Evaluated once by the caller and passed to the engine |
| 2 | Coverage gaps and "no analysis ran" are computed among the score caps, from the signal pack alone | `scoring/engine.py` (coverage caps block) | Table path | Phase 6: closed in `scoring/coverage.py`, except one wording (below) |
| 3 | Stored scans are replayed through the full engine; a replay counts as complete only with valid numbers and the current scoring version. The table's served record rides on that replay | `api/commercial_replay.py` (`_rescore`), `governance/decision_refresh.py` (`_read_evidence`, `_NUMERIC_SCORES`) | Table path | Phase 6: closed. While the table decides, a stored report is decided from its saved evidence by the table alone; the engine only fills the deprecated score fields. Numeric path kept for rollback mode, deleted in phase 7 |
| 4 | The live verdict: thresholds, the low-confidence rung and score caps in `resolve()` | `scoring/decision.py` | Live policy | Switched at phase 5; kept for rollback; deleted in phase 7 |
| 5 | Practice model `local_only` rebuilds layer scores | `scoring/shadow.py` | Practice | Phase 6: closed by #368 |
| 6 | Scan history writes `score` and `scoring_version`. The pointer and the allow floor read neither | `api/scan_history.py` (`decision_fields`, `pointer_mismatches`) | Storage | Stops writing in phase 7; columns stay as history |
| 7 | Response fields: `scoring_v2`, `overall_security_score`, the three layer scores, `risk_and_signals.risk`, `report_view_model.scorecard.score`, `avg_security_score` | `api/payload_helpers.py`, `api/main.py`, `api/database.py` | API | Deprecated by #369 (2026-12-10); removed in phase 7, not before 2026-12-12 (D10). `overall_risk` and `risk_level` stay until the extension release |
| 8 | Risk level derived from a score | `core/report_view_model.py`, `core/layer_details_generator.py`, `core/report_generator.py`, `scoring/humanize.py` | Report | Phase 6 |
| 9 | Report text built from factors and layer scores, including the summary prompt | `scoring/explain.py`, `scoring/humanize.py`, `core/summary_generator.py`, `core/layer_details_generator.py` | Report | Phase 6 |
| 10 | Legacy points scorecard, computed on every scan and stored in the bundle | `governance/scorecard.py`, `workflow/governance_nodes.py` | Legacy | Phase 7 |
| 11 | Pre-V2 scoring | `api/scoring_legacy.py`, imported by `api/main.py` | Legacy | Phase 7 |
| 12 | Website readers of the number (9 source files outside tests) and the extension popup | `frontend/src`, `packages/extension/src/popup.js` | Clients | Phase 6; the popup needs a store release |
| 13 | Tests and snapshots that pin the arithmetic | §4.6 | Tests | With the code they guard |

Rows 1 and 2 are the only places where the table cannot yet run without the
engine object. Both are functions of the signal pack and the manifest, so they
move without changing any input to a decision, and frozen-bundle replay checks
the move.

Phase 6 moved both. The live scan, the stored-scan replay and the replay harness
evaluate the gates once and pass them to the engine, and read coverage from
`scoring/coverage.py`. One sentence still comes from the engine: when static
analysis is missing and the engine also lowered the score to 80, the gap reads
"SAST coverage missing; score capped at 80" instead of "code was not analyzed".
`coverage.worded_gaps` keeps that wording so reports read as before. Retiring it
changes report text only, never a verdict, and needs the owner's approval.

## 5. Roadmap

Two tracks run side by side (owner decision D12):

- **Architecture track**, the critical path: phases 4, 5, 6 and 7. It makes the
  decision table the one authority, moves storage, the API and the clients to
  it, and deletes the scoring arithmetic. It runs on policy version 0, the
  parity policy, as a replaceable component: a policy is a versioned document,
  and a later version replaces it without a code change.
- **Track R, policy research**, in parallel: the answer key, the comparison of
  policy variants, policy version 1, the labeled set and false-positive
  reduction. Nothing in the architecture track waits for it.

What each track needs:

| Needed to replace the architecture | Needed only to change the policy |
|---|---|
| Phase 4: the new fields stored and served | The owner's answer key and policy agreement |
| Track S safety fixes merged or mitigated | Comparison of the policy variants; policy version 1 |
| Production practice results that agree with the live verdict, every difference explained | The labeled set and its holdout, for a policy that relaxes a class of cases |
| A tested rollback build, a `DECISION_VERSION` bump and a rollback window (D6) | Withdrawing declaration-only blocks (D2); the final residual rule (D3) |
| Owner acceptance of ADR 0006 and of policy version 0 as the first production policy, with the written ADR 0003 §6 exception | Moving claims between dimensions (D9); new analyzers |
| Clients and statistics no longer reading the number (D5, D10) | |
| Old rows that re-derive or show "rescan needed" | |
| Gates and coverage computed without the arithmetic (§4.8) | |

Every phase leaves production policy unchanged until phase 5. Evidence
collection, production behavior, scanner safety fixes and reproducibility stay
isolated: an analyzer, inventory or rule change never shares a PR with a policy
change; promotion is one PR; safety fixes ship alone with their own rollback
builds; harness changes and candidate changes are separate commits; gates are
ported one per PR; presentation changes are separate from decision logic.

The table is not a second scoring engine. Findings are projected from outputs
that already exist, the verdict comes from the same `resolve()`, results are
stored in the same practice slot and replayed through the same saved-pack path.

### Track S: mandatory scanner safety fixes (independent)

Scanner safety fixes tracked privately proceed on their own PRs at any time,
each with a diff record and a tested rollback build (ADR 0005 §1.4). Unsafe
coverage claims must be fixed, or the affected scans forced to review, before
phase 5. **A fix that changes findings or coverage invalidates the frozen
bundles**: they are recaptured and phase 3 is rerun before promotion.

### Track R: policy research (independent)

- **Scope:** the owner's answer key; the five-policy comparison
  (`scripts/scoring/policy_comparison.py`); a policy version 1 candidate run in
  shadow; the labeled set of ADR 0003 §6; reduction of reviews on trusted
  extensions; decisions D2, D3 and D9.
- **Depends on:** phases 1 and 2. Tooling, the answer-key template and the
  frozen evidence are kept as built.
- **Enters production** only after phase 5, as a new version of the policy
  document, with the before/after report of ADR 0003 amendment 1 §A2 and a
  `DECISION_VERSION` bump. A version that relaxes a class of cases needs the
  labeled set. A version that turns a current BLOCK or review into ALLOW
  without owner acceptance of that case is out (ADR 0005 §2.3).
- **Never** blocks, and is never blocked by, an architecture phase.

### Phase 0: record the decisions

- **Scope:** ADR 0006 as Proposed; ADR 0005 revision 4; ADR 0003 amendment 1; this plan.
- **Acceptance:** the owner has reviewed the drafts. None is Accepted.
- **Status:** signed off by the owner on 2026-12-08. ADR 0006 stays Proposed
  until promotion.

### Phase 1: frozen evidence bundles and replay harness

- **Scope:** `scripts/scoring/evidence_bundles.py`: public store-listing
  snapshots; capture of each evaluation package through the production workflow
  as a store scan answered from disk, with every other network call refused and
  recorded; a hash manifest per set; deterministic replay through the production
  scoring engine, rules engine, `resolve()` and practice models. An answer-key
  template kept apart from independent labels (ADR 0003 amendment 1).
- **Depends on:** nothing.
- **Acceptance:** replay reproduces the stored live decision, scores, gate
  results, rule results and every stored practice-model result for every
  replayable bundle; two replays are identical; replay makes no network call;
  both sets replay in minutes; the set manifest verifies.
- **Regression risk:** none to production; tooling only.
- **Rollback:** delete the tooling.
- **Stop if:** a bundle fails to reproduce because an input is missing from it.
  Fix what the bundle captures before continuing.
- **Record:** §8. Signed off by the owner on 2026-12-08.

### Phase 2: the decision-table candidate in shadow

- **Scope:** contracts and `project`, `derive`, `assess`; policy document
  version 0 holding §2; the optional `assessments` input and table rows in
  `resolve()`; practice model `decision_table`; the validator and ADR 0006 §10
  property tests; removal of `rule_table` and the three unused helpers.
- **Depends on:** phase 1 accepted and reviewed by the owner.
- **Acceptance:**
  1. Live verdicts identical before and after on golden snapshots, the consumer
     verdict contract and every frozen bundle.
  2. On the frozen bundles the table verdict equals the live verdict wherever the
     live verdict was decided by organization policy, a rulepack block, a gate or
     coverage.
  3. Every other difference is a case decided only by a threshold or the
     low-confidence rung, listed with its driver.
  4. No current BLOCK becomes ALLOW.
  5. Property tests pass.
  6. Every BLOCK and review names a deciding finding or coverage gap.
- **Regression risks:** an accidental change to the live path; a practice-model
  failure affecting a scan (isolation is tested).
- **Rollback:** remove the model from `evaluate_shadow`; stored practice data is
  never read by the API.
- **Stop if:** criterion 2 fails for a reason other than a projector bug. That
  is a design error and work halts for review.
- **Check:** `python scripts/scoring/evidence_bundles.py table <bundle_dir>`.
- **Record:** §8. Implemented 2026-12-08 (#354); approved by the owner on 2026-12-08.

### Phase 3: gate triage and policy comparison (read-only)

Revised 2026-12-08. The part the architecture needs is the parity record:
policy version 0 against the live policy on identical bundles, which phase 2
recorded (155 of 155 the same) and `policy_comparison.py` regenerates. That part
is complete. Everything else below is Track R and gates no architecture phase.

- **Scope:** for each review in the trusted set, its deciding claim, basis and
  whether it rests on a grant. Five policies on identical bundles: current;
  table with residual rule A (error-severity Concern, warning Note); table with
  residual rule B (any match Concern); table without declaration-only grants;
  table with "sensitive common capability" as a Note.
- **Depends on:** phases 1 and 2; a partial answer key.
- **Deliverables:** a diff record in `docs/scoring/` with counts and intervals,
  every flip with its driver, agreement with the answer key, the share of
  decisions resting on grants, and a recommended policy version 1.
- **Acceptance:** every flip has a driver; every threshold-only case is
  accounted for; the report regenerates from bundle and policy hashes.
- **Validation:** accuracy against independent labels is "not measured".
- **Stop if:** a candidate turns a current BLOCK or review into ALLOW without
  owner acceptance of that case; that candidate is out (ADR 0005 §2.3).
- **Check:** `python scripts/scoring/policy_comparison.py <bundle_dir>... --answer-key <key.csv>`.
- **Record:** §8. Tooling built 2026-12-08; the comparison runs in Track R
  after the owner returns the answer key.

The parity policy is not expected to lower the review rate; gates fire on most
trusted reviews. Phase 3 shows which rows produce them.

### Phase 4: store and serve the new fields

- **Scope:** findings, assessments, deciding row and policy version written to
  the bundle and scan history; detail endpoints return them; table replay for
  new rows; website and extension can render them behind a switch that is off.
- **Depends on:** phase 2; owner decision D7.
- **Acceptance:** no production verdict changes; existing clients see no
  difference (consumer verdict contract, API shape tests); pointer and allow
  floor unchanged; findings only on detail endpoints, never list endpoints.
- **Rollback:** stop writing; added keys are ignored by old code.
- **Stop if:** any existing endpoint changes shape for an existing client.
- **Check:** `python scripts/scoring/evidence_bundles.py serve <bundle_dir>`.
- **Record:** §8. Complete: merged 2026-12-08 as #355.

### Phase 5: promotion (separate owner decision)

- **Scope:** one PR: the live call passes `assessments` and the table policy;
  `DECISION_VERSION` bumped; the number relabeled a descriptive index; the
  methodology page changes in the same release.
- **Depends on:** phases 1, 2 and 4 and the phase 3 parity record; Track S
  merged or mitigated; ADR 0006 Accepted; a tested rollback build. It does not
  depend on Track R.
- **Path:** the parity path (D8). Policy version 0 is promoted as it stands. It
  relaxes nothing except individually accepted cases, under a written ADR 0003
  §6 exception signed by the owner. The relaxing path, which needs the labeled
  set, is not used for the first promotion.
- **Gate:** ADR 0005 §2.3; production practice results agree with offline
  results over an owner-set window, read from `scan_records.shadow`
  (`shadow_comparison()`); every production scan where the table would turn a
  review or BLOCK into ALLOW is either covered by an explicit rule first or
  accepted by the owner case by case; compatibility of stored rows and clients
  verified on production data; the owner's explicit approval of the switch and
  of policy version 0, including its provisional grants and the two
  declaration-only blocks (D1, D2), as the first production policy.
- **Acceptance:** production verdict changes match the phase 3 record exactly.
- **Rollback:** switch the policy back; the coverage floor is never lowered.
- **Stop if:** any unexplained flip appears. Roll back first.

### Phase 6: move consumers and port gates

- **Scope:** report leads with verdict and assessments; list responses carry
  the three assessments (never findings) and an extension release shows the
  worst one; statistics and risk level from verdicts and levels; numeric API
  fields deprecated with notice; gates and coverage computed without the
  arithmetic (§4.8).
- **Off the critical path:** porting gates into the registry, one per PR, and
  retiring the hardcoded visa branch when the rulepack reproduces it. A gate
  that stays a finding producer is a legitimate final state, so these never
  hold up phase 7.
- **Depends on:** phase 5 and a closed first production window. The owner
  expedited phase 6 on 2026-12-10 (§8): scoped releases ship while the first
  window runs; phase 7 still waits for it.
- **Acceptance:** no website or extension code reads a numeric score; every
  row of §4.8 marked phase 6 is closed, with frozen-bundle verdicts identical
  before and after; each gate port is identical on the frozen bundles except
  owner-approved, pre-listed differences.
- **Rollback:** revert the PR; API fields still exist.
- **Stop if:** a gate cannot be ported to parity. It stays as a finding
  producer, which is a legitimate final state.

### Phase 7: legacy cleanup

- **Scope, in order:** thresholds, the low-confidence rung, penalties and caps;
  then engine arithmetic, normalizer mathematics, `weights.py`, factor-based
  explanations, numeric replay, arithmetic tests and snapshots; then the legacy
  points scorecard, `api/scoring_legacy.py` and deprecated API fields. ADR 0001
  and 0002 amendments applied.
- **Depends on:** D6 as amended on 2026-12-10 (§8); no reader of the number;
  old rows re-derive or show "rescan needed"; every row of §4.8 closed.
- **Acceptance:** frozen-bundle verdicts identical before and after each PR;
  historical reports open with stored values; consumer verdict contract
  unchanged; a final search finds no import of a removed symbol.
- **Rollback:** Railway Rollback to the last healthy table-led deployment, or
  rebuild its tagged commit (§8, "Rollback drill"); the allow floor prevents
  revival of a withdrawn ALLOW.
- **Stop if:** a deletion changes a verdict on the frozen bundles. Revert it.

## 6. Owner decisions

| # | Decision | Status | Needed by |
|---|---|---|---|
| D1 | Keep current blocks and reviews as provisional grants in the shadow candidate | **Yes**, 2026-12-08, for comparison only; does not establish correctness | Phase 2 |
| D2 | Keep or withdraw the two declaration-only blocks (ADR 0005 §2.1 conflict) | Kept in policy version 0 (2026-12-08); withdrawal is a Track R question. The conflict was accepted explicitly by the owner on 2026-12-09 | Track R |
| D3 | Grading of unclassified code findings (A, B or C) | Policy version 0 keeps A. Before phase 5 the production practice results must show that A turns no reviewed scan into ALLOW; if they do not, the stricter rule is used. Met in the 22-scan batch (2026-12-09). A later change is Track R | Phase 5 check; Track R |
| D4 | May an organization exception accept a violation? | Open; recommended: only by claim and artifact hash | Deferrable |
| D5 | Does any number remain after promotion? | Open; recommended: remove from primary views, delete in cleanup | Phase 6 |
| D6 | Rollback window length | **Amended**, 2026-12-10 (was 2026-12-09: at least 30 days, one extension release cycle and the monitoring window). The rollback target is the last healthy table-led build, not the weighted chain; phase 7 may start before 2027-01-08 under the conditions in §8 "D6 amended" | Phase 7 |
| D7 | Policy document and registry open or commercial | **Open source**, 2026-12-08: the core decision architecture, the default policy document and the claim registry stay open source; commercial services remain separate | Phase 4 |
| D8 | Promotion path | **Parity path**, 2026-12-08. The switch itself still needs the owner's explicit approval, production compatibility verification and a tested rollback build | Phase 5 |
| D9 | Move `PURPOSE_MISMATCH` claims out of Governance | Open; later, as its own registry change | Deferrable |
| D10 | Deprecation period for numeric API fields; outside readers of the enforcement bundle | Decided 2026-12-10 by the owner: 7 days (published 2026-12-10, removal not before 2026-12-17), with Deprecation, Sunset and Link headers. Shortened by the owner on 2026-12-11: removal not before 2026-12-12; the notice and the Sunset header say so. No outside caller is known: production serves no API docs, browsers are limited to an allowlist and there are no API keys. `overall_risk` and `risk_level` stay until the extension release that reads `final_verdict` has reached users. | Phase 6 |
| D11 | Draft ADR 0006 (Proposed), ADR 0005 revision 4 and the ADR 0003 amendment | **Yes**, 2026-12-08 | Done |
| D12 | Architecture first: complete the architecture on policy version 0 and run policy calibration as an independent research track | **Yes**, 2026-12-08. Sequencing only; the architecture is unchanged | Done |

## 7. ADR and documentation changes

| Document | Change | When | Status |
|---|---|---|---|
| ADR 0006 | New, Proposed; §9 and §12 amended for D7, D8 and D12 | Phase 0; 2026-12-08 | Accepted 2026-12-09; in effect from `DECISION_VERSION` 2.3.0 |
| ADR 0005 | Revision 4: basis names replace `inferred_flow`; proximity rule; the §2.1 conflict recorded; the P1 definition moves to ADR 0006 | Phase 0 | Drafted |
| ADR 0003 | Amendment 1: report content, promotion gate, labels apart from expected verdicts | Phase 0 | Drafted |
| ADR 0002 | Withdraw §2 and the PR-4/PR-5 sequence; add the policy document to §3 | Withdrawal on owner approval; §3 at promotion | Done in 7.8: superseded 2026-12-12 |
| ADR 0001 | Pointer to ADR 0006; §2, §4, §5 superseded in part | Promotion | Done: superseded in part, amended 2026-12-12 |
| ADR 0004 | None | | |
| `docs/scoring/2026-12-practice-models.md` | Describe `decision_table`, retire `rule_table` | Phase 2 | Done |
| `docs/scoring/corpus.md` | Point to the answer-key rule in ADR 0003 amendment 1 | Phase 1 | Done |
| `docs/scoring/2026-12-scan-history.md` | Added decision fields | Phase 4 | Done |
| `docs/OPEN_CORE_BOUNDARIES.md` | Record D7 | Before phase 4 | Done |
| Public pages and README (§4.5) | Rewrite descriptions of the weighted score | Promotion | README done in 7.8. Some marketing pages still mention a 0-100 risk score (home page description, glossary, risk-score landing page) |

No public or committed document describes an unfixed scanner weakness.

## 8. Phase records

### Phase 1 (2026-12-08): complete, awaiting owner review

Captured from `819ce13` (src tree `9d4edf8`, ScoringEngine `2.4.19`, decision
`2.2.5`, inventory 6, Semgrep 1.182.1). Bundles, listings, replay reports and
the answer-key template are outside the repository, with the test sets.

| Set | Packages | Bundles | Replayable | Replay matches | Two replays identical | Replay time |
|---|---|---|---|---|---|---|
| cohort96 | 96 | 96 | 96 | 96 | yes | 5.2 s |
| trusted60 | 60 | 60 | 59 | 59 | yes | 3.3 s |

- **Acceptance.** Every replayable bundle reproduces its stored final verdict,
  authority, reasons, the four scores, confidence, coverage reasons, all gate
  results, all rule results and all three stored practice-model results. Two
  replays of each set are identical, within a run and across runs. Replay made
  no network call. Both set manifests verify. Manifest SHA-256: cohort96
  `ca5fb62e…afd1`, trusted60 `0dc10be3…1037`, listings index `efc27419…7dcca`.
- **Not replayable.** One trusted package is refused by the extractor (more
  than 10,000 archive entries), so the workflow stores no decision. The same
  package was refused in earlier runs.
- **Store scans.** Each package whose file name is an extension id ran as a
  store scan (118); the 38 other cohort packages ran as uploads. Capture
  recorded no network attempt other than the two answers served from disk.
- **Listings.** Pages for 104 distinct ids were requested: 97 returned a page,
  89 of them a listed item, and 7 fetches failed. Counted per package (some ids
  are in both sets), 110 store scans had a page, 102 a listed item, and 8 had
  none. Chrome
  Stats data was not captured; it needs an API key and is not a public listing.
- **Listing and package versions differ** for 40 of the 102 listed packages:
  the listing describes a newer release than the package scanned. Listing facts
  are context under ADR 0006, but phase 3 must flag decisions that rest on a
  listing fact for these packages.
- **Effect of listings.** Against the last offline run without listings
  (same commit), one cohort package moved from ALLOW to NEEDS_REVIEW:
  `SENSITIVE_EXFIL` now sees "no privacy policy" from the listing. The trusted
  set did not change. Verdicts: cohort96 15 BLOCK, 70 NEEDS_REVIEW, 11 ALLOW;
  trusted60 0 BLOCK, 57 NEEDS_REVIEW, 2 ALLOW, 1 refused.
- **Practice models.** `local_only` and `rule_table` agree with the live verdict
  on all 155 decided packages. Because `rule_table` has no score thresholds, no
  verdict in either set is decided by a threshold alone. Phase 2 acceptance
  criterion 3 is therefore expected to list no differences on these sets.
- **Stored reports.** `census` on the local development database (69 rows,
  decision version 2.1.0, August) found 57 bundles with every replay input and
  0 that replay: their signal packs predate current fields and fail the strict
  round-trip check. Production has not been counted. Until it is, dependency
  chain 4 (§4.7) should assume old rows show "rescan needed".
- **Answer key.** A blank template with one row per package (package hash, id,
  listing title; no engine output) is with the bundles, for the owner.

Signed off by the owner on 2026-12-08, with phase 0. Still open: the
production census (read access, or the owner runs `census` on an export) and
the answer key; neither blocks phase 2.

### Phase 2 (2026-12-08): implemented, awaiting owner review

Practice model `decision_table` and `resolve()` table mode, checked on the
phase 1 bundles (`819ce13` capture) from `3c807f1`. Policy version
`0+3b9d0bd25b09` (SHA-256 `3b9d0bd2…f531`). Practice mode is `0.2.0`; the live
path, ScoringEngine `2.4.19` and `DECISION_VERSION` `2.2.5` are unchanged.

| Set | Checked | Same verdict as live | Rows used | Blocks and reviews resting only on grants |
|---|---|---|---|---|
| cohort96 | 96 | 96 (15 BLOCK, 70 review, 11 ALLOW) | R3 15, R4 68, R5 2, R6 11 | 28 of 85 |
| trusted60 | 59 | 59 (57 review, 2 ALLOW) | R4 55, R5 2, R6 2 | 3 of 57 |

- **Criteria.**
  1. Live decision unchanged: every replayable bundle still reproduces its
     stored scores, gate and rule results, decision and the `current` and
     `local_only` practice results; golden snapshots and the consumer verdict
     contract pass; the full test suite passes.
  2. Same verdict wherever organization policy, a rulepack, a gate or
     coverage decided: 155 of 155.
  3. Other differences: none on either set. No verdict there was decided by a
     threshold or the low-confidence rung alone.
  4. No BLOCK becomes ALLOW.
  5. ADR 0006 §10 properties: `tests/scoring/test_decision_table.py`, with the
     §3 aggregation cases.
  6. Every BLOCK and review names its deciding finding or coverage gap and
     row; every finding has at least one observation; every derived finding
     has its inputs and the weakest behavioral basis.
- **Rests on grants.** A decision rests only on grants when no deciding finding
  reaches its row without one. Most reviews are decided by several findings at
  once; only 2 trusted reviews have a single deciding claim. The most frequent
  deciding claims on trusted reviews are rulepack review rules
  (`ENTERPRISE_GOV_BASELINE::R6` 52, `CWS_LIMITED_USE::R8` 49,
  `CWS_LIMITED_USE::R4` 48), then `network_send` 44 and
  `sensitive_common_capability` 37. Phase 3 starts here.
- **Designed differences.** Two cases differ from the live verdict by design
  and are tested, not seen on these sets: a read and a send treated as
  connected only because a position was missing (§3 case 3) is a review, not a
  block; and the low-confidence rung has no row. No bundle had an unplaced pair.
- **Reports.** `table-cohort96.json` and `table-trusted60.json` are with the
  bundles.

Deviations from this plan and ADR 0006:

- The gates' reason codes (`GateResult.conditions`) landed in the same PR as
  the candidate, as their own commit, not as a separate PR. They change no
  decision; replay of every bundle confirms it.
- Derived claims are established by the gate condition that checked the join,
  the quality guard or the count (`established_by`). `derive()` records their
  inputs and basis but does not re-evaluate joins; that moves into the
  registry when gates are ported (phase 6).
- "Capability exceeds stated purpose" is one declared finding, not a derived
  one: its inputs are all manifest facts read by one gate.
- Observations name the package hash as their subject and `path:line` as their
  locator. Per-file content hashes are not recorded by the scanner today, and
  recording them is a collection change.
- No analyzer run records yet. Each source's method is fixed in the policy, and
  coverage comes from the engine's coverage reasons. Run records come with
  report-only trials (ADR 0005 step 6). A read manifest is a precondition of
  the pipeline and is not checked again.
- Removed: `rule_table`, `NoThresholdPolicy`, `HardGates.get_final_decision`,
  `evaluate_hard_gates`, `calculate_extension_score`. ADR 0001 §4 still
  mentions `get_final_decision`; it is amended at promotion (§7).

Remaining before phase 3: owner review of this record. Phase 3 also needs a
partial answer key.

Phase 2 was reviewed and approved by the owner on 2026-12-08.

### Phase 3: gate triage and policy comparison

Tooling only. On 2026-12-08 the owner moved policy calibration to Track R
(D12): the comparison, the answer key and policy version 1 no longer gate the
architecture. The tool, the answer-key template and the frozen evidence are
kept unchanged for that track. No comparison result is recorded here until the
owner has returned the answer key.

- **Tool.** `scripts/scoring/policy_comparison.py` decides every frozen bundle
  under the five policies of §5 and writes one report. The four table policies
  are the default policy document and three copies of it, each with one named
  change, each valid under the policy validator and recorded with its own
  version and hash. The default policy document is not changed.
- **Report content.** Verdict counts and changes against the live verdict with
  95% intervals; every change with the regraded claim that decided it, its
  basis, and the deciding row before and after; every live verdict decided by a
  threshold or the low-confidence rung; the share of decisions resting on
  grants; for the baseline, which claims decide reviews and blocks alone and
  jointly, by source (gate, rulepack, unclassified finding) and with coverage
  reviews counted apart; decisions that rest on a store-listing fact where the
  listing describes another version; policy agreement with the owner key.
  Accuracy against independent labels is reported as "not measured".
- **Stop rule.** A policy that turns a current BLOCK or review into ALLOW for a
  package the owner key does not mark ALLOW is reported as out.
- **Inputs recorded.** Set manifest hashes, policy hashes, the answer-key hash
  and the source tree. The report carries a hash of its own content and is
  identical for identical inputs.
- **Evidence.** Both set manifests verify and every bundle replays to its
  stored decision on the phase 2 code. No analyzer, collection or rulepack code
  has changed since capture, so no rescan was made.
- **Answer key.** The template lists packages in a fixed random order, so a key
  filled from the top is a random sample of each set. The owner fills it before
  seeing any comparison result (ADR 0003 amendment 1 §A1).

Owner decision D7 was given with the phase 3 instruction and is recorded in §6
and in `docs/OPEN_CORE_BOUNDARIES.md`.

### Phase 4 (2026-12-08): complete (#355)

The decision table's record is stored with every scan and served on detail
reads. No decision changes: ScoringEngine stays `2.4.19`, `DECISION_VERSION`
stays `2.2.5`, policy version `0+3b9d0bd25b09`. Merged to `master` as one
squash commit, `feat(scoring): store and serve the decision table record
(#355)`, which also carries the phase 3 tooling. Phase 5 starts from that
commit; [`phase-5-handoff.md`](phase-5-handoff.md) is the short version of
what follows.

- **Stored.** `governance_bundle.decision_table`: `authoritative` (false until
  promotion), the table's verdict, deciding row, policy version, the three
  assessments and the findings with their basis, level, grant flag and up to
  three locations. The bundle is part of the stored scan and of
  `scan_records.result`, so history keeps it with no schema change.
- **Served.** `GET /api/scan/results/{id}` and
  `GET /api/scan/enforcement_bundle/{id}` return it as a top-level
  `decision_table` key. It is never copied from storage: each detail read
  re-derives it from the saved signal pack, the saved rule inputs and the
  current policy document, on the same replay that produces the served verdict.
  A scan that does not replay completely serves no record. The served bundle
  itself is unchanged.
- **Lists.** `POST /api/scan/batch-results`, `GET /api/recent` and the history
  endpoints never compute or return it, and a list read drops a record left in
  the memory cache by an earlier detail read.
- **Website.** `DecisionTablePreview` shows the three assessments and the
  findings behind them, labeled as a preview while the record is not
  authoritative. It renders only when `VITE_DECISION_TABLE_VIEW=true`; the
  default is off.
- **Acceptance.**

  | Criterion | Result |
  |---|---|
  | No production verdict changes | Replay of both frozen sets matches the stored decision, scores, gates and rules: 96 of 96 and 59 of 59. Golden snapshots and the consumer verdict contract pass unchanged |
  | Existing clients see no difference | `serve` check on both sets (155 bundles): the served verdict equals the stored one; a detail response differs from a list row only by the added key; the served bundle is identical. Every existing API test passes unchanged |
  | Pointer and allow floor unchanged | `api/scan_history.py` is not modified; its tests pass |
  | Findings only on detail endpoints | `serve` check: no list row carries the record (155 of 155). Endpoint tests cover batch, recent, and a list read after a cached detail read |
  | The served record is the table's decision | Equals the practice model's record for the same evidence on 155 of 155 bundles. The check plants a stale stored copy in every bundle; it is never served |

- **Tests.** Python: 1,774 pass, 1 skipped. Website: 408 pass, 2 skipped. All
  CI checks pass on the merged head.
- **Cost.** A detail read takes a few milliseconds longer than a list read
  (about 15 ms to about 20 ms per stored scan on the frozen sets, one process,
  not a benchmark). A list read is unchanged.
- **Final review.** One gap closed before merge: a payload with no saved
  analysis kept a `decision_table` key if it arrived with one. Every refresh
  that is not a complete detail replay now removes the key, and a test pins it.
  No other defect was found in the changed paths.
- **Reports.** `serve-cohort96.json` and `serve-trusted60.json` are with the
  bundles.

Deviations from this plan:

- The record is one object beside the bundle in responses, not three fields
  beside `final_verdict`. While the table is not the verdict, a deciding row
  next to a verdict it did not decide would mislead. The three fields join the
  decision at phase 5.
- No extension change. The popup reads the batch endpoint, and by this phase's
  rule a list carries no record. Assessments on list responses and the popup
  change are one piece of work with the extension's store release (phase 6).
- No new history columns. The record is inside the stored result; columns for
  deciding row and policy version would need a database migration and are not
  needed to read it back.
- The served record depends on the numeric replay being complete (§4.8 row 3).
  That is a property of today's replay, removed when replay moves to table mode
  at phase 5.

#### Open issues after phase 4

None blocks phase 4. Each names the phase that must close it.

| # | Issue | Kind | Close by |
|---|---|---|---|
| 1 | Scanner safety fixes tracked privately (Track S) are open. Nothing in #355 fixes or changes them | Safety | Before phase 5, on their own PRs. A fix that changes findings or coverage means recapturing the frozen bundles |
| 2 | A detail read runs the saved rules twice: once for the served verdict, once for the table record | Efficiency | Phase 5, when replay moves to table mode |
| 3 | Scans stored before #355 have no stored record, and a scan that does not replay completely serves none | Compatibility | Phase 5 decides: re-derive or show "rescan needed" |
| 4 | Two designed differences from the live verdict (§8, phase 2) appeared on no frozen bundle: an unplaced read/send pair is a review, not a block, and the low-confidence rung has no row. Production data has not been checked for either | Promotion risk | Phase 5 production check |
| 5 | `shadow_comparison()` exists only for the SQLite history store. Whether production records practice results (the `record_scan` procedure and `scan_records` rows with practice version `0.2.0`) is not verified | Promotion evidence | First step of phase 5 |
| 6 | `derive()` records the inputs of a derived claim but does not re-evaluate the join; the gate condition does | Architecture | Phase 6 gate ports; not needed for phases 5 or 7 |
| 7 | Observations carry no per-file content hash, and there are no analyzer run records | Evidence | With report-only trials (ADR 0005 step 6); a collection change, never in a policy PR |
| 8 | ADR 0001 §4 names the removed `get_final_decision` | Documentation | Phase 5 (§7) |
| 9 | `policy_comparison.py` lists ALLOWs that passed the score threshold under `threshold_only`; the label reads as if they were reviews | Tool label | Track R |
| 10 | The extension popup shows nothing from the table | Client | Phase 6, with a store release |

#### What phases 5 to 7 still need

**Phase 5 (promotion).** Not started. Needs the owner's explicit approval.

1. Track S merged or mitigated (issue 1).
2. Production practice results exist and agree with the live verdict over an
   owner-set window, every difference explained (issues 4 and 5; D3). This
   needs read access to production scan history or an export.
3. Stored rows and clients verified on production data
   (`evidence_bundles.py census <export>`; issue 3).
4. Owner acceptance: ADR 0006 Accepted; policy version 0, its provisional
   grants and the two declaration-only blocks as the first production policy;
   the written ADR 0003 §6 exception (D1, D2, D8).
5. The promotion PR itself: the live call passes `assessments` and the table
   policy; replay re-derives in table mode (§4.8 rows 3 and 4) and the record
   becomes `authoritative`; the three fields join the decision; a
   `DECISION_VERSION` bump; the number relabeled a descriptive index; the
   methodology page and ADR 0001 pointers in the same release.
6. A tested rollback build, and the rollback window length (D6).

**Phase 6 (consumers and gates).** Needs phase 5 and a closed first production
window. §4.8 rows 1, 2, 5, 7, 8, 9 and 12; decisions D5 and D10; assessments on
list responses with the extension release (issue 10). Gate ports are off the
critical path (issue 6).

**Phase 7 (cleanup).** Needs the rollback window closed (D6), no reader of the
number, and every §4.8 row closed: rows 4, 6, 10, 11 and 13 close here. ADR
0001 and 0002 amendments are applied (ADR 0002 is not yet authorized, §7).

### Rulepack change (2026-12-09): ChromeStats rule made advisory

`ENTERPRISE_GOV_BASELINE::R11` asked for review on a high or critical
ChromeStats rating. A third-party reputation rating may not decide the table's
verdict (ADR 0006 §8), and the context-blind test
(`tests/scoring/test_context_blind.py`) failed on it. The rule is now advisory:
it stays on the report as a note and no longer decides a verdict on either
path. It was added as a review rule in #244; this reverses that by owner
decision.

- **Decision version:** `2.2.7`. Reports decided under 2.2.6 stay counted.
- **Validated with:** commit `b28b353` (on `c3a2a35`), ScoringEngine `2.4.20`,
  code inventory 7, practice mode `0.2.0`, policy version `0+3b9d0bd25b09`
  (unchanged; the policy document does not include the rulepacks).
- **Rulepack revision:** `ENTERPRISE_GOV_BASELINE.yaml` sha256
  `5c5f4258fb2ee26d20bdc73ad1582164578944bbe1c65b4c7b27ccb523933e76`
  (git blob `084428d`; was `7bf01f8f…`, blob `a137629`).
  `CWS_LIMITED_USE.yaml` `ab834c58…` and
  `PROTECTED_SERVICE_AUTOMATION.yaml` `32438129…` unchanged. Bundled Semgrep
  rules `f15feb55…`, Semgrep 1.182.1.
- **Replay of `frozen/1c6dc94` on `b28b353`:** on all 155 replayable bundles
  the only difference is R11's `advisory` flag (false to true). No verdict,
  score, rule verdict or practice result changes.
- **New capture `frozen/b28b353`** (offline, 96 + 60 packages): `verify`
  passes; `replay`, `table` and `serve` 96 of 96 and 59 of 59, one trusted
  package not replayable. Same verdict as `1c6dc94` on every package. Where
  the fresh capture's findings differ from `1c6dc94`, the difference comes
  from the scan run, not this change.
- **Production:** none of the 115 scans since 2026-12-08 has R11 asking for
  review. 32 older stored reports do; all were decided under 2.1.x, before
  code inventories, and cannot be re-decided from saved evidence, so they
  stay in review on every build until rescanned.

### Phase 5 (2026-12-09): switch evidence decided, preparation local

Code inventory 7 is merged and live (#360, `c3a2a35`, deployed 2026-12-09
04:06 UTC): ScoringEngine `2.4.20`, `DECISION_VERSION` `2.2.6`, inventory 7
required for ALLOW. Every stored ALLOW was measured by inventory 6 and is
served as NEEDS_REVIEW ("Rescan needed") until it is rescanned.

#### Decisions (owner, 2026-12-09)

1. **No benchmarking of the numeric score.** The table takes no number
   (ADR 0006 §1, §10) and policy calibration is Track R (D12), which blocks
   nothing. Earlier live verdicts are a comparison baseline, not ground truth:
   the weighted score has had calculation errors, and a verdict both paths
   agree on is not shown correct by their agreement.
2. **Switch evidence.** One inventory 7 verification scan (post-deploy check
   1), then a targeted batch of 22 rescans: the 9 current ALLOW reports, the 3
   BLOCKs, and 10 reviews (the 3 that rest on a single concern, plus a seeded
   sample across coverage states). Every package that comes back ALLOW also
   gets a check that uses none of the scanner's inputs: every packaged file
   parsed by a JavaScript engine and compared with the code inventory and the
   analyzed list; network calls, `eval` and remote loads extracted by a
   separate parser; what the package sends where, read against its listing
   and permissions.
3. **Why not a full refresh of the 114 production scans.** Inventory 7 changes
   coverage, which both decisions read, so it cannot by itself make them
   disagree: the 114 saved reports replay on `c3a2a35` with no difference
   from the earlier run. ALLOW is the costly error, and both paths share their
   code and coverage inputs, so their agreement cannot detect a wrong ALLOW;
   the independent check can. Every review among the 114 rests on a concern
   (row R4, 101) or a coverage gap (R5, 2); none rests on an unclassified code
   finding alone (D3), so none becomes ALLOW unless its evidence changes. That
   case (a package whose code or findings change on a fresh scan) is the risk
   the smaller batch leaves; it is covered by listing every new ALLOW daily
   during the window and giving it the same independent check.

#### Read-only production checks (2026-12-09)

- **First inventory 7 scan:** none recorded yet; the allow floor is still
  (2.2.0, 6) and rises to (2.2.0, 7) with the first scan the new build records.
- **Practice results** (`scripts/sql/2026-12-phase-5-check.sql`, check 2, from
  2026-12-08): 118 completed scans, 115 with a practice result (the other 3
  predate the column), policy version `0+3b9d0bd25b09` on all. 114 agree; 1
  differs: the BLOCK for artifact `47c4a368dadf`, decided by the security
  score alone, which the table reviews (R4). Rows used: R3 2, R4 102, R5 2,
  R6 9. Stored records match the practice results on all 115.
- **Designed differences (issue 4):** no live decision by the low-confidence
  rung and no BLOCK from an unplaced read and send among the 115.
- **Stored-report census** (check 3): 1,773 reports. 1,601 hold every input a
  re-decision reads; 172 hold no bundle or manifest and show "Rescan needed".
  116 carry a stored table record. 130 were decided under `DECISION_VERSION`
  2.2.5; 1,471 under earlier versions.

#### Builds (local, not pushed)

| Build | Branch | `TABLE_DECIDES` | `DECISION_VERSION` |
|---|---|---|---|
| Promotion | `phase5-promotion-054` | `True` | `2.3.0` |
| Rollback | `phase5-rollback-054`, tag `phase5-rollback-build` | `False` | `2.3.1` |

Both sit on `054a5df` (#361, R11 advisory) and keep 2.2.5, 2.2.6 and 2.2.7
reports counted. On both: pytest 2,028 passed, 1 skipped; vitest 414 passed,
2 skipped; lint 0 errors; frozen evidence `frozen/b28b353`: `verify` passes,
`replay`, `table` and `serve` 96 of 96 and 59 of 59. The 114 production
reports serve the table verdicts on the promotion build and the live verdicts
on the rollback build, except the 8 stored ALLOWs, which both serve as
NEEDS_REVIEW until rescanned.

#### Context-blind test (ADR 0006 §8)

`tests/scoring/test_context_blind.py` runs a scan through the governance node
and changes one context input at a time. The score, the store statistics
(installs, rating, rating count, update date) and the ChromeStats rating leave
the table's verdict, deciding row and concerns unchanged; a ChromeStats rating
shows only as a note. It passed once rulepack rule
`ENTERPRISE_GOV_BASELINE::R11` was made advisory (#361, recorded above).

#### What phase 5 still needs

1. Check 1 on the first inventory 7 scan: passed on a scan at 04:41 UTC on
   2026-12-09 (inventory 7 in the record and the signal pack, allow floor
   (2.2.0, 7), both verdicts saved).
2. The 22-scan batch (owner approval), with the independent check of every
   ALLOW and paired reruns for any verdict change.
3. Practice results equal offline replay on those scans.
4. R11: made advisory (#361). The other shared-input findings tracked in the
   private notes: each fixed in its own PR with a verdict comparison, or
   accepted in writing.
5. Owner acceptances: ADR 0006 Accepted; policy version 0 with its provisional
   grants and the two declaration-only blocks; the ADR 0003 §6 exception; the
   rollback window (D6); the agreement window.
6. The promotion PR from `phase5-promotion-054`, with the relabel step and the
   methodology page. Merging it is the production switch.

#### Owner sign-offs (2026-12-09 08:30 UTC)

Signed in writing by the owner. Items 1 to 5 of "What phase 5 still needs" are
met; item 6 waits for the owner's separate merge approval after CI.

- **ADR 0006** is Accepted. It takes effect with `DECISION_VERSION` 2.3.0.
- **Policy version 0** (`0+3b9d0bd25b09`) is the first production policy, with
  its provisional grants (D1) and the two declaration-only blocks (D2).
- **ADR 0003 §6 exception.** The parity policy relaxes nothing except four cases
  accepted one by one, by artifact hash: `04b709e6665b` and `587e7723e32f`
  (ALLOW), `47c4a368dadf` (weighted chain BLOCK, table NEEDS_REVIEW; both
  NEEDS_REVIEW on its rescan) and `6d916f9fa76d` (NEEDS_REVIEW). On the rescan
  of each, the weighted chain and the table gave the same verdict, so the
  promotion itself changes none of them.
- **Privately tracked items.** The remaining shared-input findings are accepted
  for policy version 0, and the remaining Track S items are deferred. None of
  them can turn a scan into ALLOW.
- **Monitoring (agreement) window:** 14 days from the deploy. At the end the
  owner reviews the scan volume and extends the window if the evidence is too
  thin. During it every new ALLOW gets the independent check, and production
  verdicts are compared with offline replay; any unexplained verdict change
  triggers a rollback first.
- **Rollback window (D6):** at least 30 days, at least one extension release
  cycle, and until the monitoring window ends, whichever is latest. Rollback
  build: branch `phase5-rollback-054`, tag `phase5-rollback-build`. The allow
  floor is never lowered.
- **Website copy:** the promotion ships before the wider website rewrite. The
  methodology page and the links to it change in this release; the other pages
  listed for rewrite follow in their own change.

#### Deployed (2026-12-09)

PR #362 merged at 08:35:46 UTC as `6f67f38` (squash of `92b4b00`). Railway
deployment `8403972120` succeeded at 08:38:56 UTC: `DECISION_VERSION` 2.3.0,
`TABLE_DECIDES` on, policy `0+3b9d0bd25b09`, allow floor (2.2.0, 7). Item 6 of
"What phase 5 still needs" is done. The 22 batch reports are served with the
table verdict, 22 of 22. Ten fresh rescans under 2.3.0 (owner-approved) gave
the same artifacts, verdicts and rows as the batch, with the weighted result
saved and equal to the table verdict on all ten.

- **Monitoring window:** 14 days, checkpoint 2026-12-23 08:39 UTC, read-only,
  extendable by the owner.
- **Rollback window (D6):** not before 2027-01-08 08:39 UTC, and not before one
  extension release cycle and the end of the monitoring window.

### Phase 6 (2026-12-10): expedited releases

#### Decision (owner, 2026-12-10)

Phase 6 is expedited. Its pieces ship as scoped early releases while the
monitoring window continues to 2026-12-23. Each release is one change, checked
locally (tests, frozen evidence in both modes) before the owner approves the
merge, and verified on the deployed build after it. Phase 7 waits for D6 as
amended on 2026-12-10 (below) and every row of §4.8.

#### Releases

| PR | Commit | Deployed (UTC) | Change |
|---|---|---|---|
| #363 | `0a0928a` | 2026-12-10 00:59:15, GitHub deployment `8427640609` | Gates evaluated once outside the engine; coverage from `scoring/coverage.py` |
| #364 | `29001b8` | 2026-12-10 01:07:08, GitHub deployment `8427777672` | The list verdict badge reads the verdict only |
| #365 | `5aeca81` | 2026-12-10 01:30:56, GitHub deployment `8428182853` | The report leads with the verdict and the assessments; header badge and headline read the same public decision |
| #367 | `e943815` | 2026-12-10 02:40, GitHub deployment `8429365180` | Plan record of phase 5 and these releases (documentation) |
| #366 | `8b8965e` | 2026-12-10 02:43:15, GitHub deployment `8429368810`, Railway `bc9cbeca` | `verdict_counts` on statistics; `assessments` on list and batch rows |
| #369 | `c568650` | 2026-12-10 03:34, GitHub deployment `8430202714`, Railway `676a54eb` | Score field notice published; Deprecation, Sunset and Link headers (D10) |
| #368 | `a3a6d24` | 2026-12-10 03:38, Railway `3bb55e7f` | `local_only` practice model retired (§4.8 row 5) |
| #370 | `b423fa5` | 2026-12-10 03:42, Railway `79cc6968` | Plan record of these releases, D6 amended and the rollback drill (documentation) |
| #371 | `364863c` | 2026-12-10 04:13:23, GitHub deployment `8430796989`; restored 04:26:36 as Railway `42e66501` (see "Production incident") | Stored reports decided by the table without the numeric replay (§4.8 row 3) |
| #372 | `b43e0ee` | 2026-12-10 06:11:45, GitHub deployment `8432717803` | A search reads full reports only for its top results; the scan page skips refreshes while hidden. Responses unchanged |
| #373 | `8fbab5a` | 2026-12-10 06:38:10, GitHub deployment `8433170206` | The PDF shows the verdict and the three assessments instead of the score (§4.8 row 8, part) |
| #374 | `76da7be` | 2026-12-10 07:13:15, GitHub deployment `8433781302` | PDF coverage lines from the code coverage view and the assessments; an organization's own decision shows no assessments (§4.8 row 8) |
| #375 | `e6a0e99` | 2026-12-10 07:13:42, GitHub deployment `8433785929` | The recent scans list returns at most 60 rows; larger requests are clamped |
| #376 | `707ce00` | 2026-12-10 08:27:47, GitHub deployment `8435166196` | The history pages return at most 100 rows; larger requests are clamped |
| #377 | `1fd1f41` | 2026-12-10 08:17:15, GitHub deployment `8434946634` | The executive summary is written after the verdict, from the verdict, reasons, assessments and findings (§4.8 row 9, part) |
| #378 | `763b08c` | 2026-12-10 18:14:26, GitHub deployment `8449809161` | The report's section texts are worded from each section's assessment and findings, not layer scores (§4.8 row 9) |
| #379 | `9ead17c` | 2026-12-10 18:33:31, GitHub deployment `8450289674` | Website lists, Risk sort, section popup and page titles follow the verdict and assessments (§4.8 row 12, website) |
| #381 | `1102e37` | 2026-12-10 18:55:38, GitHub deployment `8450858676`; replaced by #380's deployment at 18:57:21 | Extension 1.2.0 source reads only the verdict and assessments (§4.8 row 12, popup). Not yet in the Chrome Web Store |
| #380 | `4177174` | 2026-12-10 18:57:21, GitHub deployment `8450867929` | Home page sample cards link to live reports instead of fixed scores and risk labels (content) |

On each: CI passed, and frozen evidence `frozen/b28b353` `verify` passes and
`replay`, `table` and `serve` are 96 of 96 and 59 of 59 in table and rollback
modes. After #374 and #375 the 80 checked production verdicts were unchanged.

#### §4.8 status

- **Rows 1 and 2:** closed by #363. One coverage sentence still uses the
  engine's wording (§4.8, below the table).
- **Row 3:** closed by #371. Reports saved before 2026-12-07 in an older
  evidence format cannot be decided by the table; since #383 they are served
  with their baseline verdict and "Rescan needed" (phase 7 runbook, below).
- **Row 5:** closed by #368.
- **Row 7:** deprecated by #369; removal not before 2026-12-12 (D10 as shortened), in phase 7.
- **Row 8:** closed by #373 (verdict and assessments) and #374 (coverage lines
  without score wording).
- **Row 9, executive summary:** closed by #377. The summary step
  runs after the verdict and is written from the verdict, its reasons and the
  table's assessments and findings; the model is never given the score. The
  deprecated score fields in the summary stay filled until phase 7, now from the
  verdict step's own scoring, so they match the report's other score fields.
- **Row 9, layer details:** closed by #378. Each section's text
  (security, privacy, governance) is worded from that section's assessment and
  its findings, by the model or deterministically; the model is given no score
  and is not called without the table's assessments. Since #384 (step 7.3)
  sections without assessments no longer use layer scores: an older report's
  section reads "Assessment unavailable. Rescan needed." and keeps its saved
  gate findings, and an organization's own decision states the request facts
  only. `explain` now feeds only the engine and its deprecated fields.
- **Row 12, website:** closed by #379 (step 4, D5). The scan list
  and history chips show each dimension's assessment, and the Risk column
  sorts by verdict. The section popup shows the assessment, and the results
  page title carries no score. `/reports/:id` redirects to the results page.
  A row without assessments shows "Unavailable"; nothing is filled in from
  layer scores. Still reading a number until phase 7: the risk index in the
  report's technical details (labelled as an index) and the unrouted old
  report page's files. Marketing pages with fixed sample numbers (home page,
  methodology) are content, outside this row.
- **Row 12, popup:** closed in source by #381 (step 7, extension 1.2.0). The pill is the public verdict (Allowed, Review, Blocked) and
  "Unrated" without one; nothing falls back to a score or risk level. The three
  marks are the served assessments, "Unavailable" without them. Sort, filters
  and the toolbar badge follow the verdict. The extension stores only the
  decision projection, under a new storage revision, so no earlier record with
  a score is reused. A cached Allowed is shown only after the service confirms
  it. Users keep store version 1.0.1 until 1.2.0 is published, so
  `overall_risk` and `risk_level` stay in the API until that release is live
  (step 7.7).

The deployment numbers in the earlier table and in "Deployed (2026-12-09)"
(`8403972120`) are GitHub deployment records, not Railway deployment ids.
Railway ids are UUIDs and are given where known.

#### Production incident (2026-12-10)

From 04:14 UTC a hosting account interruption stopped every service in the
project, staging included; the #371 deployment had passed its health check at
04:13 and was serving again at 04:26 (GitHub deployment `8430796989`). The
database then answered reads too slowly for the site until it was moved to a
larger compute size (same price); a restart alone did not help.
No data changed and no verdict changed: the 80 checked verdicts were identical
before and after.

#### Checks after each release (2026-12-10)

- **#369:** the listed endpoints send `Deprecation: @1796860800`,
  `Sunset: Thu, 17 Dec 2026 00:00:00 GMT` and the `Link` to the notice;
  `/health` does not. 60 list rows and 20 reports: verdicts and deciding rows
  identical before and after; `verdict_counts` unchanged.
- **#368:** the same 80 verdicts and deciding rows identical; `verdict_counts`
  unchanged; no errors in the production log after the deploy. Practice results
  appear only on new scans, so the `0.4.0` output is checked on the next scan.

#### Store extension against responses without score fields

The store build of the extension is 1.0.1 (updated 2026-03-25), which is not in
this repository. Its labels were run on production responses: they come from the
score first and otherwise from `overall_risk`. On 60 list rows and 20 reports the
labels matched the verdict on 48/60 and 10/20 as served, 58/60 and 19/20 with
the score fields removed, and on none with `overall_risk` and `risk_level` also
removed. Removing the score fields is therefore safe for the installed extension;
the two risk fields stay until a release that reads `final_verdict` reaches users.

#### D6 amended (owner, 2026-12-10)

The weighted chain is no longer a rollback target: the owner judges its scores
incorrect, so returning to it would not restore a known-good verdict. The
rollback target is the last healthy table-led build. Phase 7 cleanup may start
before 2027-01-08 when:

1. Before each phase 7 PR merges, the production build it replaces is tagged
   `table-led-<short sha>` and its Railway deployment is recorded.
2. That build can be restored by Railway Rollback while its image is retained
   (Pro plan: 120 hours), otherwise by rebuilding the same commit.
3. Each phase 7 PR leaves verdicts identical on the frozen bundles (table mode)
   and on a read-only replay of current production reports.
4. Stored reports no longer depend on the numeric replay (§4.8 row 3) before
   numeric replay is deleted.
5. Score fields leave the API only after the notice period (D10) and after the
   installed extension is confirmed not to depend on them (above).
6. Monitoring continues daily through 2026-12-23. Any unexplained verdict change
   rolls back to the last table-led build first.
7. The allow floor is never lowered.

The `phase5-rollback-build` tag (weighted chain, 2.3.1) is retired as a target.

#### Rollback drill (2026-12-10, staging)

Staging has no database settings, so it shares nothing with production, which
stayed on its deployment throughout.

| Time (UTC) | Action | Staging deployment | Result |
|---|---|---|---|
| 03:15 | deploy `5aeca81` (#365) | `a7448744` | statistics without `verdict_counts` |
| 03:17 | deploy `8b8965e` (#366) | `30d24bdc` | `verdict_counts` present |
| 03:21 | rebuild `5aeca81` with `railway up` | `42d27b0a` | old build served 71 s after the command |
| 03:27 | dashboard Rollback to `30d24bdc` | `9bd018cf` | #366 served 14 s after confirming, no build |

Procedure: Railway dashboard, production, service, Deployments, the last healthy
table-led deployment, Rollback (restores its image and its variables; check any
variable changed since). Past image retention:
`railway up <git archive of the commit> --path-as-root --environment production --service ExtensionShield`.
`railway redeploy` takes no environment and redeploys the linked one; do not
use it for this. Verify with `/health`, `/api/statistics` and recent verdicts.

#### What still reads the score

| §4.8 row | Reader | Next step |
|---|---|---|
| 3 | Closed: stored reports are decided by the table without the numeric replay. Reports saved before 2026-12-07 in an older evidence format (366 of the latest 500) are served with their baseline verdict and "Rescan needed" since #383; `_NUMERIC_SCORES` is gone (rest of 7.1). `_rescore` still fills the deprecated score fields of a replayed report | `_rescore` removed in 7.6; rescans held for the owner |
| 4 | Closed by the rest of 7.1: `resolve()` has table mode and baseline mode only, and reads no score, threshold or confidence. The weighted-score chain lives privately in `scoring/engine.py` and fills only the engine's deprecated `decision`, `reasons` and `decision_authority` fields; the frozen-bundle tooling uses it to replay bundles captured while it decided. The practice record no longer has a `weighted_score` model (practice version 0.5.0). The served fallback for a report the table cannot replay never carried saved scores (`_independent_bundle` keeps no scoring block), so it was already decided in baseline mode | Removed with the engine in 7.6 |
| 6 | Closed by 7.4: scan history leaves `score` and `scoring_version` empty; the columns keep older rows as history, and `pointer_mismatches` compares verdicts only | — |
| 7 | API score fields, deprecated | Phase 7, not before 2026-12-12 |
| 8, 9 | Closed: PDF (#373, #374), executive summary (#377), section texts (#378), and report text without assessments (#384, step 7.3). `humanize` keeps only plain-English permission names; `explain` feeds only the engine's deprecated fields | `explain` removed in 7.6 |
| 10, 11 | Closed by 7.5: the points scorecard and pre-V2 scoring are removed. `total_findings` and `total_risk_score` are finding counts and stay, computed by `api/finding_counts.py`. The scorecard's `governance_bundle` keys are listed in the API notice | — |
| 12 | Website closed by #379. Extension 1.2.0 reads only the verdict and assessments; the store still serves 1.0.1, which reads the score first | Publish 1.2.0 to the Chrome Web Store (owner) |

#### Deferred: Chrome Web Store release of extension 1.2.0 (owner)

The owner will publish 1.2.0 after the phase 7 work is finished. Until then
users run the store version (1.0.1), which reads the score first (§4.8 row 12).

1. Build the package from master: export `packages/extension/src` (`git archive
   origin/master:packages/extension/src`), remove the `key` field from the
   exported `manifest.json` (the store rejects it; the repository copy keeps it
   for local loading), and zip the folder. The manifest is version 1.2.0 with
   the description "…and a clear verdict".
2. Chrome Web Store Developer Dashboard: the extension, Package, upload the zip;
   paste the new description into the store listing; submit for review.
3. When the store serves 1.2.0, `overall_risk` and `risk_level` can leave the
   API (D10).

#### Phase 7 runbook (owner, 2026-12-10)

The owner starts phase 7 on 2026-12-10 under D6 as amended. One change per PR,
in this order. Before each merge: tag the production build it replaces
`table-led-<short sha>` and record its Railway deployment; frozen bundles
`frozen/b28b353` give identical verdicts in table mode; a read-only replay of
current production reports gives identical verdicts. After each deploy: `/health`,
`/api/statistics` and the verdict snapshot. Any unexplained verdict change rolls
back to the tagged build. Monitoring continues daily through 2026-12-23. The
allow floor is never lowered.

| Step | Change | Code | §4.8 row | Status (c425ea0) |
|---|---|---|---|---|
| 7.1 | `resolve()` keeps only table mode: thresholds, the low-confidence rung and score caps go; the weighted decision and the rollback mode that calls it go | `scoring/decision.py`; callers in `scoring/engine.py`, `workflow/governance_nodes.py`, `governance/decision_refresh.py` | 4 | Done: serving in #383 (`0027e90`); the score mode, `DecisionPolicy` in `decision.py`, the practice `weighted_score` model and the stored-report replay's score inputs removed in the rest of 7.1. The weighted chain moved privately into `scoring/engine.py` for the deprecated fields until 7.6 |
| 7.2 | Numeric replay of stored reports goes; stored reports are decided from saved evidence only | `api/commercial_replay.py` (`_rescore`), `governance/decision_refresh.py` (engine read, `_NUMERIC_SCORES`) | 3 | Done: serving in #383 (`0027e90`); `_NUMERIC_SCORES` and the replay's score read removed with the rest of 7.1. `_rescore` stays: it fills the deprecated score fields, so it goes with 7.6 and 7.7 |
| 7.3 | Report text without assessments stops using layer scores and factors | `scoring/humanize.py`, `scoring/explain.py`, `core/layer_details_generator.py`, `core/report_view_model.py` | 8, 9 | Shipped in #384 (`2f7a229`) |
| 7.4 | Scan history stops writing `score` and `scoring_version`; the columns stay as history | `api/scan_history.py`, `scripts/compare_scan_history.py`, `scripts/sql/2026-12-phase-5-check.sql` (note), `docs/scoring/2026-12-scan-history.md` | 6 | Done: #391 (`9a6c285`) |
| 7.5 | Legacy points scorecard and pre-V2 scoring go | `governance/scorecard.py` and its node, `api/scoring_legacy.py` and its import in `api/main.py` | 10, 11 | Merged 2026-12-12 as #392 (`4a5decc`); rollback tag `table-led-62283b4` |
| 7.6 | Engine arithmetic, normalizer mathematics and `weights.py` go; coverage comes from `scoring/coverage.py` alone, and the "score capped at 80" wording is retired | `scoring/engine.py` (including the private weighted chain and `DecisionPolicy`), `scoring/normalizers.py`, `scoring/weights.py`, `ScoringEngine` callers, `api/commercial_replay.py` (`_rescore`) | 2 (wording), 13 | Merged 2026-12-12 as #396 (`522eff6`); rollback tag `table-led-1c8dd75`. See "Step 7.6 record" |
| 7.7 | Deprecated API score fields go; `overall_risk` and `risk_level` stay until the store serves 1.2.0 | `api/retired_score_fields.py` (new), applied in `api/main.py` to detail, batch, list, history, enforcement and statistics responses; notice and headers (D10) | 7 | Merged 2026-12-12 as #394 (`1c8dd75`); rollback tag `table-led-4a5decc`. `overall_risk` and `risk_level` are still served for extension 1.0.1 |
| 7.8 | ADR 0001 and 0002 amendments; README and public descriptions of the weighted score; a final search finds no import of a removed symbol | `docs/adr`, `README.md` | — | Merged 2026-12-12 as #398 (`98ea2bd`), with the replacement of the carried-over modules. See "Step 7.8 record" |


#### Step 7.6 record

Stacked on 7.7 (PR #394), which is stacked on 7.5 (PR #392). Nothing in this
step changes a verdict, a reason or an assessment of a served report.

**Removed code.** `scoring/engine.py` (with the private weighted chain and
`DecisionPolicy`), `scoring/weights.py`, `scoring/normalizers.py`,
`scoring/explain.py`, and `scripts/scoring/compare_scoring_corpus.py` (the
weight-preset harness; its corpus schema moved to `scripts/scoring/corpus.py`).
`api/commercial_replay.py` loses `_rescore` and `score_saved_pack`; the scan
path, the report builder, the stored-report replay and the statistics read no
engine. The scan's `scoring_v2` block is now written by
`scoring/stored_block.py` from the gates, the coverage and the table's decision.

**Removed fields, against the notice** (`api-score-fields-migration.md`). 7.7
stopped serving them; from 7.6 new scans no longer write them. Stored reports
keep what they were saved with.

| Field no longer written | Notice line that announced it |
|---|---|
| `overall_security_score`, `scoring_v2.overall_score`, `report_view_model.scorecard.score` | "The verdict and the risk level", first row |
| `security_score`, `privacy_score`, `governance_score`; `scoring_v2.security_score`, `.privacy_score`, `.governance_score`, `.security_layer`, `.privacy_layer`, `.governance_layer` | "Security, privacy and governance", first and second rows |
| `scoring_v2.explanation` | "Reasons, confidence and coverage", first row |
| `overall_confidence`, `scoring_v2.overall_confidence` | "Reasons, confidence and coverage", second row |
| `scoring_v2.coverage_cap_applied`, `.coverage_cap_reason` | "Reasons, confidence and coverage", third row |
| `scoring_v2.gate_reasons`, `.gate_penalty` | "Reasons, confidence and coverage", fourth row |
| `scoring_v2.base_overall` | "Reasons, confidence and coverage", fifth row |
| `governance_bundle.decision.v2_decision`, `.v2_overall_score`, `.v2_hard_gates` | "Reasons, confidence and coverage", sixth row |
| Statistics `avg_security_score`, `high_risk_extensions`, `risk_distribution` (no longer computed by the database) | "Statistics" |
| `executive_summary.score`, `.score_label`, `.overall_security_score`, `.overall_risk_level` (also in `report_view_model.raw.executive_summary`) | "The verdict and the risk level", second row |
| `overall_security_score: 0` on a failed scan | "The verdict and the risk level", first row |

The analysis facts keep `security_findings.overall_risk_level` and
`.overall_security_score` for stored bundles, but new scans write `null`
instead of the placeholder `medium` and `0`; no rule reads them.

`scoring_v2` keeps `decision`, `reasons`, `decision_authority`, `risk_level`,
`insufficient_data`, `coverage_review_reasons`, `gate_results`,
`hard_gates_triggered`, `scoring_version` and `weights_version`. The last two
are fixed freshness stamps (`2.4.20`, `v2`) so stored reports stay current.

**Declared changes on new scans** (the first two are in the notice summary):

1. Risk level follows the verdict: `ALLOW` is `low`, `NEEDS_REVIEW` is
   `medium`, `BLOCK` is `high`. On the 156 governance inputs, 56 change:

   | Verdict | Before | After | Inputs |
   |---|---|---|---|
   | ALLOW | none | low | 9 |
   | BLOCK | medium | high | 13 |
   | NEEDS_REVIEW | low | medium | 31 |
   | NEEDS_REVIEW | high | medium | 1 |
   | NEEDS_REVIEW | none | medium | 2 |

   Unchanged: 4 ALLOW low, 2 BLOCK high, 94 NEEDS_REVIEW medium. Stored reports
   keep their saved level: 0 of the latest 500 change.
2. "SAST coverage missing; score capped at 80" reads "SAST coverage missing;
   code was not analyzed". None of the 156 inputs had it; the one report of the
   latest 500 that carries it keeps its saved text.
3. A scan whose decision step produced no verdict fails instead of falling back
   to the engine's verdict.
4. The report's consumer insights lose what only the score factors gave them.
   Rebuilt on the latest 500 reports, through 7.6 and through 7.7:
   - `top_drivers` (the factors ranked by contribution) is empty; it was not
     empty on 473.
   - Evidence ids that named a factor's finding (`manifest:issue:*`,
     `combo:*`, `webstore:issue:*`, `perm:high_risk:*`, `disclosure:*`) are
     no longer listed under the safety labels (321 reports) and scenarios
     (196 reports). Every label value and every explanation is unchanged.
   - Obfuscation, days since the last update and listing trust are read from
     the signal pack with the factors' rules, so the obfuscation and
     recently-updated labels, their `entropy:file:*` and `maintenance:days:*`
     evidence, and the scenarios that use them match 7.7 on all 500.

**Proofs** (no production access; production data read-only):

- Latest 500 production reports, served through 7.6 and through 7.7: 0 rows
  differ (timestamps of the store status aside), so no verdict, authority,
  reason, assessment, `insufficient_data`, `overall_risk` or `risk_level`
  changes.
- Frozen sets `cohort96` and `trusted60` (replay, table, serve): statuses
  identical to 7.7; bundle verification passes. Each replay's
  `replay_sha256` changes, because the replayed record no longer carries the
  score fields.
- Governance node on 156 inputs: identical verdicts, authorities, reasons,
  coverage reasons, assessments and rule results; differences are the removed
  fields above, the `null` facts placeholders and the declared risk-level change.
- Report view model rebuilt for the latest 500: differs from 7.7 only by the
  removed score fields and the consumer-insights change in item 4.
- Local end-to-end scans (SQLite, no keys) of three test packages: verdicts from
  the table (R4, R3, R4), risk levels `medium`, `high`, `medium`, no score field
  written or served, statistics with `verdict_counts` only.
- Practice records are version `0.6.0` (no `overall` in the `current` model).
  `summarize_shadow` reads only verdicts and reasons; the phase-5 check SQL
  returns null for `overall` and `security` on `0.6.0` records.

**Deleted tests and what still covers them.** Gates, coverage and the decision
table keep every test; the gate checks inside the double-count file moved to
`tests/scoring/test_gate_ownership.py`.

| Deleted | Tested | Still covered by |
|---|---|---|
| `test_scoring_saturation.py`, `test_scoring_resolution.py`, `test_scoring_monotonicity.py`, `test_scoring_correctness.py`, `test_scoring_confidence.py` | Score arithmetic, rounding, confidence, the coverage cap | Removed with the score; the coverage gap that capped it is in `test_coverage_extraction.py` and `test_partial_coverage_matrix.py` |
| `test_missing_signals.py`, `test_capture_signals.py`, `test_manifest_csp.py`, `test_network_domain_matching.py`, `test_consistency_context.py`, `test_obfuscation_popularity.py` | Normalizer factors | Removed with the normalizers; no gate or table input read them |
| `test_no_double_count.py` | Factor ownership; gate WARN/BLOCK behaviour; no reputation gate | Gate checks kept in `test_gate_ownership.py`; factor checks removed with the factors |
| `test_scoring_version_consistency.py`, `test_payload_consistency.py` | Engine version stamps and the engine's payload | Freshness stamps in `test_scan_freshness_gate_integration.py`; the insufficient-data flag in `test_decision_authority.py` |
| `test_scoring_corpus_compare.py` | The weight-preset harness | Removed with it; schema in `test_scoring_corpus_schema.py` |

`test_scoring_recompute_consistency.py` was kept and adapted.

Reports saved before 2026-12-07 in the older evidence format cannot be replayed
by the table. The owner first decided on 2026-12-10 that they would not be
served and would be rescanned; later the same day the owner amended this: they
stay served with their baseline verdict, and production rescans are held.

- Archive: `scan_results_archive_20261210`, a copy of `scan_results` taken on
  2026-12-10 before any rescan (1,785 rows; row-level security on, no access for
  `anon` or `authenticated`). Rescans overwrite rows in `scan_results`, so this
  copy is the reference for the older reports.
- Serving: PR #383 (7.1 serving and 7.2, `0027e90`). Without assessments or
  scores, `resolve()` decides an older report from the organization, governance
  and gate rungs only. A report blocked by a saved gate or rule stays `BLOCK`
  with its saved reasons (`hard_gate` or `baseline_governance`). Anything else
  is `NEEDS_REVIEW` with authority `rescan_required` and "Rescan needed" as its
  first reason; an older report is never `ALLOW`. Report rows carry
  `"rescan_needed": true` (`api-score-fields-migration.md`). Since #384 the
  report builder words their sections "Assessment unavailable. Rescan needed."
  and keeps saved gate findings; a stored report without section text shows the
  website's own "Assessments unavailable" note.
- Rescan hold: no site route rescans an older report, whatever its age or a
  failed earlier scan (#383); the "Rescan now" request for outdated coverage
  answers 409 for them (#356, `2b8da60`). Only a request with a valid admin
  rescan token rescans one.
- Rescan: 1,471 completed reports were in the older format on 2026-12-10 (407
  saved BLOCK, 241 ALLOW, 823 NEEDS_REVIEW). Their production rescans are held
  until the owner decides, after phase 7.
- Rollback targets (D6 as amended): `table-led-4177174` (before #383, Railway
  `c1cf78e3-d806-478c-8bba-667c59536a74`), `table-led-8ebaca3` (before #384, Railway
  `bfe63b86-3391-481f-9344-b86f28ddda50`),
  `table-led-2b8da60` (before #387, Railway
  `abd2c358-2625-450f-87ac-ede172073aa3`). The live build is `c425ea0` (#387,
  Railway `a6bf2376-1eb9-4887-bc69-25454f14ef50`); tag it `table-led-c425ea0`
  before the next code merge. To roll back, use Railway Rollback to the tagged
  build's deployment while its image is retained, otherwise rebuild the tagged
  commit (procedure in "Rollback drill", above).

Step 7.7 is bound by D10: the published Sunset header and notice say
2026-12-12 (shortened by the owner on 2026-12-11 from 2026-12-17). Removing
the fields earlier needs the owner to shorten D10 again and update the notice.

#### Step 7.8 record

Branched from `522eff6` (7.6 live). Given the same analyzer and model output,
nothing in this step changes a verdict, a reason, an assessment or a served
field. The rewritten model prompts (stage C below) are the exception: a model
can answer a reworded prompt differently, and some model answers (a permission
judged not reasonable, for example) become governance evidence. The checks
below replay stored or recorded model output, so they cannot show that.

**Documents.** ADR 0001 and 0002 now say the weighted score is gone: 0001's
confidence, threshold and weight sections are history; 0002 is superseded by
ADR 0006. The README describes the decision table instead of 0-100 layer
scores. Comments no longer cite phase numbers.

**Removed code.** Functions, methods, constants, imports and variables that
nothing calls; functions only tests called (the layer-details validators and
the governance HTML renderer); website files and exports no page reaches, including the
unrouted report detail page and the score-label helpers. The command-line tool
(`cli/main.py`) and the MCP server, both carried over from the original open-source base, are
removed: local scans go through the API, `make api` runs uvicorn directly, and
store-status curation moved to `scripts/store_status.py`. `click`, `rich` and
`mcp` leave the dependencies; `python-multipart`, which uploads need and which
only arrived through `mcp`, is now direct.

**Merged duplicates.** The JSON, URL-pattern, host-permission and host-scope
helpers repeated across the impact, privacy, summary and layer-details
generators live in `core/prompt_helpers.py`; the website's list formatters
live in `utils/listFormat.js`. The impact and privacy analyzers' capability
flags still differ in one field and are left apart.

**Final search.** No module, script or test imports a removed name (pylint
import and name checks over `src`, `scripts` and `tests`). Dead-code and
duplicate passes were repeated until one found nothing.

**Rewrites of carried-over code.** Code that came from the original open-source base is
replaced module by module, one commit per stage, each giving the same output
as the code it replaces. The prompts are the one part where that cannot be
shown, because the model reads them. The rewritten prompts ask for the same
answers in the same JSON shape and keep author-written text inside tags marked
as data:

| Stage | Replaced | Checked against the old module |
|---|---|---|
| A | manifest parser, store-page reader, package downloader (`core/manifest_reader.py`, `core/store_page.py`, `core/store_download.py`) | stored manifests, listings and download responses |
| B | entropy, permissions and chrome-stats.com analyzers and client; permission notes replace `permissions_db.json` | 354 package folders, 3,195 manifests, 4,000 provider cases |
| C | workflow, analyzer runner, store-listing analyzer, model clients, prompts; Semgrep analyzer; rule messages (patterns unchanged); SAST settings and domain list; PDF report | 5,000 listings, 3,000 provider settings, stored extensions through both Semgrep analyzers, 1,500 PDFs byte for byte |
| D | website scan and database clients, file viewer, status banner, settings page | frontend tests and build |

The settings page loses its "security engine mode" choice, which was saved in
the browser and read by nothing. `docs/NOTICE` records what was rewritten; the
API layer (`api/main.py`, `api/database.py`) and the Semgrep rule patterns
still carry upstream code.

#### Track S record (as of c425ea0)

Fixes outside phase 7, each its own PR; none changes a finding, coverage or a
verdict, so the frozen bundles stay valid.

| PR | Commit | Change |
|---|---|---|
| #385 | `13cd735` | Two 500 responses (file read, upload save) return a generic message with a reference; the exception is logged |
| #386 | `735db3d` | `pip-audit` exceptions for orjson `PYSEC-2026-4403`, `PYSEC-2026-4405` and `PYSEC-2026-4406`, which no release fixes yet. They expire on 2027-01-10, when both audits fail again: review them then |
| #387 | `c425ea0` | Failed scans store and return one of a fixed set of messages; outage-type failures keep the standard message with error code 503 |
