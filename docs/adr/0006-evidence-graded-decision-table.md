# ADR 0006: Evidence-Graded Decision Table

- **Status:** Accepted (owner sign-off 2026-12-09 08:30 UTC; proposed 2026-12-08). In effect since `DECISION_VERSION` 2.3.0 (2026-12-09). The legacy cleanup is complete (2026-12-12, #392, #394, #396, #398): the decision table is the only decision path. Production runs policy version 0; policy calibration (Track R) has not started
- **Date:** 2026-12-08
- **Area:** Evidence records (`governance/signal_pack.py`, `governance/schemas.py`), gates and rules (`scoring/gates.py`, `governance/rulepacks/`), decision (`scoring/decision.py`), practice mode (`scoring/shadow.py`), replay (`governance/decision_refresh.py`, `api/commercial_replay.py`)
- **Related:** [ADR 0001](0001-scoring-governance-decision-authority.md) (one decision authority), [ADR 0002](0002-scoring-layer-ownership.md) (layer ownership, §5 static-only ALLOW), [ADR 0003](0003-scoring-calibration-corpus.md) (corpus and sign-off), [ADR 0005](0005-scan-evidence-model.md) (evidence, coverage and replay contract)
- **Pinned commit:** `819ce13eaa8367bd31ddcfe544e62bef3bdf981a` (#352): ScoringEngine `2.4.19`, `DECISION_VERSION` `2.2.5`, code inventory 6
- **Plan:** [decision-table migration](../scoring/decision-table-migration.md) holds the roadmap, the migration-impact matrix, every phase's acceptance criteria, the cleanup plan and the parity registry. This ADR holds the decision and the contracts. Neither repeats the other.

## Context

A verdict today is the result of thirteen factor scores averaged into three
layer scores, blended 0.34 / 0.33 / 0.33, reduced by gate penalties and coverage
caps, and compared with thresholds of 30 and 75 inside `resolve()`
(`scoring/engine.py`, `scoring/decision.py`). A review of that model found that
the arithmetic does little of the deciding and makes the rest hard to explain:

- `resolve()` reads only the overall and security numbers. Privacy and
  Governance reach the verdict through gates, rules and the blend.
- Gates reach the verdict twice: directly, as block or warn, and through a
  points penalty on the layer score.
- Confidence cancels out of the layer formula. Adding benign evidence raises a
  score, so concerning evidence can be diluted.
- In the saved trusted set every review but three is driven by a gate, and no
  verdict in the saved set is decided by a threshold alone (ADR 0005 Context).
- There are no labeled packages (ADR 0003 §6), so no weighting can be shown
  better than another.

ADR 0005 §2.3 already proposes a rules-and-review policy (P1) inside `resolve()`
in shadow mode. This ADR defines that policy precisely, grades the evidence it
reads, and commits to removing the arithmetic once the policy is validated.

## Decision

### 1. Principles

These are expected to outlive any analyzer, provider or policy change.

1. One function decides the verdict, in a fixed and documented order:
   `resolve()`.
2. What an analyzer saw is recorded apart from what policy concludes about it.
3. The strength of evidence is set by the method that produced it and by nothing
   else.
4. Absence of evidence is recorded as coverage and never read as a clean result.
5. A worse finding never yields a more permissive verdict, and a repeated
   finding never adds.
6. Security, Privacy and Governance are assessed apart and are never blended
   into one number that decides.
7. Every decision names the row that decided it and the policy version it was
   decided under.
8. A third-party statement is context until it passes subject, freshness and
   independence checks (ADR 0005 §4.4).

Field names, file formats, the claim list and the number of rows are
implementation details and may change under the versioning rule in §9.

### 2. Layers

| Layer | Responsibility | Must never |
|---|---|---|
| Subjects | Identify the bytes examined by content hash, with parent links (ADR 0005 §4.1). | Identify evidence by extension id and version alone. |
| Analyzer runs | Record for every analyzer and subject whether it ran, on what, by which method, with a typed outcome (ADR 0005 §4.3). | Report an unfinished run as a run that found nothing. |
| Observations | Record located facts with no judgement attached. | Carry a severity, score or verdict. |
| Findings | Name a claim, its dimension, its impact tier and its evidence basis. | Let the consumer of a finding set its basis. |
| Derived findings | Express claims that need more than one finding (§6). | Raise the basis above the weakest behavioral input. |
| Assessments | Give each dimension a level and a coverage state, kept apart. | Blend dimensions or fold coverage into the level. |
| Decision | `resolve()` maps the three assessments, organization policy and the table to a verdict. | Be bypassed. |
| Context | Reputation, maintenance, listing facts and any optional index, shown in reports. | Be an input to `resolve()`. |

### 3. Contracts

Field names are proposals for the implementation PR; the responsibilities are
the decision.

```python
class AnalyzerRun:
    run_id: str
    analyzer_id: str                 # 'semgrep.bundled', 'manifest', 'code_inventory'
    analyzer_version: str
    ruleset_sha256: str | None
    method: Literal['declaration', 'pattern', 'dataflow', 'runtime', 'lookup']
    subject_id: str                  # content hash of the subject
    outcome: Literal['match', 'no_match', 'verified_negative',
                     'skipped', 'error', 'not_attempted']
    reason: str | None
    scope: Scope                     # expected, analyzed and unaccounted units

class Observation:                   # extends ToolEvidence and EvidenceItem
    observation_id: str              # derived from content, stable across replays
    run_id: str
    kind: Literal['manifest_fact', 'listing_fact', 'rule_match',
                  'flow_path', 'runtime_event', 'provider_assertion']
    subject_id: str                  # a content hash, never a hash of a path
    locator: Locator | None          # path, line span, character span
    rule_id: str | None
    payload: dict
    upstream_source: str | None      # providers only
    observed_at: datetime | None     # providers and listings

class Finding:
    finding_id: str
    claim_id: str                    # key into the claim registry
    dimension: Literal['security', 'privacy', 'governance']    # from the registry
    impact: Literal['critical', 'high', 'moderate', 'low']     # from the registry
    basis: Literal['declared', 'static_indicator', 'static_flow',
                   'runtime_observed', 'asserted']              # from the run method
    qualifiers: frozenset[str]       # descriptive only, such as 'co_located'
    observation_ids: tuple[str, ...] # at least one
    derived_from: tuple[str, ...]    # derived findings only
    derivation_rule: str | None      # derived findings only

class Assessment:                    # always three, one per dimension
    dimension: Literal['security', 'privacy', 'governance']
    level: Literal['none', 'note', 'concern', 'violation']
    coverage: Literal['complete', 'partial', 'none']
    deciding_finding_ids: tuple[str, ...]
    missing: tuple[CoverageGap, ...]

class FinalDecision:                 # exists; three fields are added
    deciding_row: str
    policy_version: str              # version and hash of the policy document
    assessments: tuple[Assessment, Assessment, Assessment]
```

Interfaces. Stages after collection are pure functions of stored records and
the policy document, so replay needs no lookups (ADR 0005 §4.5).

```python
collect(package) -> (subjects, runs, observations)   # the existing workflow
project(observations, runs, registry) -> findings
derive(findings, rules) -> findings                  # adds, never removes
assess(findings, runs, table) -> (security, privacy, governance)
resolve(*, extension_id, assessments=None, org_policy=None, policy=..., **current)
```

`resolve()` gains one optional keyword. Without it, it behaves exactly as at
the pinned commit.

### 4. Evidence basis

The basis of a finding is read from the `method` of the run that produced its
observations. No other code sets it.

| Method | Basis | Meaning | Producer at the pinned commit |
|---|---|---|---|
| `declaration` | `declared` | The manifest or store listing states it. | Manifest and listing readers |
| `pattern` | `static_indicator` | A pattern matched analyzed code. Nothing is known about whether it runs or what data reaches it. | Bundled Semgrep rules, entropy analysis |
| `dataflow` | `static_flow` | An analysis traced a path from a named source to a named sink. | None. The bundled rules contain no taint-mode rule. |
| `runtime` | `runtime_observed` | The behavior was seen while the extension ran. | None |
| `lookup` | `asserted` | A third party states it. | None |

1. **A gate does not grade evidence.** A finding consumed by a blocking gate
   keeps the basis its producer gave it. Whether policy blocks on that basis is
   a row in the table (§5), stated openly.
2. **Proximity is not flow.** Two indicators in one file within a character
   window receive the qualifier `co_located`. A qualifier never changes a basis.
   A missing position never satisfies a join.
3. **Consequence.** With no flow, runtime or provider producer, every automated
   BLOCK at the pinned commit rests on declarations and static indicators.

### 5. Grading and grants

Each claim has an impact tier fixed in the registry. Its default level by basis:

| Impact | `declared` | `static_indicator` | `static_flow` | `runtime_observed` |
|---|---|---|---|---|
| Critical | Note | Concern | Violation | Violation |
| High | Note | Concern | Concern | Violation |
| Moderate | Note | Note | Concern | Concern |
| Low | Note | Note | Note | Note |

1. Reading any row left to right, the level never falls.
2. **Grants.** The registry may give a named claim a higher level than its
   default at a given basis. Each grant carries a written justification and
   owner sign-off, every decision resting on a grant says so in its report, and
   the share of decisions resting on grants is reported in every comparison.
3. The two right-hand columns are provisional until an analyzer that fills
   them is trialed. They may then change, subject to rule 1.
4. `asserted` is not on this chain. An assertion that passes ADR 0005 §4.4 is at
   most a Concern. One provider never produces a Violation. A provider error or
   non-match changes nothing.

**Owner decision D1 (2026-12-08).** The shadow candidate keeps every block and
review the current policy produces, as provisional grants, for comparison only.
This does not establish that those decisions are correct.

### 6. Corroboration and correlated evidence

Worst-finding aggregation cannot by itself express "A and B together". A
versioned derivation rule names a derived claim, the claims it requires and an
optional join condition (`same_file`, `within_chars`, `same_subject`).

1. **Weakest basis.** A derived finding takes the weakest basis among its
   behavioral inputs. Declared inputs are preconditions and never raise it; a
   rule whose inputs are all declarations yields `declared`.
2. **Monotone.** A rule may require the presence of findings, never the absence
   of one.
3. **Independence.** A rule that counts supports names inputs with different
   independence keys: producing analyzer and upstream source, with the subject.
   Repeated matches of one rule are one support. Providers that share an
   upstream are one support.

Accumulation of many unrelated weak signals is not expressed by worst-finding
aggregation. Where policy wants it, it is an explicit counting rule or a
residual row (§7.4), never an implicit sum.

### 7. Verdict rows

Rows are evaluated in order; the first match decides. The order matches the
current `resolve()` rungs so shadow results are comparable.

| Row | Condition | Verdict |
|---|---|---|
| R1 | The extension is on the organization blocklist. | BLOCK |
| R2 | A valid organization exception covers this decision (§7.5). | ALLOW, labeled as an exception |
| R3 | Any dimension has level `violation`. | BLOCK |
| R4 | Any dimension has level `concern`. | NEEDS_REVIEW |
| R5 | Any dimension's required coverage is not `complete`. | NEEDS_REVIEW |
| R6 | None of the above. | ALLOW, with the ADR 0002 §5 scope note |

The score thresholds and the low-confidence rung have no row.

1. **Required coverage.** In the first policy version every dimension requires
   bundled-rule analysis of every inventoried code unit at the required inventory
   version, and a read manifest. Governance also requires the rules engine to
   complete, which already fails closed. This is today's `coverage_complete`
   condition stated per dimension. Listings, reputation and providers are not
   required; their absence appears in the scope note.
2. **Coverage never conceals a violation.** R3 precedes R5. The assessment keeps
   both the level and the coverage, and reports show both ("at least a
   violation, with unanalyzed code"). The allow floor is unchanged.
3. **Unknown evidence** never establishes a claim and never clears one. A run
   that did not complete yields a coverage gap and no finding. Unknown listing or
   policy state is a coverage note (ADR 0005 §2.2).
4. **Residual findings.** A bundled-rule match that maps to no claim becomes the
   claim "unclassified code finding". Its grading is chosen from measured
   candidates under ADR 0005 §2.3, which forbids turning a case reviewed today
   into ALLOW without reviewer acceptance.
5. **Organization exceptions** stay unwired (ADR 0005 §2.4). When wired, an
   exception names what it accepts, by claim, or by "concerns" or "coverage". An
   exception for concerns or coverage does not cover a violation. Accepting a
   violation names its claim and the artifact hash. Exceptions are recorded
   beside the decision, never change an assessment, and are never used as labels.
6. **Conflicting evidence.** A negative result never cancels a positive finding.
   When analyzers disagree on the same claim and subject, both are stored, the
   conflict is recorded and the finding decides the level. When two analyzers
   support one claim, the stronger basis applies. A finding is suppressed only
   by a registry entry scoped to a rule and a file content hash.

### 8. Context and optional indices

Reputation, maintenance and listing facts with no registered claim are context.
An index may be shown if it is computed after the decision from findings and
context, stored under its own key and version, and a test asserts that
`resolve()` in table mode takes no numeric input. Until cleanup, the existing
`overall_score` is that index.

### 9. Policy document and versioning

The claim registry, derivation rules, grading rows and verdict rows form one
versioned document. The document, the registry and the decision architecture
are open source (owner decision D7, 2026-12-08). A policy is a replaceable
component: a new version replaces the document without a code change. Every
decision records its version and hash.
`DECISION_VERSION` is bumped whenever the document changes. A validator, run as
a test, rejects a document that violates §5 rule 1, §6 or the properties in §10.

### 10. Required properties

| Property | Statement |
|---|---|
| Monotone | Adding a finding never yields a more permissive verdict. |
| Repetition-proof | Duplicating an observation never changes a level. |
| Basis order | Raising a finding's basis never lowers its level. |
| Coverage separate | Coverage never changes a level; less coverage is never more permissive; a violation is a BLOCK at any coverage. |
| Context-blind | Reputation, maintenance or any number never changes the verdict. |
| Basis provenance | No finding's basis exceeds what its run method allows. |
| Total and deterministic | Every input reaches exactly one row; the same records under the same policy give the same decision. |
| Attributable | Every BLOCK and review names a deciding finding or coverage gap and the deciding row. |

### 11. New analyzers and providers

A new analyzer declares its method, writes a run record for every subject,
emits observations with content hashes, and maps to registered claims or
proposes new ones as a registry change. It runs report-only first (ADR 0005 §3):
its findings are stored and marked trial, and `assess()` ignores them until the
owner promotes it with a verdict diff. Nothing in the layers after collection
changes shape.

### 12. Promotion, rollback and cleanup

- **Shadow first.** The table runs as a practice model beside the live verdict.
  The validated code path is the promoted one: the table rows live in
  `resolve()` and promotion changes its arguments at one call site.
- **Promotion** requires the ADR 0005 §2.3 criteria, agreement between offline
  and production shadow results, and owner acceptance of this ADR. A policy
  that only reproduces current blocks and reviews may proceed under a written
  exception to ADR 0003 §6; a policy that relaxes a class of cases needs the
  labeled set.
- **Sequence** (owner decisions D8 and D12, 2026-12-08). The first promotion
  takes the parity path: policy version 0 is promoted as a provisional policy
  that reproduces current blocks and reviews. Completing the architecture does
  not wait for policy calibration. Later policy versions come from an
  independent research track and each ships as a policy-document change with
  its own evidence. The switch itself still needs the owner's explicit
  approval, verified production compatibility and a tested rollback build.
- **Rollback** switches `resolve()` back to the current policy. The thresholds and
  arithmetic stay until the rollback window closes. The coverage floor is never
  lowered (ADR 0005 §1.4).
- **Cleanup.** After the rollback window, the weighted arithmetic, normalizer
  mathematics, weights, penalties, caps, thresholds, the legacy points scorecard
  and pre-V2 scoring are deleted in the order the plan gives. No redundant
  scoring code is kept permanently. Stored historical reports keep their values
  and are never recomputed. Done 2026-12-12 (migration steps 7.1 to 7.8).

## Consequences

- Every verdict names its deciding finding, basis and row. A block that rests on
  a code pattern says so.
- The parity policy will not, by itself, reduce reviews on trusted extensions.
  It shows which rows produce them; changing a row is a separate, evidenced
  decision.
- Accumulation of small signals must be an explicit rule.
- About half of the Python test files touch scoring arithmetic and move during
  cleanup.
- Two current blocks rest on manifest declarations alone, which conflicts with
  ADR 0005 §2.1. The conflict is recorded as owner decision D2 and is not
  resolved here.

## Not decided here

The grading of unclassified code findings; whether declaration-only blocks
remain; what an organization exception may override; whether any number remains
after cleanup; the rollback window; dynamic analysis and specific providers. The plan lists these as
owner decisions with the phase that needs each.
