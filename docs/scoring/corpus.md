# Scoring calibration corpus + before/after harness

This document describes the offline corpus and the before/after scoring
comparison harness that together form the prerequisite for any future weight or
layer change (PR-4 conservative weights, PR-5 reputation modifier / v2 model).

**Why this exists.** Weight/layer changes move scores and verdicts. We cannot
prove a change is safe from intuition — every authoritative source (NIST, OWASP,
CVSS) calibrates risk weights against data. The golden snapshots
(`tests/test_golden_snapshots.py`) are frozen *outputs* of a handful of pinned
fixtures; they pin stability but cannot be recomputed under a new model, so they
are not a calibration corpus. This corpus stores scoring **inputs** so any future
model can be re-run against it and diffed.

## Corpus format

A corpus file is a JSON array of entries (an object with an `entries` array is
also accepted). Each entry:

| Field | Required | Type | Meaning |
| --- | --- | --- | --- |
| `id` | yes | string | Unique id within the corpus. |
| `name` | yes | string | Human-readable name. |
| `label` | yes | enum | Human ground-truth: `benign`, `malicious`, `needs_review`, `low_confidence`, `unknown`. **Advisory only** — never asserted against engine output. |
| `inputs` | yes | object | The scoring inputs (see below). Must contain `signal_pack`. |
| `expected_verdict` | no | enum/null | `ALLOW`, `NEEDS_REVIEW`, `BLOCK`, or null. Advisory; not asserted. Under ADR 0003 amendment 1 (proposed) this is owner policy, not ground truth, and is kept apart from `label`. |
| `confidence` | no | number/null | Reviewer confidence in the label `[0,1]` or null. |
| `rationale` | no | string | Why the label was assigned; cite evidence. |
| `tags` | no | string[] | Free-form tags (e.g. `broad-host`, `synthetic`). |
| `known_signals` | no | string[] | Notable signals present, for reviewer context. |
| `notes` | no | string | Anything else. |

### `inputs` — SignalPack-shaped inputs, not outputs

`inputs` mirrors the arguments to `ScoringEngine.calculate_scores`:

| Key | Required | Meaning |
| --- | --- | --- |
| `signal_pack` | yes | A JSON object that deserializes via `SignalPack.model_validate(...)`. May be minimal — omitted sub-packs fall back to their model defaults. |
| `manifest` | no | Optional manifest dict passed to the engine (or null). |
| `user_count` | no | Optional install count for popularity-based confidence (or null). |
| `permissions_analysis` | no | Optional raw permissions-analysis dict (or null). |

Store **inputs, never a pre-scored `ScoringResult`.** Outputs cannot be recomputed
under a different weight model, which defeats the purpose of the corpus.

To serialize a real `SignalPack` into an entry, use
`pack.model_dump(mode="json")`. Set a fixed `created_at` (e.g.
`"2024-01-01T00:00:00+00:00"`) so committed fixtures are stable and never embed a
wall-clock time.

## Adding a labeled case

1. Copy an entry from `tests/fixtures/scoring_corpus/template.json`.
2. Fill `inputs.signal_pack` with real (offline) SignalPack data. Do **not**
   include CRX binaries, secrets, API-derived payloads, or private scan
   artifacts.
3. Assign `label` / `expected_verdict` **only** when a real human review backs
   the claim. If unsure, leave `label: "unknown"` and `expected_verdict: null`.
   Do not invent labels.
4. Keep `id` unique.

## Comparing policies

The weight-preset harness (`scripts/scoring/compare_scoring_corpus.py`) was
removed with the scoring engine in phase 7.6 of the
[decision-table migration](decision-table-migration.md): there are no weights
left to compare. The corpus schema stays, in `scripts/scoring/corpus.py`, and
`scripts/scoring/extract_signal_pack.py` still writes entries in it.

Decision policies are compared on frozen evidence bundles with
`scripts/scoring/policy_comparison.py` (see its module docstring for usage).

## Sign-off rules for future policy changes (historical: written for weight presets)

The harness measures movement; humans decide if it is acceptable. Before shipping
a weight/model change:

- **`ALLOW<->BLOCK` flips require explicit human review.** The report flags them.
- **Every verdict flip must list its driver** — the layer/factor deltas in the
  report identify it; record it in the PR.
- **Reputation-only changes must never create a `BLOCK`.** Reputation/maintenance
  is a bounded, downward-biased context/confidence modifier, not a verdict driver.
- **Low-confidence cases stay conservative** — a change should not turn a
  low-confidence case into a stronger verdict without cause.
- **Version bumps are mandatory:** any weight/formula change requires a
  `weights_version` bump **and** a `ScoringEngine.VERSION` bump (which drives the
  emitted `scoring_version`); any decision-precedence or rulepack-verdict change
  requires a `DECISION_VERSION` bump. Recompute-on-read then refreshes cached rows.

This harness introduces **no** scoring change: it only reads inputs and runs the
existing engine. It never edits weights, gates, rulepacks, thresholds, or version
constants.
