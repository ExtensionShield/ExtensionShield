# Practice decision models (December 2026)

Every completed scan is now also decided by two candidate models. Only the current
model's verdict is shown or stored as the result. The other two are recorded next
to the scan so the three can be compared before any policy change.

No score, gate or verdict changes. `DECISION_VERSION` stays `2.2.5`.

## The three models (practice mode 0.2.0)

| Model | Score | Thresholds | Gates, baseline rules, coverage, confidence |
|---|---|---|---|
| `current` | all factors | BLOCK below 30, review below 75 | as today |
| `local_only` | 8 factors read from the package: SAST, Obfuscation, Manifest, PermissionsBaseline, PermissionCombos, NetworkExfil, CaptureSignals, DisclosureAlignment | same | same |
| `decision_table` | not used | none | gate conditions, rulepack results and bundled-rule matches become findings; coverage is its own row; confidence is not read |

`local_only` drops ChromeStats, Webstore, Maintenance, Consistency and
ToSViolations from the score, keeps the layer weights, and re-applies the same gate
penalties and coverage cap. All three go through `resolve()`.

`decision_table` is the evidence-graded decision table of
[ADR 0006](../adr/0006-evidence-graded-decision-table.md), policy version 0
(`scoring/decision_table.py`). It records the deciding row, the policy version,
the three dimension assessments and the findings with their basis, level and
whether a grant set the level. Its phase 2 results are in the
[migration plan](decision-table-migration.md) §8.

Practice mode 0.1.0 had `rule_table` (the current chain without score
thresholds) in place of `decision_table`. It was retired in 0.2.0; stored 0.1.0
results keep it.

## Where it lives

- `scoring/shadow.py` computes the three results after the live verdict is final.
  If it fails, the scan carries on and nothing is recorded. If only
  `decision_table` fails, the other two are still recorded.
- The result is kept in `scan_records.shadow`. It is not in the report or in any
  list response.
- Since phase 4 of the migration plan, the `decision_table` result is also
  stored in the governance bundle under `decision_table`, marked
  `authoritative: false`, and scan detail responses return a freshly derived
  copy. The other two results are stored nowhere else.
- `SqliteScanHistory.shadow_comparison()` returns the verdict transitions and the
  scans where a model disagrees with the current one.
- `scripts/sql/2026-12-scan-history.sql` adds the `shadow` column for Supabase. It
  is safe to run again on a database that already has the tables.

## First comparison (0.1.0): 96 saved packages, offline

| Current verdict | Packages | `local_only` differs | `rule_table` differs |
|---|---:|---:|---:|
| BLOCK | 26 | 0 | 0 |
| NEEDS_REVIEW | 67 | 0 | 0 |
| ALLOW | 3 | 0 | 0 |

Neither candidate changes a verdict on this cohort. Each BLOCK comes from a gate
(20) or a baseline rule (6), and each review has a gate or coverage reason that
holds without the score.

The scores do move under `local_only`:

| Score | Packages changed | Range | Mean change |
|---|---:|---|---:|
| Overall | 61 | -16 to +14 | -4.1 |
| Security | 59 | -7 to +1 | -1.7 |
| Privacy | 0 | | 0 |
| Governance | 70 | -40 to +47 | -19.8 |

Governance moves most because DisclosureAlignment becomes the only factor in that
layer.

## Limits

- None of the 96 packages is labeled, so this shows where the models differ, not
  which is right.
- Offline runs have no store listing, so the context factors `local_only` drops
  were mostly at their defaults. Production scans will show larger differences.
- `resolve()` labels every live review as `score_threshold`, including reviews
  caused only by a gate or coverage reason. `decision_table` names its row
  instead (`table_concern`, `table_coverage`).
