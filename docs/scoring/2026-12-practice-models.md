# Practice decision models (December 2026)

Every completed scan is now also decided by two candidate models. Only the current
model's verdict is shown or stored as the result. The other two are recorded next
to the scan so the three can be compared before any policy change.

No score, gate or verdict changes. ScoringEngine stays `2.3.2` and
`DECISION_VERSION` stays `2.2.5`.

## The three models

| Model | Score | Thresholds | Gates, baseline rules, coverage, confidence |
|---|---|---|---|
| `current` | all 14 factors | BLOCK below 30, review below 75 | as today |
| `local_only` | 8 factors read from the package: SAST, Obfuscation, Manifest, PermissionsBaseline, PermissionCombos, NetworkExfil, CaptureSignals, DisclosureAlignment | same | same |
| `rule_table` | not used | none | same |

`local_only` drops ChromeStats, Webstore, Maintenance, Consistency and
ToSViolations from the score, keeps the layer weights, and re-applies the same gate
penalties and coverage cap. All three go through `resolve()`.

## Where it lives

- `scoring/shadow.py` computes the three results after the live verdict is final.
  If it fails, the scan carries on and nothing is recorded.
- The result is kept in `scan_records.shadow`. It is not in the report, the
  governance bundle, or any API response.
- `SqliteScanHistory.shadow_comparison()` returns the verdict transitions and the
  scans where a model disagrees with the current one.
- `scripts/sql/2026-12-scan-history.sql` adds the `shadow` column for Supabase. It
  is safe to run again on a database that already has the tables.

## First comparison: 96 saved packages, offline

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
- `resolve()` labels every review as `score_threshold`, including reviews caused
  only by a gate or coverage reason. The `rule_table` authority inherits that label.
