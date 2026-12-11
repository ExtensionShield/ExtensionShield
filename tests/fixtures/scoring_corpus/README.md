# Scoring corpus fixtures

Offline, committed corpus fixtures for the before/after scoring harness.

- `starter_corpus.json` — a tiny **synthetic** starter set (all `label: "unknown"`).
  It exists to exercise the harness, not to assert any real-world labels.
- `template.json` — a single template entry to copy when adding a real case.

Each entry stores **SignalPack-shaped inputs**, never a pre-scored result, so the
harness can recompute scores under a different weight model. Full field docs, how
to add labeled cases, and how to read verdict flips are in
[`docs/scoring/corpus.md`](../../../docs/scoring/corpus.md).

The weight-preset harness that recomputed scores from these entries was removed
with the scoring engine (phase 7.6). The schema is validated by
`scripts/scoring/corpus.py`; policies are compared on frozen evidence bundles
with `scripts/scoring/policy_comparison.py`.
