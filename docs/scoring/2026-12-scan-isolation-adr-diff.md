# ADR 0007 and its rollout plan (December 2026)

No code, verdict, deciding row, rule, gate, table, policy or rulepack change.
ScoringEngine, the decision version, the bundle format and the evidence record
version are unchanged. This change adds two documents.

## Change

- [ADR 0007](../adr/0007-typed-pipeline-and-scan-isolation.md), status
  Accepted (owner sign-off 2026-12-20). It extends the scan isolation and
  narration draft to the typed coordinator, compare mode and the cutover, and
  marks the parts already merged (#439, #440, #441, #442, #443, #444).
- [The rollout plan](scan-isolation-rollout.md): the order of the milestones
  I1 to I10, the acceptance tests of each remaining one, and where each record
  is.

## Verification

The parity gate on this change, run against master `d759e69` on 2026-12-19, and
again on 2026-12-20 on the final commit:

| Check | Result |
|---|---|
| `tools/parity.py P` | 2,831 passed, 1 skipped. Each outside connection the tests attempted was refused and recorded; none is new against master. |
| `tools/parity.py B`, set `7aa4a08-c3` | passes |
| `tools/parity.py B`, set `b28b353` | the same report as on master |

Set `b28b353` was captured under policy version 0. Its bundle check fails on
master before this change, on the stored table comparison alone, with no
verdict or deciding row different. This change leaves that report identical.

The frozen sets, by the SHA-256 of their manifests:

| Set | `cohort96` | `trusted60` |
|---|---|---|
| `b28b353` | `eb3e38950772ddabfa3b24eeabeb26d680a3d536cbd9454da2487da899762ef8` | `afa9fec5034801b96c75b5ba5c0336362245ac753a2872314d351ed782ea719e` |
| `7aa4a08-c3` | `18244c66fc6909f9241890a81da1f056842d7bd6570d597c4267c01e1fa5fad3` | `ba378c9294463525434df7fb2283aa3811fcaa73c62154d1c47602503f80f659` |
