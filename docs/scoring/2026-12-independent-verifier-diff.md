# The independent verifier (December 2026)

No scanner code, verdict, deciding row, rule, gate, table, policy or rulepack
change. ScoringEngine, the decision version, the bundle format and the
evidence record version are unchanged. The scanner does not run the verifier
and reads nothing it writes.

## Change

- [`tools/verifier/`](verifier.md): a second implementation of the decision
  table, in plain JavaScript for Node with no package. It reads an evidence
  record and the policy file the record pins, checks the record's hashes and
  the policy's, derives the decision from the record's inputs and the policy
  alone, and lists every difference from what the record states. It loads
  nothing but Node's own modules and its own files.
- `tests/conformance/cases/`: 71 public cases built from synthetic data by
  `tests/conformance/build_cases.py`, from today's decision table.
- `tests/conformance/test_conformance_cases.py`: the scanner's side of the
  cases.
- `tools/parity.py C`, and a CI job that runs it, for the verifier's tests.
- [`docs/scoring/verifier.md`](verifier.md): what the verifier checks, the
  derivation it follows, and what a record can and cannot prove.

## The cases

| Kind | Count |
|---|---|
| records the verifier must agree with | 42, deciding by R1 (2), R2 (2), R3 (11), R4 (12), R5 (4) and R6 (11) |
| records with one altered value, which it must find | 10 |
| records it must refuse | 15 |
| grade cases, one for each of policies 0, 1 and 2 | 3 |
| additions: one more input of each of 7 kinds, added to each agreeing case | 259 results |

Every claim of each policy is derived by an agreeing case. The scanner's
replay agrees with every agreeing case and differs on every altered one, and
each grade is the scanner's grade.

The mutation check changes one thing at a time in a copy of the policy or of
the verdict rows, and requires a case to fail:

| Change | Count | Caught |
|---|---|---|
| one grading cell, to each other level, for each policy | 48 per policy | all |
| the cap on asserted evidence, to each other level, for each policy | 3 per policy | all |
| one row's verdict, its authority, its place, or removing it | 29 | all |

31 of the 48 cell changes would make a grading row fall from left to right,
and the verifier refuses such a policy as invalid. Of the other 17, records
catch 8 under policy 0 and 7 under policies 1 and 2, and the grade cases catch
the rest. Those are cells no record under these policies can show: no source
produces runtime evidence, only policy 2 produces flow evidence, and then for
one impact, and some cells are decided by a grant for every claim that reaches
them.

## Verification

The verifier on every version-1 record of the frozen sets. Each record agrees
on its verdict, deciding row, ordered reasons, assessments, findings and
observations. One known-good package was refused before analysis and has no
record.

| Set | Policy | `cohort96` | `trusted60` |
|---|---|---|---|
| `9e59329-pass1` | 0 | | 59 agree |
| `9e59329-pass2` | 0 | | 59 agree |
| `43cbbc5-c1` | 1 | 96 agree | 59 agree |
| `d61b2db-c3` | 1 | 96 agree | 59 agree |
| `29f2a40-c2` | 2 | 96 agree | 59 agree |
| `9c0aea0-c2` | 2 | 96 agree | 59 agree |
| `7aa4a08-c3` | 2 | 96 agree | 59 agree |

893 records agree, none disagrees and none is refused. Set `b28b353` holds
bundles from before the record existed, which read as version 0, and the
verifier refuses version 0.

The sets, by the SHA-256 of their manifests:

| Set | `cohort96` | `trusted60` |
|---|---|---|
| `9e59329-pass1` | | `8df9337c44209094bf52116c5e646a084a4415ec4135944fd36ed1ab4c6cba8f` |
| `9e59329-pass2` | | `6b323be03978c0cb99b87a8de12793f23c1daf3d566b8eb21ed9e92cf4e74ebe` |
| `43cbbc5-c1` | `8e19c38ebc770ea43fbbc0c03a3c56c0d99a6c438e7901fdc55df984bf9b634b` | `9e553f57d2056fbf0bb1d2c56187cf88f887b947fbaaa81b9dae0da82d23fb4f` |
| `d61b2db-c3` | `b8f6f6d536063d311bf1ec127a9e2857fbcd4213ced1eeed0e54d2ebbd0aa6f0` | `209f0af651f2d434d2bd89ab33e55459a3112a4eb46caffd26849a3474a15413` |
| `29f2a40-c2` | `2d662c4c8b7665b79ec45c97e57864d0a71510ec131b7c9c4473c738805c1ddf` | `f43d3221a5465a79da98d7060f7984da1f6a20adbe82f69862c3a990da147a54` |
| `9c0aea0-c2` | `0e6c83b635e4acd39cdf4276a14f4062c869dc0d7704d4a69615fdae56f20fde` | `cacbd7d956d974b20aa6d5c372894c246c32bced34acee103c6fd6b7f1d0bb17` |
| `7aa4a08-c3` | `18244c66fc6909f9241890a81da1f056842d7bd6570d597c4267c01e1fa5fad3` | `ba378c9294463525434df7fb2283aa3811fcaa73c62154d1c47602503f80f659` |
| `b28b353` | `eb3e38950772ddabfa3b24eeabeb26d680a3d536cbd9454da2487da899762ef8` | `afa9fec5034801b96c75b5ba5c0336362245ac753a2872314d351ed782ea719e` |

The parity gate on this change, run on 2026-12-19 against master `d759e69`:

| Check | Result |
|---|---|
| `tools/parity.py P` | 2,907 passed, 1 skipped: the 2,831 tests of master and the 76 conformance tests. Each outside connection the tests attempted was refused and recorded; none is new against master. |
| `tools/parity.py B`, set `7aa4a08-c3` | passes |
| `tools/parity.py B`, set `b28b353` | the same report as on master |
| `tools/parity.py C` | 101 passed, Node 23 |

Set `b28b353` was captured under policy version 0. Its bundle check fails on
master before this change, on the stored table comparison alone, with no
verdict or deciding row different. This change leaves that report identical.

## What this does not show

A record that agrees is whole and decided by the table from its inputs. That
does not show the inputs are right, that an analyzer is accurate, or who wrote
the record: the limits are in [the verifier's page](verifier.md#what-a-record-can-prove-and-what-it-cannot).
