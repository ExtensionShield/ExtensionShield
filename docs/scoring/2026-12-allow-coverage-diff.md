# ALLOW coverage policy: before/after verdict record (December 2026)

This is the before/after verdict diff that ADR 0002 §3 requires for ScoringEngine
`2.3.0` and `DECISION_VERSION` `2.2.2` (ADR 0002 §5). It also records the diff that
#313 (ScoringEngine `2.2.0`) did not.

## Pinned revisions

| Label | Commit | Notes |
|---|---|---|
| Before removal | `9c06821` | Last revision with VirusTotal collection |
| Scoring cutover | `613b9f4` (#313) | Network result required for ALLOW |
| Removal and replay | `caba792` (#317) | Deployed to production on 2026-12-06 and equal to `master` |
| This change | branch from `caba792` | ScoringEngine `2.3.0`, decision `2.2.2`, weights `v2` `2.0.0` |

All runs were offline. No network requests, no provider calls, no file uploads.
Semgrep `1.182.1` ran locally with the repository rules.

## 1. Fresh scans through the real workflow

Every package went through the full LangGraph workflow (local ZIP input,
extraction, all analyzers, governance, scoring) with outbound sockets blocked. No
store listing data was available, so listing-dependent signals are absent in both
columns.

### Synthetic fixtures (inert, built for this record)

| Fixture | Code coverage | caba792 | This change |
|---|---|---|---|
| Two declared scripts, clean | complete (2/2) | 65 NEEDS_REVIEW | 98 ALLOW |
| Undeclared popup script | partial (1 of 3 not analyzed) | 65 NEEDS_REVIEW | 65 NEEDS_REVIEW |
| Content script under `dist/` (excluded) | partial (1 of 2 not analyzed) | 65 NEEDS_REVIEW | 65 NEEDS_REVIEW |
| Script Semgrep cannot parse | failed | 65 NEEDS_REVIEW | 65 NEEDS_REVIEW |
| No code at all | no_code | 65 NEEDS_REVIEW | 65 NEEDS_REVIEW |
| `eval` of page input | complete | 55 BLOCK (CRITICAL_SAST) | 55 BLOCK (CRITICAL_SAST) |

### Saved packages

| Set | caba792 → this change | ALLOW | Lost BLOCK |
|---|---|---|---|
| 38 local test packages | 21 review → review, 14 block → block, 3 review → ALLOW | 3 (two activeTab packages, one multi-file package, all benign) | 0 |
| 58 Chrome Web Store packages | 45 review → review, 13 block → block | 0 | 0 |

Code coverage of the 58 store packages: complete 3, partial 42, not analyzed 8,
no code 2, failed 3. The analyzer reads only scripts declared as background or
content scripts and skips library, bundle and large files, so most real packages
are partial. Across the saved packages, 173 of 2,560 JavaScript files were
analyzed.

## 2. Cached replay of saved scans

57 completed local scans (stored at scoring `2.1.0` and `2.1.3`) replayed on read.

| Code | Stored → replayed | Scores |
|---|---|---|
| 9c06821 | 6 ALLOW kept, 6 ALLOW → review, 34 review kept, 11 BLOCK kept | mixed |
| 613b9f4, caba792 | 12 ALLOW → review, 34 review kept, 11 BLOCK kept | all ≤ 65; 48 carry the network reason |
| This change | 12 ALLOW → review, 34 review kept, 11 BLOCK kept | all ≤ 65; 48 carry "SAST coverage was not recorded" |

Saved scans did not record code coverage, so replay cannot show that every code
file was analyzed. They stay in review until rescanned. None of the 57 had a
VirusTotal detection, so removing VirusTotal changed no verdict in this set.

## 3. Regression fixtures (synthetic, not accuracy data)

`tests/fixtures/scoring_corpus`. "Rescanned" sets complete code coverage on
fixtures whose SAST ran, which is what a fresh scan under this change would
record for a fully covered package.

| Fixture | Label | 9c06821 | 613b9f4 | caba792 | This change (saved) | This change (rescanned) |
|---|---|---|---|---|---|---|
| synthetic-benign-001 | benign | 99 ALLOW | 65 review | 65 review | 65 review | 98 ALLOW |
| synthetic-benign-002 | benign | 99 ALLOW | 65 review | 65 review | 65 review | 98 ALLOW |
| **synthetic-malicious-001** | malicious (VirusTotal only) | **78 BLOCK** | 65 review | 65 review | 65 review | **98 ALLOW** |
| synthetic-malicious-002 | malicious (critical SAST) | 71 BLOCK | 65 BLOCK | 65 BLOCK | 65 BLOCK | 67 BLOCK |
| synthetic-needsreview-001 | needs review | 84 review | 65 review | 65 review | 65 review | 84 review |
| synthetic-needsreview-002 | needs review | 85 review | 65 review | 65 review | 65 review | 84 review |
| synthetic-lowconf-001/002 | low confidence | 80 review | 65 review | 65 review | 65 review | 65 review |
| syn-001/002, template | unknown | 65 review | 65 review | 65 review | 65 review | 65 review |

**VirusTotal-only regression.** `synthetic-malicious-001` was blocked only by
VirusTotal. After a rescan with complete coverage it is allowed. This is the risk
ADR 0002 §5 accepts. The same case is pinned in
`tests/workflow/test_commercial_provider_removal.py`
("VirusTotal-only block with complete code coverage").

## 4. Labeled accuracy data

None. There are 0 labeled cases. Nothing in this record measures accuracy.
ADR 0003 tracks the corpus.

## 5. Addendum: code inventory v2 (ScoringEngine `2.3.1`, decision `2.2.3`)

Before: `eec980a` (#318, deployed to production). After: this change. Same
offline real-workflow runner, Semgrep `1.182.1`, bundled rules only.

### Inert fixtures

| Fixture | eec980a | This change | Coverage after |
|---|---|---|---|
| Two declared scripts, clean | 98 ALLOW | 98 ALLOW | complete (2/2) |
| Popup with a JSON data script only | 98 ALLOW | 98 ALLOW | complete (1/1) |
| Sandbox page with no script, `javascript:void(0)` link | 98 ALLOW | 98 ALLOW | complete (1/1) |
| Inline script with `eval` in a sandboxed page | **98 ALLOW** | 65 NEEDS_REVIEW | partial (inline script) |
| Inline event handler in a sandboxed page | **98 ALLOW** | 65 NEEDS_REVIEW | partial (handler) |
| Inline script in a non-sandboxed page | **98 ALLOW** | 65 NEEDS_REVIEW | partial (inline script) |
| Popup loading a remote script | **98 ALLOW** | 65 NEEDS_REVIEW | partial (remote) |
| `importScripts` of a clean `.dat` file | 85 BLOCK | 65 BLOCK | partial (`lib.dat`) |
| `importScripts` of a `.dat` file that runs `eval` | 85 BLOCK | 65 BLOCK | partial (`lib.dat`) |
| `importScripts` with a computed path | 65 BLOCK | 65 BLOCK | partial (computed) |
| Sandbox page loading an external `.js` | 65 NEEDS_REVIEW | 65 NEEDS_REVIEW | partial |
| Earlier fixtures (popup, `dist/`, parse failure, no code, critical `eval`) | unchanged | unchanged | unchanged |
| Clean package, bundled rules missing | not run* | 65 NEEDS_REVIEW | failed ("Bundled Semgrep rules are missing") |
| Clean package, bundled rules invalid | not run* | 65 NEEDS_REVIEW | failed ("Bundled Semgrep rules are invalid") |

\* At `eec980a` a missing or invalid ruleset fell back to the `p/javascript`
registry pack, which needs network access, so these rows were run on this change
only. A clean package that would otherwise ALLOW, and one with a critical `eval`
finding, both go to review when the rules are missing or invalid.

The three `importScripts`/`.dat` BLOCKs come from the existing `PURPOSE_MISMATCH`
gate ("Loads and runs code from a remote/external source") on both revisions.
Their verdict does not change.

### Saved packages (96: 58 store, 38 local test)

Verdicts are identical: 66 review, 27 block, 3 ALLOW on both revisions. No ALLOW
was lost and no BLOCK was lost. Coverage states differ on three large packages
only because Semgrep intermittently reports scan errors on them (`failed` ↔
`partial`); a sequential rerun reproduced the flip on `eec980a` too, and the
verdict was review either way.

### Saved scans

Scans saved by `eec980a` with `complete` coverage carry no inventory version.
On read they replay to review with "SAST coverage was recorded by an older code
inventory" until rescanned. Pinned in
`tests/workflow/test_commercial_provider_removal.py`
(`test_allow_from_an_older_code_inventory_replays_in_review`).
