# ADR 0005: Scan Evidence Model — Artifact Identity, Scan History, Typed Findings, Calibration

- **Status:** Proposed (draft for owner review; not yet Accepted)
- **Date:** 2026-12-06
- **Area:** Download and extraction (`core/extension_downloader.py`), analyzers (`core/analyzers/`), governance (`governance/`), storage (`api/database.py`, Supabase migrations), scoring (`scoring/`)
- **Related:** [ADR 0001](0001-scoring-governance-decision-authority.md) (one decision authority), [ADR 0002](0002-scoring-layer-ownership.md) (§5 static-only ALLOW and its code inventory addendum), [ADR 0003](0003-scoring-calibration-corpus.md) (calibration corpus), [ADR 0004](0004-controlled-malicious-ingestion.md) (malicious ingestion scope)

## Context

ADR 0002 §5 lets a scan reach ALLOW on static analysis alone, as a time-limited
exception. That ALLOW is only as good as the answers to four questions the
system cannot answer today:

1. **Which package was scanned?** The downloader computes a SHA-256 of the CRX
   (`extension_downloader.py`) and then drops it. Nothing persisted identifies
   the bytes behind a verdict. `Facts.file_inventory` has a `sha256` field per
   file, but it is filled only when the input carries a hash.
2. **What did earlier scans say?** `scan_results` has one row per
   `extension_id` (`UNIQUE`), and a rescan overwrites it. A small
   `previous_scan_state` snapshot keeps the last score and store counts, not the
   evidence. A verdict cannot be traced to the package version it was made on,
   and a regression between versions cannot be seen.
3. **What exactly was found?** Findings are stored in analyzer-specific shapes
   (`sast_findings` keyed by file, entropy lists, permission lists), and the
   report, PDF, scoring and frontend each re-read them. Coverage was added to
   SAST as loose fields (#318, #319) because there was no common place for it.
4. **Is the score right?** There are 0 real labeled cases (ADR 0003,
   `docs/scoring/corpus_inventory.md`). Thresholds, caps and weights have no
   measured error rate. The §5 exception ends when a hash reputation provider
   runs in shadow mode or the corpus signs off the static-only ALLOW, and both
   need (1)–(3) first.

The coverage hotfix (#319) shows the cost: an ALLOW made under an older code
inventory can only be invalidated by version stamps on loose fields, because a
scan has no identity or history to attach the evidence to.

## Decision

Adopt the following model. This ADR is design only; each part ships as its own
PR with the before/after record ADR 0002 §3 requires when a verdict can change.

### 1. Artifact identity

- Every scan records an **artifact record**: CRX SHA-256 (as downloaded or
  uploaded), extension ID, manifest `version`, store `version` when known,
  source (store download, upload, local path), and acquisition time.
- Every packaged file records path, size and SHA-256 in the artifact's file
  manifest. The code inventory (ADR 0002 §5 addendum) refers to files by these
  hashes, so a coverage claim names exact bytes.
- The **artifact key** is the CRX SHA-256. Two scans of the same bytes are the
  same artifact; an extension ID with a new version is a new artifact.
- Hashes are identifiers only. Sending them to any outside service is a
  separate decision (ADR 0002 §5 exit, licensing review), and nothing here
  uploads files.

### 2. Scan history

- A **scan** is one analysis of one artifact by one analyzer build. It is
  append-only and records: artifact key, start and end time, analyzer and rule
  versions (Semgrep version, bundled rules hash, code inventory version),
  `ScoringEngine.VERSION`, weights preset, `DECISION_VERSION`, and the outcome.
- `scan_results` stays as the **current view** per extension (latest completed
  scan of the latest artifact), so existing reads keep working. It gains a
  pointer to the scan and artifact it shows.
- A rescan of unchanged bytes under a newer analyzer creates a new scan, not a
  new artifact. A replay (re-deciding saved evidence under new scoring) creates
  a decision record on the existing scan, never a new scan.
- The report states which artifact and version a verdict applies to, and when
  the shown verdict is older than the current analyzers ("rescan needed")
  instead of silently presenting it as current.
- Retention: scans of the same artifact are pruned to the latest per analyzer
  build after a set period; the artifact record and its verdict trail are kept.
  The period is decided with the paid-audit retention work.

### 3. Typed findings

- Analyzers emit findings in one schema: `id`, `analyzer`, `rule_id` and rule
  version, `category`, `severity`, `confidence`, `location` (file hash, path,
  line range), short `evidence` excerpt, and `limitations`.
- **Coverage is a typed record per analyzer**, not loose fields: what was in
  scope (the inventory and its version), what was analyzed, what was not and
  why (skipped, inline, remote, unresolved, failed). Scoring reads coverage
  only from these records.
- Scoring, hard gates, the report, the PDF and the frontend read the typed
  findings. Analyzer-specific shapes stay in the scan for debugging but are not
  read by decision code.
- A finding without a location or rule ID cannot drive a hard gate.
- Migration: adapters convert existing saved shapes to typed findings on read,
  so saved scans keep replaying. Scans whose saved evidence cannot be converted
  keep their historical result with an incomplete replay marker, as replay does
  today.

### 4. Calibration

- Calibration runs on **scans**, not on hand-built signal packs: each labeled
  case points to an artifact key and a scan, so a label always refers to exact
  bytes. ADR 0003 still governs sourcing, labeling, anonymization and sign-off;
  ADR 0004 still governs malicious samples.
- Each scoring or decision change publishes, from the labeled set: confusion
  counts per verdict, the ALLOW false-negative count (malicious or
  needs-review labels that got ALLOW), the BLOCK false-positive count, and
  coverage-state counts. Until the labeled count reaches the ADR 0003 minimum,
  the record says "not measured" instead of a rate.
- The static-only ALLOW (ADR 0002 §5) is reviewed against this record. If the
  ALLOW false-negative count on labeled malicious cases is above zero, the
  exception is narrowed or withdrawn before 2027-03-31.
- Score bands and caps (65, 80, the ALLOW threshold) are recorded as
  uncalibrated until this record exists.

## Order of work

1. Persist the CRX SHA-256 and per-file hashes on every scan (artifact record).
   No verdict change.
2. Add the append-only scan table and point `scan_results` at it. No verdict
   change.
3. Typed coverage records, then typed findings, with read-time adapters for
   saved scans. Verdict changes, if any, get an ADR 0002 §3 record.
4. Calibration record wired to labeled scans; first run states counts only.

## Consequences

- A verdict can be traced to exact bytes, analyzer versions and rules, and
  can be invalidated precisely when any of them changes.
- Storage grows with scan history. Pruning (§2) bounds it.
- Decision code reads one findings schema, so new analyzers stop adding
  special cases to scoring, the report and the frontend.
- Until the corpus exists, the system can say what it checked but not how
  often it is wrong. The report must keep saying "limited to the checks
  performed".

## Not decided here

- Any outside reputation or threat-intelligence provider, or sending hashes to
  one.
- Running dynamic analysis.
- Weight or threshold changes. Those stay gated on ADR 0003.
