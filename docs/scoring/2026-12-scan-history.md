# Artifact identity and scan history (December 2026)

Implements ADR 0005 §4.1, §4.2 and §4.5. No score, gate or verdict changes:
ScoringEngine stays `2.3.1` and `DECISION_VERSION` stays `2.2.4`. Reads still come
from `scan_results`.

## What is recorded

| Record | One row per | Notes |
|---|---|---|
| `scan_artifacts` | package file | SHA-256 of the file as received and of the ZIP payload, size, container, version. For CRX3, the extension id derived from the signing key and whether the signature over the payload verifies. |
| `scan_records` | scan | Never updated or replaced. Verdict, decision and coverage versions, the artifact, and the full report. Failed scans are recorded too. The `score` and `scoring_version` columns are empty for scans recorded after phase 7.4 and stay as history. |
| `current_reports` | subject | Names the scan record that is current. |
| `allow_floor` | (single row) | Lowest decision and coverage versions whose ALLOW may be current. |

The report also carries the identity under `artifact`, and the governance facts
get the file hash. Before this change the hash was computed from the extracted
directory, failed with "Is a directory", and was stored as null.

## Rules

- **Subject.** A store extension is `cws:<extension id>`. An upload is
  `upload:<owner>:<file sha256>`, so an upload never shares a pointer with a store
  report or with a different upload.
- **Order.** Scans are ordered by start time, then scan id. The pointer moves by
  compare-and-set in one transaction and only forward, so a scan that started
  earlier and finished later is kept on record and does not become current.
- **Allow floor.** Stored in the database and only raised. Each build asks for
  `("2.2.0", CODE_INVENTORY_VERSION)`. An ALLOW decided below the floor is recorded
  with `pointer_outcome = below_allow_floor` and is not made current. A current
  ALLOW that falls below a later floor reads back with `allow_valid = false`.
  Other verdicts are not affected by the floor.
- **Parent link.** An artifact links to the latest earlier version with the same
  key-derived id, only when both signatures verify. Uploaded ZIPs have no parent.

## Checked

- `tests/test_artifact_identity.py` (10) and `tests/api/test_scan_history.py` (25).
  CRX3 files in the tests are built and signed in the test; no store CRX was
  available offline, so the signature check has not been run on one.
- Through the API on this branch and on `2fd077f`, same five uploads: verdict,
  score, authority, gates and reasons are identical. The branch wrote 5 scan
  records, 4 artifacts and 4 pointers, the stored hash equals the uploaded file's
  SHA-256, and `scripts/compare_scan_history.py` reports 0 mismatches. The
  "Is a directory" warning appears 5 times on `2fd077f` and 0 times here.
- `scripts/sql/2026-12-scan-history.sql` was run on Postgres (PGlite) with the same
  ordering, floor and parent cases. It has not been applied to Supabase.

## Rollout

1. Apply `scripts/sql/2026-12-scan-history.sql` to Supabase. It only adds tables
   and functions. Until then the API runs as before and records no history.
2. Let fresh scans write both. Check for disagreement with:

   ```sql
   select r.subject, r.verdict, l.verdict as legacy_verdict
   from current_reports c
   join scan_records r on r.scan_id = c.scan_id
   left join scan_results s on s.extension_id = r.extension_id
   left join lateral (
       select coalesce(
           (s.summary::text)::jsonb #>> '{governance_bundle,decision,final_verdict}',
           (s.summary::text)::jsonb #>> '{scoring_v2,decision}') as verdict
   ) l on true
   where s.extension_id is null or l.verdict is distinct from r.verdict;
   ```

   This compared scores until phase 7.4; scan records no longer store one.

3. Moving reads to the pointer is a later change. Existing `scan_results` rows are
   not backfilled.

## Rollback

Revert the code. The tables stay and are ignored by older builds. Do not drop
`allow_floor`: it is what keeps a withdrawn ALLOW from becoming current again.

## Not in this change

Reads from the pointer, per-file hashes, re-decision in place of read-time replay,
and history for scans made before this change.

## Decision-table record (migration plan phase 4)

Each scan's stored result now carries the evidence-graded decision record
(ADR 0006) at `governance_bundle.decision_table`: whether it is authoritative,
the deciding row, the policy version and hash, the three assessments and the
findings. `scan_records.result` holds it with the rest of the result; no column
or function changed, and `scripts/sql/2026-12-scan-history.sql` needs no rerun.

The `verdict` and version columns still describe the live decision. Since
phase 7.4 the `score` and `scoring_version` columns are left empty.
The pointer and the allow floor do not read the record. Scans recorded before
this change have no record and are never rewritten.
