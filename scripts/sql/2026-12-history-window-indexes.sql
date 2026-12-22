-- The indexes the history window checks find their window through (Supabase / Postgres).
--
-- Additive: each index is created only where no index of its name exists, so
-- on a database that has them this changes nothing. Production has all three,
-- with these names. A database built from this repository's other SQL files
-- has none of them, and each of these refuses to run there, by design:
--   scripts/sql/2026-12-history-reconcile.sql (check 2)
--   scripts/sql/2026-12-scan-baseline.sql
--   scripts/sql/2026-12-window-export.sql
--   scripts/sql/2026-12-window-export-uploads.sql
-- scan_results is not defined in this repository; the third index is the one
-- production has on it. Building an index holds back writes to its table while
-- it builds.

create index if not exists scan_attempts_lease_expires_at
    on scan_attempts (lease_expires_at);

create index if not exists scan_records_extension_id
    on scan_records (extension_id);

create index if not exists idx_scanned_at
    on scan_results (scanned_at desc);
