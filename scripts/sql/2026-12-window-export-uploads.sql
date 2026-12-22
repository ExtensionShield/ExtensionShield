-- Window export of uploads (Supabase): the evidence record each upload of a
-- time window stored. Run only with the owner's approval for the window: an
-- upload's record describes a package a user chose not to publish. Keep the
-- rows apart from the store export, private, and delete them once the window's
-- report is accepted.
--
-- Read-only, as scripts/sql/2026-12-window-export.sql is, with the same columns
-- but attempt_status, which uploads do not have. It needs the indexes in
-- 2026-12-history-window-indexes.sql and refuses to run without them; refused,
-- it returns no rows.
--
-- One row for each history record of an upload whose report was written in
-- the window (scan_results.scanned_at). Nothing else of a report, and no user
-- id.


-- ---------------------------------------------------------------------------
-- The rows, for the window on the line marked WINDOW (from starts, up to ends).
-- The window's uploads are found through the window, and each one's history
-- records are looked up by its own id. Before it reads, the export asks for its
-- own plan, with sequential scans turned off for its transaction, and refuses
-- to run unless every read of scan_records and scan_results goes through an
-- index condition. Its transaction is read-only.
-- ---------------------------------------------------------------------------
select set_config('window_export_uploads.rows', '', false) as cleared;

do $export$
declare
    query constant text := $query$
with bounds as materialized (
    select timestamptz '2026-12-22 00:00:00+00' as starts,
           timestamptz '2026-12-23 00:00:00+00' as ends  -- WINDOW: from starts, up to ends
),
uploads as materialized (
    select u.extension_id
    from scan_results u
    where u.scanned_at >= (select starts from bounds)
      and u.scanned_at < (select ends from bounds)
      and u.extension_id !~ '^[a-p]{32}$'
)
select coalesce(jsonb_agg(jsonb_build_object(
           'scan_id', h.scan_id,
           'status', h.status,
           'started_at', h.started_at,
           'finished_at', h.finished_at,
           'evidence_record', h.evidence_record)
       order by h.finished_at, h.scan_id), '[]'::jsonb)
from uploads t
cross join lateral (
    select r.scan_id, r.status, r.started_at, r.finished_at,
           r.result -> 'evidence_record' as evidence_record
    from scan_records r
    where r.extension_id = t.extension_id
    offset 0  -- looked up for each upload, never joined as a whole table
) h
$query$;
    plan jsonb;
    found jsonb;
begin
    perform set_config('transaction_read_only', 'on', true);
    perform set_config('enable_seqscan', 'off', true);
    execute 'explain (format json) ' || query into plan;
    if jsonb_path_exists(plan, 'lax $.** ? (
            (@."Relation Name" == "scan_attempts"
             || @."Relation Name" == "scan_records"
             || @."Relation Name" == "scan_results")
            && !(@."Node Type" == "Index Scan"
                 || @."Node Type" == "Index Only Scan"
                 || @."Node Type" == "Bitmap Heap Scan"))')
       or jsonb_path_exists(plan, 'lax $.** ? (
            (@."Node Type" == "Index Scan"
             || @."Node Type" == "Index Only Scan"
             || @."Node Type" == "Bitmap Index Scan")
            && !exists(@."Index Cond"))')
    then
        raise exception 'upload export refused: its plan reads a table without an index condition';
    end if;
    execute query into found;
    perform set_config('window_export_uploads.rows', found::text, false);
end
$export$;

select e ->> 'scan_id' as scan_id,
       e ->> 'status' as status,
       e ->> 'started_at' as started_at,
       e ->> 'finished_at' as finished_at,
       nullif(e -> 'evidence_record', 'null'::jsonb) as evidence_record
from jsonb_array_elements(
         coalesce(nullif(current_setting('window_export_uploads.rows', true), ''), '[]')::jsonb) e;
