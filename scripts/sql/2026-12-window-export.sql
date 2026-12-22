-- Window export (Supabase): the evidence record each store scan of a time
-- window stored, to rebuild and verify a compare window's typed records offline
-- (docs/scoring/scan-isolation-rollout.md, "Production windows").
--
-- Read-only, as scripts/sql/2026-12-history-reconcile.sql is: run the three
-- statements together in the Supabase SQL editor, or with
-- `psql -X -v ON_ERROR_STOP=1 -f <this file>`, and save the rows as CSV or
-- JSON. It needs the indexes in 2026-12-history-window-indexes.sql and refuses
-- to run without them; refused, it returns no rows.
--
-- One row for each store scan attempt whose lease ended in the window: the
-- attempts check 2 counts. The window should end at least two minutes before it
-- runs, so that no scan in it still holds a lease.
--   scan_id          the attempt, which is the scan's history record id
--   attempt_status   how the attempt ended
--   status, started_at, finished_at   from the scan's history record, empty
--                    when it has none
--   evidence_record  the record the scan stored, empty when it stored none
-- Nothing else of a report, and no user id. The rows hold each scan's record:
-- keep them private. Uploads are exported by 2026-12-window-export-uploads.sql,
-- only with the owner's approval for the window.


-- ---------------------------------------------------------------------------
-- The rows, for the window on the line marked WINDOW (from starts, up to ends).
-- The window's attempts are found through the window, and each one's history
-- record is looked up by its own id. Before it reads, the export asks for its
-- own plan, with sequential scans turned off for its transaction, and refuses
-- to run unless every read of scan_attempts and scan_records goes through an
-- index condition. Its transaction is read-only.
-- ---------------------------------------------------------------------------
select set_config('window_export.rows', '', false) as cleared;

do $export$
declare
    query constant text := $query$
with bounds as materialized (
    select timestamptz '2026-12-22 00:00:00+00' as starts,
           timestamptz '2026-12-23 00:00:00+00' as ends  -- WINDOW: from starts, up to ends
),
attempts as materialized (
    select a.attempt_id, a.status
    from scan_attempts a
    where a.lease_expires_at >= (select starts from bounds)
      and a.lease_expires_at < (select ends from bounds)
)
select coalesce(jsonb_agg(jsonb_build_object(
           'scan_id', t.attempt_id,
           'attempt_status', t.status,
           'status', h.status,
           'started_at', h.started_at,
           'finished_at', h.finished_at,
           'evidence_record', h.evidence_record)
       order by h.finished_at nulls last, t.attempt_id), '[]'::jsonb)
from attempts t
left join lateral (
    select r.status, r.started_at, r.finished_at, r.result -> 'evidence_record' as evidence_record
    from scan_records r
    where r.scan_id = t.attempt_id
    offset 0  -- looked up for each attempt, never joined as a whole table
) h on true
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
        raise exception 'window export refused: its plan reads a table without an index condition';
    end if;
    execute query into found;
    perform set_config('window_export.rows', found::text, false);
end
$export$;

select e ->> 'scan_id' as scan_id,
       e ->> 'attempt_status' as attempt_status,
       e ->> 'status' as status,
       e ->> 'started_at' as started_at,
       e ->> 'finished_at' as finished_at,
       nullif(e -> 'evidence_record', 'null'::jsonb) as evidence_record
from jsonb_array_elements(
         coalesce(nullif(current_setting('window_export.rows', true), ''), '[]')::jsonb) e;
