-- Upload export (Supabase): the evidence records of the uploads the owner names,
-- from their scans that finished in a time window. Users' private uploads are
-- never exported: name only your own uploads, by id, on the line marked UPLOAD.
-- That line is empty here and is filled in only in the copy that is run; empty,
-- the export reads nothing and returns no rows. A window in which a user's
-- upload ran is run again instead (docs/scoring/scan-isolation-rollout.md,
-- "Production windows"). Keep the rows apart from the store export, private,
-- and delete them once the window's report is accepted.
--
-- Read-only, as scripts/sql/2026-12-window-export.sql is, with the same columns
-- but attempt_status, which uploads do not have. It refuses to run, and returns
-- no rows, when the UPLOAD line holds anything but upload ids (an upload's id
-- is a UUID, never a store id), or without the indexes in
-- 2026-12-history-window-indexes.sql.
--
-- One row for each history record of a named upload that finished in the
-- window. Nothing else of a report, and no user id.


-- ---------------------------------------------------------------------------
-- The rows, for the uploads on the line marked UPLOAD (ids separated by spaces
-- or commas) and the window on the line marked WINDOW (from starts, up to
-- ends). The uploads' history records are looked up by their ids alone. Before
-- it reads, the export asks for its own plan, with sequential scans turned off
-- for its transaction, and refuses to run unless every read of scan_records
-- goes through an index condition. Its transaction is read-only.
-- ---------------------------------------------------------------------------
select set_config('window_export_uploads.rows', '', false) as cleared;

do $export$
declare
    uploads constant text := '';  -- UPLOAD: the ids of the uploads to export
    query constant text := $query$
with bounds as materialized (
    select timestamptz '2026-12-22 00:00:00+00' as starts,
           timestamptz '2026-12-23 00:00:00+00' as ends  -- WINDOW: from starts, up to ends
)
select coalesce(jsonb_agg(jsonb_build_object(
           'scan_id', h.scan_id,
           'status', h.status,
           'started_at', h.started_at,
           'finished_at', h.finished_at,
           'evidence_record', h.evidence_record)
       order by h.finished, h.scan_id), '[]'::jsonb)
from (
    select r.scan_id, r.status, r.started_at, r.finished_at,
           case when r.finished_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$'
                then r.finished_at::timestamptz end as finished,
           r.result -> 'evidence_record' as evidence_record
    from scan_records r
    where r.extension_id = any($1)
) h
where h.finished >= (select starts from bounds)
  and h.finished < (select ends from bounds)
$query$;
    named text[];
    plan jsonb;
    found jsonb;
begin
    named := array(
        select distinct id
        from regexp_split_to_table(btrim(coalesce(uploads, '')), '[\s,]+') id
        where id <> '');
    if exists (
        select 1 from unnest(named) id
        where id !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
    then
        raise exception 'upload export refused: the UPLOAD line holds something that is not an upload id';
    end if;
    perform set_config('transaction_read_only', 'on', true);
    perform set_config('enable_seqscan', 'off', true);
    if cardinality(named) = 0 then
        -- No upload named: nothing is read and nothing is returned.
        perform set_config('window_export_uploads.rows', '[]', false);
        return;
    end if;
    execute 'explain (format json) ' || query into plan using named;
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
    execute query into found using named;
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
