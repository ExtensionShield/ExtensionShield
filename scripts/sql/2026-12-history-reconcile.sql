-- Scan history reconciliation (Supabase): the history records the scans of a
-- time window should have left, and the ones they did.
--
-- Read-only: nothing here writes to a table or changes the schema; check 2
-- keeps its counts in a setting of the current session until it prints them.
-- Run check 1 on its own, then the three statements of check 2 together, in
-- the Supabase SQL editor or with `psql -X -v ON_ERROR_STOP=1 -f <this file>`.
-- Each check returns a single JSON cell.
--
-- The output holds counts and the window only: no ids, no users and no
-- reports. Check 2 never reads a stored report (`scan_records.result`).
-- scripts/reconcile_scan_history.py says what each count means, and counts
-- the same over a local SQLite database.


-- ---------------------------------------------------------------------------
-- 1. What is installed. Reads the catalog only, so it cannot fail.
-- ---------------------------------------------------------------------------
select jsonb_pretty(jsonb_build_object(
    'scan_attempts_table', to_regclass('public.scan_attempts') is not null,
    'scan_records_table', to_regclass('public.scan_records') is not null,
    'scan_results_table', to_regclass('public.scan_results') is not null,
    'scan_results_scanned_at_type', (
        select data_type from information_schema.columns
        where table_schema = 'public' and table_name = 'scan_results'
          and column_name = 'scanned_at'),
    'indexes', (
        select coalesce(jsonb_agg(indexdef order by indexdef), '[]'::jsonb)
        from pg_indexes
        where schemaname = 'public'
          and tablename in ('scan_attempts', 'scan_records', 'scan_results'))
)) as check_1;


-- ---------------------------------------------------------------------------
-- 2. The counts, for the window on the line marked WINDOW (from starts, up to
--    ends). Run only if check 1 shows the three tables.
--    The window's rows are found through the window, and each one's history
--    records are looked up by its own id, one row at a time. Before it counts,
--    the check asks for its own plan, with sequential scans turned off for its
--    transaction, and refuses to run unless every read of scan_attempts,
--    scan_records and scan_results goes through an index condition: what it
--    reads is then set by the window, not by the size of the tables. Its
--    transaction is read-only.
-- ---------------------------------------------------------------------------
select set_config('history_reconcile.counts', '', false) as cleared;

do $reconcile$
declare
    query constant text := $query$
with bounds as materialized (
    select timestamptz '2026-12-22 00:00:00+00' as starts,
           timestamptz '2026-12-23 00:00:00+00' as ends  -- WINDOW: from starts, up to ends
),
attempts as materialized (
    select a.attempt_id,
           a.status,
           case
               when a.status = 'running' and a.lease_expires_at > now() then 'in_flight'
               when a.status = 'running'
                    or (a.status = 'failed'
                        and a.error = 'The scan was interrupted. Please try again.')
                   then 'interrupted'
               else 'expected'
           end as class
    from scan_attempts a
    where a.lease_expires_at >= (select starts from bounds)
      and a.lease_expires_at < (select ends from bounds)
),
store as materialized (
    select t.class, t.status, h.recorded, h.status_differs, h.no_verdict, h.no_decision_version
    from attempts t
    cross join lateral (
        select count(*) > 0 as recorded,
               coalesce(bool_or(r.status is distinct from t.status), false) as status_differs,
               coalesce(bool_or(t.status = 'completed' and r.verdict is null), false)
                   as no_verdict,
               coalesce(bool_or(t.status = 'completed' and r.decision_version is null), false)
                   as no_decision_version
        from scan_records r
        where r.scan_id = t.attempt_id
    ) h
),
uploads as materialized (
    select u.status, h.records, h.status_differs, h.no_verdict, h.no_decision_version
    from scan_results u
    cross join lateral (
        select count(*) as records,
               coalesce(bool_or(r.status is distinct from u.status), false) as status_differs,
               coalesce(bool_or(u.status = 'completed' and r.verdict is null), false)
                   as no_verdict,
               coalesce(bool_or(u.status = 'completed' and r.decision_version is null), false)
                   as no_decision_version
        from scan_records r
        where r.extension_id = u.extension_id
    ) h
    where u.scanned_at >= (select starts from bounds)
      and u.scanned_at < (select ends from bounds)
      and u.extension_id !~ '^[a-p]{32}$'
      and u.status in ('completed', 'failed')
)
select jsonb_build_object(
    'window', jsonb_build_object(
        'from', (select starts from bounds),
        'to', (select ends from bounds)),
    'store', (
        select jsonb_build_object(
            'attempts', count(*),
            'in_flight', count(*) filter (where class = 'in_flight'),
            'interrupted', count(*) filter (where class = 'interrupted'),
            'interrupted_recorded', count(*) filter (where class = 'interrupted' and recorded),
            'expected', jsonb_build_object(
                'completed', count(*) filter (where class = 'expected' and status = 'completed'),
                'failed', count(*) filter (where class = 'expected' and status = 'failed')),
            'recorded', jsonb_build_object(
                'completed', count(*) filter (
                    where class = 'expected' and status = 'completed' and recorded),
                'failed', count(*) filter (
                    where class = 'expected' and status = 'failed' and recorded)),
            'missing', jsonb_build_object(
                'completed', count(*) filter (
                    where class = 'expected' and status = 'completed' and not recorded),
                'failed', count(*) filter (
                    where class = 'expected' and status = 'failed' and not recorded)),
            'incomplete', jsonb_build_object(
                'total', count(*) filter (
                    where class = 'expected'
                      and (status_differs or no_verdict or no_decision_version)),
                'status_differs', count(*) filter (where class = 'expected' and status_differs),
                'no_verdict', count(*) filter (where class = 'expected' and no_verdict),
                'no_decision_version', count(*) filter (
                    where class = 'expected' and no_decision_version)))
        from store),
    'uploads', (
        select jsonb_build_object(
            'expected', jsonb_build_object(
                'completed', count(*) filter (where status = 'completed'),
                'failed', count(*) filter (where status = 'failed')),
            'recorded', jsonb_build_object(
                'completed', count(*) filter (where status = 'completed' and records > 0),
                'failed', count(*) filter (where status = 'failed' and records > 0)),
            'missing', jsonb_build_object(
                'completed', count(*) filter (where status = 'completed' and records = 0),
                'failed', count(*) filter (where status = 'failed' and records = 0)),
            'duplicate', count(*) filter (where records > 1),
            'incomplete', jsonb_build_object(
                'total', count(*) filter (
                    where status_differs or no_verdict or no_decision_version),
                'status_differs', count(*) filter (where status_differs),
                'no_verdict', count(*) filter (where no_verdict),
                'no_decision_version', count(*) filter (where no_decision_version)))
        from uploads)
)
$query$;
    plan jsonb;
    counts jsonb;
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
        raise exception 'history reconciliation refused: its plan reads a table without an index condition';
    end if;
    execute query into counts;
    perform set_config('history_reconcile.counts', counts::text, false);
end
$reconcile$;

select jsonb_pretty(nullif(current_setting('history_reconcile.counts', true), '')::jsonb)
    as check_2;
