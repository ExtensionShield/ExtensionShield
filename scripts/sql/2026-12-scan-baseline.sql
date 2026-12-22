-- Scan baseline (Supabase): how many scans ran in a time window, by route, day
-- and hour of day, and how long they took.
--
-- Read-only, as scripts/sql/2026-12-history-reconcile.sql is: run the three
-- statements together in the Supabase SQL editor, or with
-- `psql -X -v ON_ERROR_STOP=1 -f <this file>`. It returns a single JSON cell.
-- It needs the indexes in 2026-12-history-window-indexes.sql and refuses to
-- run without them.
--
-- The output holds counts, times in seconds and the window only: no ids, no
-- users and no reports. It never reads a stored report (`scan_records.result`).
-- Days and hours are UTC. A route is `store` for a store id and `upload` for
-- anything else, as the API names them.
--
--   reports    scan_results rows written in the window, by route and status.
--              Each extension keeps one row, so a store extension scanned
--              twice in the window counts once here.
--   history    the history records of those extensions that finished in the
--              window, by route and status: how many, how many have both
--              times, and the duration (finished less started) at the median,
--              the 95th percentile and the longest. A scan of an extension that
--              was scanned again after the window is not seen.
--   by_day, by_hour   those history records by UTC day and by UTC hour of day.
--   attempts   store scan attempts whose lease ended in the window, by how
--              they ended. Attempts are kept from the day scan_attempts was
--              applied; before it there are none to count.
-- Reports served from storage run no scan, write no row and are not counted.


-- ---------------------------------------------------------------------------
-- The counts, for the window on the line marked WINDOW (from starts, up to
-- ends). The window's rows are found through the window, and each one's
-- history records are looked up by its own id. Before it counts, the baseline
-- asks for its own plan, with sequential scans turned off for its transaction,
-- and refuses to run unless every read of scan_attempts, scan_records and
-- scan_results goes through an index condition. Its transaction is read-only.
-- ---------------------------------------------------------------------------
select set_config('scan_baseline.counts', '', false) as cleared;

do $baseline$
declare
    query constant text := $query$
with bounds as materialized (
    select timestamptz '2026-12-08 00:00:00+00' as starts,
           timestamptz '2026-12-22 00:00:00+00' as ends  -- WINDOW: from starts, up to ends
),
reports as materialized (
    select u.extension_id,
           case when u.extension_id ~ '^[a-p]{32}$' then 'store' else 'upload' end as route,
           coalesce(u.status, 'none') as status
    from scan_results u
    where u.scanned_at >= (select starts from bounds)
      and u.scanned_at < (select ends from bounds)
),
history as materialized (
    select t.route, h.status, h.finished, h.seconds
    from reports t
    cross join lateral (
        select coalesce(r.status, 'none') as status,
               x.finished,
               extract(epoch from (x.finished - x.started)) as seconds
        from scan_records r
        cross join lateral (
            select case when r.finished_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$'
                        then r.finished_at::timestamptz end as finished,
                   case when r.started_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z$'
                        then r.started_at::timestamptz end as started
        ) x
        where r.extension_id = t.extension_id
        offset 0  -- looked up for each report, never joined as a whole table
    ) h
    where h.finished >= (select starts from bounds)
      and h.finished < (select ends from bounds)
),
attempts as materialized (
    select case
               when a.status = 'running' and a.lease_expires_at > now() then 'in_flight'
               when a.status = 'running'
                    or (a.status = 'failed'
                        and a.error = 'The scan was interrupted. Please try again.')
                   then 'interrupted'
               else coalesce(a.status, 'none')
           end as class
    from scan_attempts a
    where a.lease_expires_at >= (select starts from bounds)
      and a.lease_expires_at < (select ends from bounds)
)
select jsonb_build_object(
    'window', jsonb_build_object(
        'from', (select starts from bounds),
        'to', (select ends from bounds)),
    'reports', (
        select coalesce(jsonb_object_agg(route, statuses), '{}'::jsonb)
        from (
            select route, jsonb_object_agg(status, n) as statuses
            from (select route, status, count(*) as n from reports group by 1, 2) c
            group by route
        ) s),
    'history', (
        select coalesce(jsonb_object_agg(route, statuses), '{}'::jsonb)
        from (
            select route, jsonb_object_agg(status, jsonb_build_object(
                       'count', n,
                       'timed', timed,
                       'p50_s', p50,
                       'p95_s', p95,
                       'max_s', longest)) as statuses
            from (
                select route, status,
                       count(*) as n,
                       count(seconds) as timed,
                       round((percentile_cont(0.5) within group (order by seconds))::numeric, 1)
                           as p50,
                       round((percentile_cont(0.95) within group (order by seconds))::numeric, 1)
                           as p95,
                       round(max(seconds)::numeric, 1) as longest
                from history
                group by 1, 2
            ) c
            group by route
        ) s),
    'by_day', (
        select coalesce(jsonb_object_agg(day, routes), '{}'::jsonb)
        from (
            select day, jsonb_object_agg(route, n) as routes
            from (
                select to_char(finished at time zone 'UTC', 'YYYY-MM-DD') as day,
                       route, count(*) as n
                from history
                group by 1, 2
            ) c
            group by day
        ) s),
    'by_hour', (
        select coalesce(jsonb_object_agg(hour, routes), '{}'::jsonb)
        from (
            select hour, jsonb_object_agg(route, n) as routes
            from (
                select lpad(extract(hour from finished at time zone 'UTC')::int::text, 2, '0')
                           as hour,
                       route, count(*) as n
                from history
                group by 1, 2
            ) c
            group by hour
        ) s),
    'attempts', (
        select coalesce(jsonb_object_agg(class, n), '{}'::jsonb)
        from (select class, count(*) as n from attempts group by class) c)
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
        raise exception 'scan baseline refused: its plan reads a table without an index condition';
    end if;
    execute query into counts;
    perform set_config('scan_baseline.counts', counts::text, false);
end
$baseline$;

select jsonb_pretty(nullif(current_setting('scan_baseline.counts', true), '')::jsonb)
    as baseline;
