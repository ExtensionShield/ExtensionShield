-- Phase 5 production compatibility check (decision-table migration).
--
-- Read-only. Three SELECT statements; none writes, locks or changes anything.
-- Run each one on its own in the Supabase SQL editor (production project) and
-- copy the single JSON cell it returns.
--
-- The output holds counts, version strings, extension ids, scan ids, verdicts
-- and the short reason lines of scans where the two decisions differ. It holds
-- no user ids, no source code and no report bodies.


-- ---------------------------------------------------------------------------
-- 1. Is scan history installed? Reads the catalog only, so it cannot fail.
-- ---------------------------------------------------------------------------
select jsonb_pretty(jsonb_build_object(
    'scan_records_table',   to_regclass('public.scan_records') is not null,
    'current_reports_table', to_regclass('public.current_reports') is not null,
    'allow_floor_table',    to_regclass('public.allow_floor') is not null,
    'shadow_column', exists (
        select 1 from information_schema.columns
        where table_schema = 'public' and table_name = 'scan_records' and column_name = 'shadow'),
    'record_scan_function', exists (
        select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
        where n.nspname = 'public' and p.proname = 'record_scan'),
    'raise_allow_floor_function', exists (
        select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
        where n.nspname = 'public' and p.proname = 'raise_allow_floor'),
    'scan_results_summary_type', (
        select data_type from information_schema.columns
        where table_schema = 'public' and table_name = 'scan_results' and column_name = 'summary'),
    'scan_results_manifest_type', (
        select data_type from information_schema.columns
        where table_schema = 'public' and table_name = 'scan_results' and column_name = 'manifest')
)) as check_1;


-- ---------------------------------------------------------------------------
-- 2. Practice results: does the decision table agree with the live verdict?
--    Run only if check 1 shows scan_records_table and shadow_column are true.
--    To limit the window, change the date on the line marked WINDOW.
--    Scan records written after phase 7.4 have `score` and `scoring_version`
--    null, so `by_version` shows them with a null scoring_version.
-- ---------------------------------------------------------------------------
with r as (
    select
        scan_id, extension_id, status, verdict, score,
        decision_version, scoring_version, coverage_version,
        pointer_outcome, finished_at,
        shadow ->> 'shadow_version'              as practice_version,
        shadow #>  '{models,current}'            as live,
        shadow #>  '{models,decision_table}'     as tbl,
        result #>  '{governance_bundle,decision_table}' as stored
    from scan_records
    where finished_at >= '2026-12-01'            -- WINDOW
),
done as (select * from r where status = 'completed'),
cmp  as (select * from done where tbl is not null and live is not null)
select jsonb_pretty(jsonb_build_object(
    'allow_floor', (select to_jsonb(a) - 'id' from allow_floor a limit 1),
    'rows', (select count(*) from r),
    'completed', (select count(*) from done),
    'first_finished', (select min(finished_at) from r),
    'last_finished',  (select max(finished_at) from r),
    'by_version', (
        select coalesce(jsonb_agg(to_jsonb(v)), '[]'::jsonb) from (
            select decision_version, scoring_version, coverage_version, practice_version,
                   count(*) as scans,
                   count(live) as with_live_copy,
                   count(tbl) as with_table_result,
                   count(stored) as with_stored_record,
                   min(finished_at) as first_finished,
                   max(finished_at) as last_finished
            from done group by 1, 2, 3, 4 order by max(finished_at) desc
        ) v),
    'compared', (select count(*) from cmp),
    'policy_versions', (
        select coalesce(jsonb_object_agg(k, n), '{}'::jsonb) from (
            select coalesce(tbl ->> 'policy_version', 'none') as k, count(*) as n from cmp group by 1) t),
    'transitions_live_to_table', (
        select coalesce(jsonb_object_agg(k, n), '{}'::jsonb) from (
            select coalesce(live ->> 'verdict', 'none') || '->' || coalesce(tbl ->> 'verdict', 'none') as k,
                   count(*) as n
            from cmp group by 1) t),
    'live_authority', (
        select coalesce(jsonb_object_agg(k, n), '{}'::jsonb) from (
            select coalesce(live ->> 'authority', 'none') || ' ' || coalesce(live ->> 'verdict', 'none') as k,
                   count(*) as n
            from cmp group by 1) t),
    'table_rows_used', (
        select coalesce(jsonb_object_agg(k, n), '{}'::jsonb) from (
            select coalesce(tbl ->> 'deciding_row', 'none') || ' ' || coalesce(tbl ->> 'verdict', 'none') as k,
                   count(*) as n
            from cmp group by 1) t),
    'live_copy_differs_from_stored_verdict', (
        select count(*) from cmp where live ->> 'verdict' is distinct from verdict),
    'stored_record_differs_from_practice_result', (
        select count(*) from cmp
        where stored is not null and stored ->> 'verdict' is distinct from tbl ->> 'verdict'),
    'stored_record_marked_authoritative', (
        select count(*) from done where stored ->> 'authoritative' = 'true'),
    'differences_total', (
        select count(*) from cmp where live ->> 'verdict' is distinct from tbl ->> 'verdict'),
    'differences', (
        select coalesce(jsonb_agg(to_jsonb(d)), '[]'::jsonb) from (
            select scan_id, extension_id, finished_at, decision_version, coverage_version,
                   live ->> 'verdict'    as live_verdict,
                   live ->> 'authority'  as live_authority,
                   live ->  'reasons'    as live_reasons,
                   live ->  'overall'    as overall,
                   live ->  'security'   as security,
                   tbl  ->> 'verdict'    as table_verdict,
                   tbl  ->> 'deciding_row' as table_row,
                   tbl  ->  'reasons'    as table_reasons,
                   tbl  ->  'assessments' as table_assessments
            from cmp
            where live ->> 'verdict' is distinct from tbl ->> 'verdict'
            order by finished_at desc
            limit 200
        ) d)
)) as check_2;


-- ---------------------------------------------------------------------------
-- 3. Stored reports: how many hold the saved evidence a re-decision reads?
--    Reads scan_results. Counts only; no report content is returned.
-- ---------------------------------------------------------------------------
with s as (
    select
        (summary::text)::jsonb -> 'governance_bundle' as b,
        manifest is not null and manifest::text not in ('null', '{}', '') as has_manifest
    from scan_results
),
k as (
    select
        b, has_manifest,
        coalesce(b #>> '{decision,decision_version}', 'none') as decision_version,
        coalesce(b #>> '{scoring_v2,scoring_version}', 'none') as scoring_version,
        coalesce(b #>> '{decision,final_verdict}', b #>> '{scoring_v2,decision}', 'none') as verdict,
        (
            select coalesce(jsonb_agg(key), '[]'::jsonb)
            from unnest(array['signal_pack', 'facts', 'signals', 'store_listing', 'context', 'rule_results']) as key
            where b -> key is null or (b -> key)::text in ('null', '{}', '[]', '""')
        ) as missing
    from s
)
select jsonb_pretty(jsonb_build_object(
    'rows', (select count(*) from k),
    'with_bundle', (select count(*) from k where jsonb_typeof(b) = 'object'),
    'with_every_input', (
        select count(*) from k
        where jsonb_typeof(b) = 'object' and missing = '[]'::jsonb and has_manifest),
    'with_stored_table_record', (select count(*) from k where b -> 'decision_table' is not null),
    'missing_input', (
        select coalesce(jsonb_object_agg(key, n), '{}'::jsonb) from (
            select key, count(*) as n
            from k, jsonb_array_elements_text(missing) as key
            where jsonb_typeof(b) = 'object' group by 1) t),
    'without_manifest', (select count(*) from k where not has_manifest),
    'by_version', (
        select coalesce(jsonb_agg(to_jsonb(v)), '[]'::jsonb) from (
            select decision_version, scoring_version, verdict,
                   count(*) as reports,
                   count(*) filter (
                       where jsonb_typeof(b) = 'object' and missing = '[]'::jsonb and has_manifest
                   ) as with_every_input
            from k group by 1, 2, 3 order by 1 desc, 2 desc, 3
        ) v)
)) as check_3;
