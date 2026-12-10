-- Append-only scan history and the current-report pointer (Supabase / Postgres).
--
-- Additive: creates four tables and three functions, touches nothing that exists.
-- Until this is applied the API keeps working and simply records no history.
-- Mirrors SQLITE_SCHEMA in src/extension_shield/api/scan_history.py.

create table if not exists scan_artifacts (
    artifact_id text primary key,
    file_sha256 text not null,
    payload_sha256 text not null,
    container text not null,
    size_bytes bigint,
    key_id text,
    signature text not null,
    version text,
    parent_artifact_id text,
    first_seen_at timestamptz not null default now()
);
create index if not exists idx_scan_artifacts_key on scan_artifacts (key_id);

create table if not exists scan_records (
    scan_id text primary key,
    subject text not null,
    extension_id text not null,
    artifact_id text,
    source text,
    user_id text,
    status text,
    verdict text,
    score integer,
    scoring_version text,
    decision_version text,
    coverage_version integer,
    started_at text not null,
    finished_at text not null,
    order_key text not null,
    pointer_outcome text not null,
    result jsonb not null,
    shadow jsonb
);
-- Practice-mode decisions (scoring/shadow.py). Never read by the API.
alter table scan_records add column if not exists shadow jsonb;
create index if not exists idx_scan_records_subject on scan_records (subject, order_key);

create table if not exists current_reports (
    subject text primary key,
    scan_id text not null,
    order_key text not null,
    updated_at timestamptz not null default now()
);

create table if not exists allow_floor (
    id integer primary key check (id = 1),
    decision_version text not null,
    coverage_version integer not null,
    updated_at timestamptz not null default now()
);

-- Only the service role reads or writes these. No policies are defined.
alter table scan_artifacts enable row level security;
alter table scan_records enable row level security;
alter table current_reports enable row level security;
alter table allow_floor enable row level security;

-- '2.2.4' -> {2,2,4}. Anything unreadable sorts lowest.
create or replace function scan_version_parts(v text) returns integer[]
language sql immutable as $$
    select case
        when v is not null and btrim(v) ~ '^[0-9]+(\.[0-9]+)*$'
            then string_to_array(btrim(v), '.')::integer[]
        else '{}'::integer[]
    end
$$;

-- Raise the floor to at least these versions. It never goes down.
create or replace function raise_allow_floor(p_decision_version text, p_coverage_version integer)
returns jsonb language plpgsql as $$
declare
    floor_row allow_floor%rowtype;
begin
    perform pg_advisory_xact_lock(hashtext('allow_floor'));
    select * into floor_row from allow_floor where id = 1;
    if not found then
        insert into allow_floor (id, decision_version, coverage_version)
        values (1, p_decision_version, p_coverage_version)
        returning * into floor_row;
    else
        update allow_floor set
            decision_version = case
                when scan_version_parts(p_decision_version) > scan_version_parts(decision_version)
                    then p_decision_version else decision_version end,
            coverage_version = greatest(coverage_version, p_coverage_version),
            updated_at = now()
        where id = 1
        returning * into floor_row;
    end if;
    return jsonb_build_object(
        'decision_version', floor_row.decision_version,
        'coverage_version', floor_row.coverage_version
    );
end
$$;

-- Append one scan and move the pointer if this scan should be current.
create or replace function record_scan(p jsonb) returns jsonb
language plpgsql as $$
declare
    art jsonb := p -> 'artifact';
    art_version text := p ->> 'artifact_version';
    parent text;
    floor_row allow_floor%rowtype;
    outcome text;
    moved integer;
    v_coverage integer := (p ->> 'coverage_version')::integer;
begin
    -- One writer per subject at a time.
    perform pg_advisory_xact_lock(hashtext(p ->> 'subject'));

    if art is not null and jsonb_typeof(art) = 'object' and art ->> 'artifact_id' is not null
       and not exists (select 1 from scan_artifacts where artifact_id = art ->> 'artifact_id')
    then
        -- A parent is the latest earlier version signed by the same key. Without a
        -- verified signature the id is only a claim, so there is no link.
        if art ->> 'signature' = 'verified' and art ->> 'key_id' is not null
           and scan_version_parts(art_version) <> '{}'
        then
            select a.artifact_id into parent
            from scan_artifacts a
            where a.key_id = art ->> 'key_id'
              and a.signature = 'verified'
              and scan_version_parts(a.version) <> '{}'
              and scan_version_parts(a.version) < scan_version_parts(art_version)
            order by scan_version_parts(a.version) desc
            limit 1;
        end if;
        insert into scan_artifacts (
            artifact_id, file_sha256, payload_sha256, container, size_bytes,
            key_id, signature, version, parent_artifact_id
        ) values (
            art ->> 'artifact_id', art ->> 'file_sha256', art ->> 'payload_sha256',
            art ->> 'container', (art ->> 'size_bytes')::bigint,
            art ->> 'key_id', coalesce(art ->> 'signature', 'none'), art_version, parent
        )
        on conflict (artifact_id) do nothing;
    end if;

    select * into floor_row from allow_floor where id = 1;

    if p ->> 'status' is distinct from 'completed' then
        outcome := 'not_completed';
    elsif p ->> 'verdict' = 'ALLOW' and floor_row.id is not null and (
        scan_version_parts(p ->> 'decision_version') < scan_version_parts(floor_row.decision_version)
        or v_coverage is null
        or v_coverage < floor_row.coverage_version
    ) then
        outcome := 'below_allow_floor';
    else
        insert into current_reports (subject, scan_id, order_key)
        values (p ->> 'subject', p ->> 'scan_id', p ->> 'order_key')
        on conflict (subject) do update set
            scan_id = excluded.scan_id,
            order_key = excluded.order_key,
            updated_at = now()
        where excluded.order_key > current_reports.order_key;
        get diagnostics moved = row_count;
        outcome := case when moved > 0 then 'advanced' else 'kept_newer' end;
    end if;

    insert into scan_records (
        scan_id, subject, extension_id, artifact_id, source, user_id, status,
        verdict, score, scoring_version, decision_version, coverage_version,
        started_at, finished_at, order_key, pointer_outcome, result, shadow
    ) values (
        p ->> 'scan_id', p ->> 'subject', p ->> 'extension_id', art ->> 'artifact_id',
        p ->> 'source', p ->> 'user_id', p ->> 'status',
        p ->> 'verdict', (p ->> 'score')::integer, p ->> 'scoring_version',
        p ->> 'decision_version', v_coverage,
        p ->> 'started_at', p ->> 'finished_at', p ->> 'order_key', outcome,
        coalesce(p -> 'result', '{}'::jsonb),
        nullif(p -> 'shadow', 'null'::jsonb)
    );

    return jsonb_build_object(
        'scan_id', p ->> 'scan_id',
        'subject', p ->> 'subject',
        'pointer', outcome,
        'verdict', p ->> 'verdict'
    );
end
$$;

revoke all on function raise_allow_floor(text, integer) from public, anon, authenticated;
revoke all on function record_scan(jsonb) from public, anon, authenticated;
