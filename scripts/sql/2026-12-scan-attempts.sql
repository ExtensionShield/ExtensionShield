-- Apply on Supabase before enabling persisted status for store rescans.
-- Attempt status is independent of the last successful report and scan history.
create table if not exists public.scan_attempts (
    attempt_id text primary key,
    extension_id text not null,
    status text not null check (status in ('running', 'completed', 'failed')),
    lease_expires_at timestamptz not null,
    error text,
    error_code integer
);

create unique index if not exists scan_attempts_running_extension
    on public.scan_attempts (extension_id) where status = 'running';

alter table public.scan_attempts enable row level security;
revoke all on public.scan_attempts from public, anon, authenticated;
grant select, insert, update on public.scan_attempts to service_role;

create or replace function public.claim_scan_attempt(
    p_extension_id text, p_attempt_id text, p_lease_seconds integer
) returns text language plpgsql set search_path = public as $$
declare
    active_id text;
    claim_time timestamptz;
begin
    perform pg_advisory_xact_lock(hashtextextended(p_extension_id, 962536));
    claim_time := clock_timestamp();

    update public.scan_attempts
        set status = 'failed', error = 'The scan was interrupted. Please try again.'
        where extension_id = p_extension_id and status = 'running'
            and lease_expires_at <= claim_time;

    select attempt_id into active_id from public.scan_attempts
        where extension_id = p_extension_id and status = 'running' for update;
    if found then
        return active_id;
    end if;

    insert into public.scan_attempts (attempt_id, extension_id, status, lease_expires_at)
        values (p_attempt_id, p_extension_id, 'running',
            claim_time + make_interval(secs => p_lease_seconds));
    return p_attempt_id;
end
$$;

revoke all on function public.claim_scan_attempt(text, text, integer) from public, anon, authenticated;
grant execute on function public.claim_scan_attempt(text, text, integer) to service_role;
