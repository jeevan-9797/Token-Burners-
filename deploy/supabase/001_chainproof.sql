-- Apply only after review, using the database migration administrator.
begin;

create role chainproof_writer nologin nosuperuser nobypassrls;
create schema chainproof;
revoke all on schema chainproof from public;
grant usage on schema chainproof to chainproof_writer;

create table chainproof.reports (
    scan_id uuid primary key,
    owner_id uuid not null references auth.users(id) on delete cascade,
    created_at timestamptz not null default now(),
    report jsonb not null,
    constraint report_size check (octet_length(report::text) <= 262144),
    constraint report_identity check (
        report ? 'scan_id' and report->>'scan_id' = scan_id::text
    )
);
create index reports_owner_recent on chainproof.reports (owner_id, created_at desc, scan_id desc);
create index reports_expiration on chainproof.reports (created_at);
alter table chainproof.reports enable row level security;
alter table chainproof.reports force row level security;
create policy owner_reports on chainproof.reports
    for all to chainproof_writer
    using (owner_id = nullif(current_setting('chainproof.owner', true), '')::uuid)
    with check (owner_id = nullif(current_setting('chainproof.owner', true), '')::uuid);
grant select, insert on chainproof.reports to chainproof_writer;

create table chainproof.scan_leases (
    id uuid primary key,
    owner_id uuid not null,
    started_at timestamptz not null,
    expires_at timestamptz not null,
    finished_at timestamptz
);
create index leases_by_owner on chainproof.scan_leases (owner_id, started_at);

create function chainproof.reserve_scan(lease uuid) returns boolean
language plpgsql security definer set search_path = pg_catalog
as $$
declare
    actor uuid := nullif(current_setting('chainproof.owner', true), '')::uuid;
    stamp timestamptz;
begin
    if actor is null then return false; end if;
    -- One transaction lock serializes quota decisions across all function instances.
    perform pg_advisory_xact_lock(229143519, 1);
    stamp := clock_timestamp();
    delete from chainproof.reports where created_at <= stamp - interval '30 days';
    delete from chainproof.scan_leases where started_at <= stamp - interval '24 hours';
    if (select count(*) from chainproof.scan_leases) >= 24
       or (select count(*) from chainproof.scan_leases
           where owner_id = actor) >= 4
       or exists (select 1 from chainproof.scan_leases
                  where owner_id = actor and started_at > stamp - interval '1 minute')
       or (select count(*) from chainproof.scan_leases
           where finished_at is null and expires_at > stamp) >= 2
       or exists (select 1 from chainproof.scan_leases
                  where owner_id = actor and finished_at is null and expires_at > stamp)
    then
        return false;
    end if;
    insert into chainproof.scan_leases (id, owner_id, started_at, expires_at)
    values (lease, actor, stamp, stamp + interval '3 minutes');
    return true;
end;
$$;

create function chainproof.finish_scan(lease uuid) returns void
language sql security definer set search_path = pg_catalog
as $$
    update chainproof.scan_leases set finished_at = clock_timestamp()
    where id = lease and owner_id = nullif(current_setting('chainproof.owner', true), '')::uuid
      and finished_at is null;
$$;

revoke all on function chainproof.reserve_scan(uuid) from public;
revoke all on function chainproof.finish_scan(uuid) from public;
grant execute on function chainproof.reserve_scan(uuid) to chainproof_writer;
grant execute on function chainproof.finish_scan(uuid) to chainproof_writer;

-- An administrator may also schedule this for projects that receive no new scans.
-- The app can neither call this directly nor read expired reports.
create function chainproof.purge_expired_reports() returns bigint
language plpgsql set search_path = pg_catalog
as $$
declare deleted bigint;
begin
    delete from chainproof.reports where created_at <= now() - interval '30 days';
    get diagnostics deleted = row_count;
    return deleted;
end;
$$;
revoke all on function chainproof.purge_expired_reports() from public;

commit;
