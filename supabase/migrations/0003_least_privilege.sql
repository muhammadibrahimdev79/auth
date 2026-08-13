begin;

do $$
begin
  if (select version from public.auth_schema_metadata where singleton = true) is distinct from 2 then
    raise exception 'AUTH schema must be at version 2 before applying least-privilege migration';
  end if;
end;
$$;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'auth_runtime') then
    create role auth_runtime nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'auth_app') then
    create role auth_app login inherit connection limit 25 password null;
  end if;
end;
$$;

alter role auth_runtime nologin;
alter role auth_app login inherit connection limit 25;

do $$
begin
  if exists (
    select 1
    from pg_roles
    where rolname in ('auth_runtime', 'auth_app')
      and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls)
  ) then
    raise exception 'AUTH roles have unsafe privileges and cannot be used';
  end if;
end;
$$;

alter role auth_app set search_path = pg_catalog;
alter role auth_app set statement_timeout = '15s';
alter role auth_app set lock_timeout = '5s';
alter role auth_app set idle_in_transaction_session_timeout = '15s';

revoke create on schema public from public;
revoke all on schema public from auth_runtime, auth_app;
revoke all on all tables in schema public from auth_runtime, auth_app;
revoke all on all sequences in schema public from auth_runtime, auth_app;

grant usage on schema public to auth_runtime;
grant select on public.auth_schema_metadata to auth_runtime;
grant select, insert, update on public.auth_accounts to auth_runtime;
grant select, insert, update on public.auth_security_keys to auth_runtime;
grant select, insert, update on public.auth_recovery_credentials to auth_runtime;
grant select, insert, update, delete on public.auth_sessions to auth_runtime;
grant select, insert, update on public.auth_audit_events to auth_runtime;
grant select, insert on public.auth_billing_events to auth_runtime;
grant select, insert, update, delete on public.auth_rate_limits to auth_runtime;
grant usage, select on sequence public.auth_audit_events_event_id_seq to auth_runtime;

grant auth_runtime to auth_app;

create policy auth_runtime_schema_metadata on public.auth_schema_metadata
  for select to auth_runtime using (true);
create policy auth_runtime_accounts on public.auth_accounts
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_security_keys on public.auth_security_keys
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_recovery_credentials on public.auth_recovery_credentials
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_sessions on public.auth_sessions
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_audit_events on public.auth_audit_events
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_billing_events on public.auth_billing_events
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_rate_limits on public.auth_rate_limits
  for all to auth_runtime using (true) with check (true);

update public.auth_schema_metadata set version = 3 where singleton = true;

commit;
