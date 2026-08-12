begin;

do $$
begin
  if (select version from public.oath_schema_metadata where singleton = true) is distinct from 2 then
    raise exception 'OATH schema must be at version 2 before applying least-privilege migration';
  end if;
end;
$$;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'oath_runtime') then
    create role oath_runtime
      nologin nosuperuser nocreatedb nocreaterole noreplication nobypassrls;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'oath_app') then
    create role oath_app
      login inherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls
      connection limit 25 password null;
  end if;
end;
$$;

alter role oath_runtime
  nologin nosuperuser nocreatedb nocreaterole noreplication nobypassrls;
alter role oath_app
  login inherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls
  connection limit 25;
alter role oath_app set search_path = pg_catalog;
alter role oath_app set statement_timeout = '15s';
alter role oath_app set lock_timeout = '5s';
alter role oath_app set idle_in_transaction_session_timeout = '15s';

revoke create on schema public from public;
revoke all on schema public from oath_runtime, oath_app;
revoke all on all tables in schema public from oath_runtime, oath_app;
revoke all on all sequences in schema public from oath_runtime, oath_app;

grant usage on schema public to oath_runtime;
grant select on public.oath_schema_metadata to oath_runtime;
grant select, insert, update on public.oath_accounts to oath_runtime;
grant select, insert, update on public.oath_security_keys to oath_runtime;
grant select, insert, update on public.oath_recovery_credentials to oath_runtime;
grant select, insert, update, delete on public.oath_sessions to oath_runtime;
grant select, insert, update on public.oath_audit_events to oath_runtime;
grant select, insert on public.oath_billing_events to oath_runtime;
grant select, insert, update, delete on public.oath_rate_limits to oath_runtime;
grant usage, select on sequence public.oath_audit_events_event_id_seq to oath_runtime;

grant oath_runtime to oath_app;

create policy oath_runtime_schema_metadata on public.oath_schema_metadata
  for select to oath_runtime using (true);
create policy oath_runtime_accounts on public.oath_accounts
  for all to oath_runtime using (true) with check (true);
create policy oath_runtime_security_keys on public.oath_security_keys
  for all to oath_runtime using (true) with check (true);
create policy oath_runtime_recovery_credentials on public.oath_recovery_credentials
  for all to oath_runtime using (true) with check (true);
create policy oath_runtime_sessions on public.oath_sessions
  for all to oath_runtime using (true) with check (true);
create policy oath_runtime_audit_events on public.oath_audit_events
  for all to oath_runtime using (true) with check (true);
create policy oath_runtime_billing_events on public.oath_billing_events
  for all to oath_runtime using (true) with check (true);
create policy oath_runtime_rate_limits on public.oath_rate_limits
  for all to oath_runtime using (true) with check (true);

update public.oath_schema_metadata set version = 3 where singleton = true;

commit;
