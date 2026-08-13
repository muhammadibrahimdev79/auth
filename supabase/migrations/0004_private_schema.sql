begin;

do $$
begin
  if (select version from public.auth_schema_metadata where singleton = true) is distinct from 3 then
    raise exception 'AUTH schema must be at version 3 before applying private-schema migration';
  end if;
end;
$$;

create schema auth_private;
revoke all on schema auth_private from public;

alter table public.auth_schema_metadata set schema auth_private;
alter table public.auth_accounts set schema auth_private;
alter table public.auth_security_keys set schema auth_private;
alter table public.auth_recovery_credentials set schema auth_private;
alter table public.auth_sessions set schema auth_private;
alter table public.auth_audit_events set schema auth_private;
alter table public.auth_billing_events set schema auth_private;
alter table public.auth_rate_limits set schema auth_private;
alter function public.auth_set_updated_at() set schema auth_private;

revoke all on schema public from auth_runtime, auth_app;
grant usage on schema auth_private to auth_runtime;
revoke select, update on sequence auth_private.auth_audit_events_event_id_seq from auth_runtime;
grant usage on sequence auth_private.auth_audit_events_event_id_seq to auth_runtime;
revoke all on function auth_private.auth_set_updated_at() from public;
grant execute on function auth_private.auth_set_updated_at() to auth_runtime;

update auth_private.auth_schema_metadata set version = 4 where singleton = true;

commit;
