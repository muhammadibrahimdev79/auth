begin;

do $$
begin
  if (select version from public.oath_schema_metadata where singleton = true) is distinct from 3 then
    raise exception 'OATH schema must be at version 3 before applying private-schema migration';
  end if;
end;
$$;

create schema oath_private;
revoke all on schema oath_private from public;

alter table public.oath_schema_metadata set schema oath_private;
alter table public.oath_accounts set schema oath_private;
alter table public.oath_security_keys set schema oath_private;
alter table public.oath_recovery_credentials set schema oath_private;
alter table public.oath_sessions set schema oath_private;
alter table public.oath_audit_events set schema oath_private;
alter table public.oath_billing_events set schema oath_private;
alter table public.oath_rate_limits set schema oath_private;
alter function public.oath_set_updated_at() set schema oath_private;

revoke all on schema public from oath_runtime, oath_app;
grant usage on schema oath_private to oath_runtime;
revoke select, update on sequence oath_private.oath_audit_events_event_id_seq from oath_runtime;
grant usage on sequence oath_private.oath_audit_events_event_id_seq to oath_runtime;
revoke all on function oath_private.oath_set_updated_at() from public;
grant execute on function oath_private.oath_set_updated_at() to oath_runtime;

update oath_private.oath_schema_metadata set version = 4 where singleton = true;

commit;
