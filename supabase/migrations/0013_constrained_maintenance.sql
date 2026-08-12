begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 12 then
    raise exception 'OATH schema must be at version 12 before applying constrained maintenance';
  end if;
end;
$$;

-- The runtime may request cleanup, but the database owner fixes which rows qualify. This prevents
-- a stolen runtime role from clearing live replay nonces, active throttles, or current sessions.
create or replace function oath_private.oath_cleanup_expired_runtime_state()
returns void
language plpgsql
security definer
set search_path = pg_catalog
as $$
begin
  delete from oath_private.oath_internal_request_nonces
    where expires_at < pg_catalog.now();
  delete from oath_private.oath_rate_limits
    where window_started_at < pg_catalog.now() - interval '1 day';
  delete from oath_private.oath_sessions
    where expires_at < pg_catalog.now() - interval '1 day'
       or revoked_at < pg_catalog.now() - interval '1 day';
end;
$$;

revoke all on function oath_private.oath_cleanup_expired_runtime_state()
  from public, oath_runtime, oath_app;
grant execute on function oath_private.oath_cleanup_expired_runtime_state()
  to oath_runtime;

revoke delete on oath_private.oath_sessions from oath_runtime, oath_app;
revoke delete on oath_private.oath_rate_limits from oath_runtime, oath_app;
revoke delete on oath_private.oath_internal_request_nonces from oath_runtime, oath_app;
revoke select (expires_at) on oath_private.oath_internal_request_nonces
  from oath_runtime, oath_app;

drop policy oath_runtime_internal_request_nonces_delete
  on oath_private.oath_internal_request_nonces;

create index oath_sessions_expires_cleanup_idx
  on oath_private.oath_sessions(expires_at);
create index oath_sessions_revoked_cleanup_idx
  on oath_private.oath_sessions(revoked_at) where revoked_at is not null;

update oath_private.oath_schema_metadata set version = 13 where singleton = true;

commit;
