begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 12 then
    raise exception 'AUTH schema must be at version 12 before applying constrained maintenance';
  end if;
end;
$$;

-- The runtime may request cleanup, but the database owner fixes which rows qualify. This prevents
-- a stolen runtime role from clearing live replay nonces, active throttles, or current sessions.
create or replace function auth_private.auth_cleanup_expired_runtime_state()
returns void
language plpgsql
security definer
set search_path = pg_catalog
as $$
begin
  delete from auth_private.auth_internal_request_nonces
    where expires_at < pg_catalog.now();
  delete from auth_private.auth_rate_limits
    where window_started_at < pg_catalog.now() - interval '1 day';
  delete from auth_private.auth_sessions
    where expires_at < pg_catalog.now() - interval '1 day'
       or revoked_at < pg_catalog.now() - interval '1 day';
end;
$$;

revoke all on function auth_private.auth_cleanup_expired_runtime_state()
  from public, auth_runtime, auth_app;
grant execute on function auth_private.auth_cleanup_expired_runtime_state()
  to auth_runtime;

revoke delete on auth_private.auth_sessions from auth_runtime, auth_app;
revoke delete on auth_private.auth_rate_limits from auth_runtime, auth_app;
revoke delete on auth_private.auth_internal_request_nonces from auth_runtime, auth_app;
revoke select (expires_at) on auth_private.auth_internal_request_nonces
  from auth_runtime, auth_app;

drop policy auth_runtime_internal_request_nonces_delete
  on auth_private.auth_internal_request_nonces;

create index auth_sessions_expires_cleanup_idx
  on auth_private.auth_sessions(expires_at);
create index auth_sessions_revoked_cleanup_idx
  on auth_private.auth_sessions(revoked_at) where revoked_at is not null;

update auth_private.auth_schema_metadata set version = 13 where singleton = true;

commit;
