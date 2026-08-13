begin;

do $$
begin
  if (select version from public.auth_schema_metadata where singleton = true) is distinct from 1 then
    raise exception 'AUTH schema must be at version 1 before applying hardening migration';
  end if;
end;
$$;

alter table public.auth_security_keys
  add constraint auth_security_keys_status_timestamp_check
  check (
    (status = 'active' and banned_at is null)
    or (status = 'banned' and banned_at is not null)
  );

alter table public.auth_recovery_credentials
  add constraint auth_recovery_status_timestamp_check
  check (
    (status = 'active' and revoked_at is null)
    or (status = 'revoked' and revoked_at is not null)
  );

alter table public.auth_sessions
  add constraint auth_sessions_expiry_check check (expires_at > created_at);

alter table public.auth_rate_limits
  add constraint auth_rate_limit_scope_check check (scope in ('register', 'login', 'recovery')),
  add constraint auth_rate_limit_fingerprint_check check (client_fingerprint ~ '^[0-9a-f]{64}$');

create index auth_sessions_expiry_cleanup_idx
  on public.auth_sessions(expires_at);

create index auth_sessions_revoked_cleanup_idx
  on public.auth_sessions(revoked_at)
  where revoked_at is not null;

update public.auth_schema_metadata set version = 2 where singleton = true;

commit;
