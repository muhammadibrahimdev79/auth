begin;

do $$
begin
  if (select version from public.oath_schema_metadata where singleton = true) is distinct from 1 then
    raise exception 'OATH schema must be at version 1 before applying hardening migration';
  end if;
end;
$$;

alter table public.oath_security_keys
  add constraint oath_security_keys_status_timestamp_check
  check (
    (status = 'active' and banned_at is null)
    or (status = 'banned' and banned_at is not null)
  );

alter table public.oath_recovery_credentials
  add constraint oath_recovery_status_timestamp_check
  check (
    (status = 'active' and revoked_at is null)
    or (status = 'revoked' and revoked_at is not null)
  );

alter table public.oath_sessions
  add constraint oath_sessions_expiry_check check (expires_at > created_at);

alter table public.oath_rate_limits
  add constraint oath_rate_limit_scope_check check (scope in ('register', 'login', 'recovery')),
  add constraint oath_rate_limit_fingerprint_check check (client_fingerprint ~ '^[0-9a-f]{64}$');

create index oath_sessions_expiry_cleanup_idx
  on public.oath_sessions(expires_at);

create index oath_sessions_revoked_cleanup_idx
  on public.oath_sessions(revoked_at)
  where revoked_at is not null;

update public.oath_schema_metadata set version = 2 where singleton = true;

commit;
