begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 9 then
    raise exception 'OATH schema must be at version 9 before applying column-privilege migration';
  end if;
end;
$$;

-- Remove table-wide UPDATE authority, then grant only columns mutated by the security core.
revoke update on oath_private.oath_accounts from oath_runtime, oath_app;
grant update (
  id_hash, id_fingerprint, id_key_version,
  security_code_hash, security_code_key_version,
  failed_auth_attempts, throttle_until,
  recovery_failed_attempts, recovery_throttle_until,
  billing_status, stripe_customer_id, stripe_subscription_id,
  stripe_event_created_at, stripe_event_id,
  checkout_generation, checkout_lease_expires_at, stripe_checkout_session_id
) on oath_private.oath_accounts to oath_runtime;

revoke update on oath_private.oath_security_keys from oath_runtime, oath_app;
grant update (
  security_key_hash, security_key_fingerprint, security_key_key_version, status, banned_at
) on oath_private.oath_security_keys to oath_runtime;

revoke update on oath_private.oath_recovery_credentials from oath_runtime, oath_app;
grant update (status, revoked_at)
  on oath_private.oath_recovery_credentials to oath_runtime;

revoke update on oath_private.oath_sessions from oath_runtime, oath_app;
grant update (revoked_at) on oath_private.oath_sessions to oath_runtime;

revoke update on oath_private.oath_rate_limits from oath_runtime, oath_app;
grant update (window_started_at, attempts) on oath_private.oath_rate_limits to oath_runtime;

-- Every scope is a closed protocol value. Adding code that uses a new scope requires a migration,
-- preventing misspellings from silently creating ineffective independent counters.
alter table oath_private.oath_rate_limits
  drop constraint oath_rate_limit_scope_check,
  add constraint oath_rate_limit_scope_check check (scope in (
    'register', 'login', 'recovery', 'signed_source', 'account_read',
    'security_key_mutation', 'security_code_mutation',
    'billing_checkout', 'billing_checkout_finalize', 'billing_portal'
  ));

update oath_private.oath_schema_metadata set version = 10 where singleton = true;

commit;
