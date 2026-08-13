begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 11 then
    raise exception 'AUTH schema must be at version 11 before applying SELECT-column migration';
  end if;
end;
$$;

-- Replace table-wide reads with the exact columns referenced by runtime SELECT, UPDATE, DELETE,
-- ON CONFLICT, and RETURNING expressions. Future columns therefore remain unreadable by default.
revoke select on auth_private.auth_schema_metadata from auth_runtime, auth_app;
grant select (singleton, version)
  on auth_private.auth_schema_metadata to auth_runtime;

revoke select on auth_private.auth_accounts from auth_runtime, auth_app;
grant select (
  account_id, id_hash, id_fingerprint, id_key_version,
  security_code_hash, security_code_key_version,
  failed_auth_attempts, throttle_until,
  recovery_failed_attempts, recovery_throttle_until,
  billing_status, stripe_customer_id, stripe_subscription_id,
  created_at, checkout_generation, checkout_lease_expires_at,
  stripe_checkout_session_id
) on auth_private.auth_accounts to auth_runtime;

revoke select on auth_private.auth_security_keys from auth_runtime, auth_app;
grant select (
  key_id, account_id, security_key_hash, security_key_fingerprint,
  security_key_key_version, status, created_at
) on auth_private.auth_security_keys to auth_runtime;

revoke select on auth_private.auth_recovery_credentials from auth_runtime, auth_app;
grant select (
  recovery_id, account_id, recovery_key_hash,
  recovery_key_fingerprint, recovery_key_key_version, status
) on auth_private.auth_recovery_credentials to auth_runtime;

revoke select on auth_private.auth_sessions from auth_runtime, auth_app;
grant select (
  session_id, account_id, authenticating_key_id,
  token_fingerprint, expires_at, created_at, revoked_at
) on auth_private.auth_sessions to auth_runtime;

revoke select on auth_private.auth_audit_events from auth_runtime, auth_app;
grant select (
  event_id, account_id, event_type, occurred_at,
  previous_event_mac, event_mac, audit_key_version, metadata
) on auth_private.auth_audit_events to auth_runtime;

revoke select on auth_private.auth_billing_events from auth_runtime, auth_app;
-- ON CONFLICT (stripe_event_id) requires read access to its conflict target.
grant select (stripe_event_id)
  on auth_private.auth_billing_events to auth_runtime;

revoke select on auth_private.auth_rate_limits from auth_runtime, auth_app;
grant select (scope, client_fingerprint, window_started_at, attempts)
  on auth_private.auth_rate_limits to auth_runtime;

revoke select on auth_private.auth_internal_request_nonces from auth_runtime, auth_app;
-- DELETE ... WHERE expires_at < now() requires SELECT on the condition column.
grant select (expires_at)
  on auth_private.auth_internal_request_nonces to auth_runtime;

update auth_private.auth_schema_metadata set version = 12 where singleton = true;

commit;
