begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 11 then
    raise exception 'OATH schema must be at version 11 before applying SELECT-column migration';
  end if;
end;
$$;

-- Replace table-wide reads with the exact columns referenced by runtime SELECT, UPDATE, DELETE,
-- ON CONFLICT, and RETURNING expressions. Future columns therefore remain unreadable by default.
revoke select on oath_private.oath_schema_metadata from oath_runtime, oath_app;
grant select (singleton, version)
  on oath_private.oath_schema_metadata to oath_runtime;

revoke select on oath_private.oath_accounts from oath_runtime, oath_app;
grant select (
  account_id, id_hash, id_fingerprint, id_key_version,
  security_code_hash, security_code_key_version,
  failed_auth_attempts, throttle_until,
  recovery_failed_attempts, recovery_throttle_until,
  billing_status, stripe_customer_id, stripe_subscription_id,
  created_at, checkout_generation, checkout_lease_expires_at,
  stripe_checkout_session_id
) on oath_private.oath_accounts to oath_runtime;

revoke select on oath_private.oath_security_keys from oath_runtime, oath_app;
grant select (
  key_id, account_id, security_key_hash, security_key_fingerprint,
  security_key_key_version, status, created_at
) on oath_private.oath_security_keys to oath_runtime;

revoke select on oath_private.oath_recovery_credentials from oath_runtime, oath_app;
grant select (
  recovery_id, account_id, recovery_key_hash,
  recovery_key_fingerprint, recovery_key_key_version, status
) on oath_private.oath_recovery_credentials to oath_runtime;

revoke select on oath_private.oath_sessions from oath_runtime, oath_app;
grant select (
  session_id, account_id, authenticating_key_id,
  token_fingerprint, expires_at, created_at, revoked_at
) on oath_private.oath_sessions to oath_runtime;

revoke select on oath_private.oath_audit_events from oath_runtime, oath_app;
grant select (
  event_id, account_id, event_type, occurred_at,
  previous_event_mac, event_mac, audit_key_version, metadata
) on oath_private.oath_audit_events to oath_runtime;

revoke select on oath_private.oath_billing_events from oath_runtime, oath_app;
-- ON CONFLICT (stripe_event_id) requires read access to its conflict target.
grant select (stripe_event_id)
  on oath_private.oath_billing_events to oath_runtime;

revoke select on oath_private.oath_rate_limits from oath_runtime, oath_app;
grant select (scope, client_fingerprint, window_started_at, attempts)
  on oath_private.oath_rate_limits to oath_runtime;

revoke select on oath_private.oath_internal_request_nonces from oath_runtime, oath_app;
-- DELETE ... WHERE expires_at < now() requires SELECT on the condition column.
grant select (expires_at)
  on oath_private.oath_internal_request_nonces to oath_runtime;

update oath_private.oath_schema_metadata set version = 12 where singleton = true;

commit;
