begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 10 then
    raise exception 'OATH schema must be at version 10 before applying INSERT-column migration';
  end if;
end;
$$;

-- Remove table-wide INSERT authority. Defaults and immutable lifecycle fields remain database-owned;
-- the runtime can provide only the columns present in its parameterized INSERT statements.
revoke insert on oath_private.oath_accounts from oath_runtime, oath_app;
grant insert (
  account_id, id_hash, id_fingerprint, id_key_version,
  security_code_hash, security_code_key_version
) on oath_private.oath_accounts to oath_runtime;

revoke insert on oath_private.oath_security_keys from oath_runtime, oath_app;
grant insert (
  key_id, account_id, security_key_hash,
  security_key_fingerprint, security_key_key_version
) on oath_private.oath_security_keys to oath_runtime;

revoke insert on oath_private.oath_recovery_credentials from oath_runtime, oath_app;
grant insert (
  account_id, recovery_key_hash, recovery_key_fingerprint, recovery_key_key_version
) on oath_private.oath_recovery_credentials to oath_runtime;

revoke insert on oath_private.oath_sessions from oath_runtime, oath_app;
grant insert (account_id, authenticating_key_id, token_fingerprint, expires_at)
  on oath_private.oath_sessions to oath_runtime;

revoke insert on oath_private.oath_audit_events from oath_runtime, oath_app;
grant insert (
  event_id, account_id, event_type, occurred_at,
  previous_event_mac, event_mac, audit_key_version, metadata
) on oath_private.oath_audit_events to oath_runtime;

revoke insert on oath_private.oath_billing_events from oath_runtime, oath_app;
grant insert (
  stripe_event_id, account_id, stripe_created_at,
  stripe_subscription_id, checkout_generation
) on oath_private.oath_billing_events to oath_runtime;

revoke insert on oath_private.oath_rate_limits from oath_runtime, oath_app;
grant insert (scope, client_fingerprint)
  on oath_private.oath_rate_limits to oath_runtime;

revoke insert on oath_private.oath_internal_request_nonces from oath_runtime, oath_app;
grant insert (nonce_fingerprint, expires_at)
  on oath_private.oath_internal_request_nonces to oath_runtime;

update oath_private.oath_schema_metadata set version = 11 where singleton = true;

commit;
