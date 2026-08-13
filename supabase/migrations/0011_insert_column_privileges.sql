begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 10 then
    raise exception 'AUTH schema must be at version 10 before applying INSERT-column migration';
  end if;
end;
$$;

-- Remove table-wide INSERT authority. Defaults and immutable lifecycle fields remain database-owned;
-- the runtime can provide only the columns present in its parameterized INSERT statements.
revoke insert on auth_private.auth_accounts from auth_runtime, auth_app;
grant insert (
  account_id, id_hash, id_fingerprint, id_key_version,
  security_code_hash, security_code_key_version
) on auth_private.auth_accounts to auth_runtime;

revoke insert on auth_private.auth_security_keys from auth_runtime, auth_app;
grant insert (
  key_id, account_id, security_key_hash,
  security_key_fingerprint, security_key_key_version
) on auth_private.auth_security_keys to auth_runtime;

revoke insert on auth_private.auth_recovery_credentials from auth_runtime, auth_app;
grant insert (
  account_id, recovery_key_hash, recovery_key_fingerprint, recovery_key_key_version
) on auth_private.auth_recovery_credentials to auth_runtime;

revoke insert on auth_private.auth_sessions from auth_runtime, auth_app;
grant insert (account_id, authenticating_key_id, token_fingerprint, expires_at)
  on auth_private.auth_sessions to auth_runtime;

revoke insert on auth_private.auth_audit_events from auth_runtime, auth_app;
grant insert (
  event_id, account_id, event_type, occurred_at,
  previous_event_mac, event_mac, audit_key_version, metadata
) on auth_private.auth_audit_events to auth_runtime;

revoke insert on auth_private.auth_billing_events from auth_runtime, auth_app;
grant insert (
  stripe_event_id, account_id, stripe_created_at,
  stripe_subscription_id, checkout_generation
) on auth_private.auth_billing_events to auth_runtime;

revoke insert on auth_private.auth_rate_limits from auth_runtime, auth_app;
grant insert (scope, client_fingerprint)
  on auth_private.auth_rate_limits to auth_runtime;

revoke insert on auth_private.auth_internal_request_nonces from auth_runtime, auth_app;
grant insert (nonce_fingerprint, expires_at)
  on auth_private.auth_internal_request_nonces to auth_runtime;

update auth_private.auth_schema_metadata set version = 11 where singleton = true;

commit;
