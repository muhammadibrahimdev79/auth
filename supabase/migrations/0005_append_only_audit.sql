begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 4 then
    raise exception 'AUTH schema must be at version 4 before applying append-only audit migration';
  end if;
end;
$$;

alter table auth_private.auth_accounts
  add constraint auth_accounts_id_fingerprint_format_check
    check (id_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint auth_accounts_id_hash_format_check
    check (char_length(id_hash) between 80 and 1024 and left(id_hash, 10) = '$argon2id$'),
  add constraint auth_accounts_code_hash_format_check
    check (char_length(security_code_hash) between 80 and 1024 and left(security_code_hash, 10) = '$argon2id$'),
  add constraint auth_accounts_stripe_id_length_check
    check ((stripe_customer_id is null or char_length(stripe_customer_id) between 1 and 255)
       and (stripe_subscription_id is null or char_length(stripe_subscription_id) between 1 and 255));

alter table auth_private.auth_security_keys
  add constraint auth_security_keys_fingerprint_format_check
    check (security_key_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint auth_security_keys_hash_format_check
    check (char_length(security_key_hash) between 80 and 1024 and left(security_key_hash, 10) = '$argon2id$');

alter table auth_private.auth_recovery_credentials
  add constraint auth_recovery_fingerprint_format_check
    check (recovery_key_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint auth_recovery_hash_format_check
    check (char_length(recovery_key_hash) between 80 and 1024 and left(recovery_key_hash, 10) = '$argon2id$');

alter table auth_private.auth_sessions
  add constraint auth_sessions_fingerprint_format_check
    check (token_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint auth_sessions_revocation_time_check
    check (revoked_at is null or revoked_at >= created_at);

alter table auth_private.auth_audit_events
  add constraint auth_audit_event_id_positive_check
    check (event_id > 0),
  add constraint auth_audit_event_type_format_check
    check (event_type ~ '^[a-z0-9_]{1,64}$'),
  add constraint auth_audit_previous_mac_format_check
    check (previous_event_mac = 'GENESIS' or previous_event_mac ~ '^[0-9a-f]{64}$'),
  add constraint auth_audit_event_mac_format_check
    check (event_mac ~ '^[0-9a-f]{64}$'),
  add constraint auth_audit_metadata_object_check
    check (jsonb_typeof(metadata) = 'object');

alter table auth_private.auth_billing_events
  add constraint auth_billing_event_id_length_check
    check (char_length(stripe_event_id) between 1 and 255),
  add constraint auth_billing_event_timestamp_check
    check (stripe_created_at > 0);

revoke update on auth_private.auth_audit_events from auth_runtime;
drop policy auth_runtime_audit_events on auth_private.auth_audit_events;
create policy auth_runtime_audit_events_select on auth_private.auth_audit_events
  for select to auth_runtime using (true);
create policy auth_runtime_audit_events_insert on auth_private.auth_audit_events
  for insert to auth_runtime with check (true);

update auth_private.auth_schema_metadata set version = 5 where singleton = true;

commit;
