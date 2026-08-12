begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 4 then
    raise exception 'OATH schema must be at version 4 before applying append-only audit migration';
  end if;
end;
$$;

alter table oath_private.oath_accounts
  add constraint oath_accounts_id_fingerprint_format_check
    check (id_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint oath_accounts_id_hash_format_check
    check (char_length(id_hash) between 80 and 1024 and left(id_hash, 10) = '$argon2id$'),
  add constraint oath_accounts_code_hash_format_check
    check (char_length(security_code_hash) between 80 and 1024 and left(security_code_hash, 10) = '$argon2id$'),
  add constraint oath_accounts_stripe_id_length_check
    check ((stripe_customer_id is null or char_length(stripe_customer_id) between 1 and 255)
       and (stripe_subscription_id is null or char_length(stripe_subscription_id) between 1 and 255));

alter table oath_private.oath_security_keys
  add constraint oath_security_keys_fingerprint_format_check
    check (security_key_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint oath_security_keys_hash_format_check
    check (char_length(security_key_hash) between 80 and 1024 and left(security_key_hash, 10) = '$argon2id$');

alter table oath_private.oath_recovery_credentials
  add constraint oath_recovery_fingerprint_format_check
    check (recovery_key_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint oath_recovery_hash_format_check
    check (char_length(recovery_key_hash) between 80 and 1024 and left(recovery_key_hash, 10) = '$argon2id$');

alter table oath_private.oath_sessions
  add constraint oath_sessions_fingerprint_format_check
    check (token_fingerprint ~ '^[0-9a-f]{64}$'),
  add constraint oath_sessions_revocation_time_check
    check (revoked_at is null or revoked_at >= created_at);

alter table oath_private.oath_audit_events
  add constraint oath_audit_event_id_positive_check
    check (event_id > 0),
  add constraint oath_audit_event_type_format_check
    check (event_type ~ '^[a-z0-9_]{1,64}$'),
  add constraint oath_audit_previous_mac_format_check
    check (previous_event_mac = 'GENESIS' or previous_event_mac ~ '^[0-9a-f]{64}$'),
  add constraint oath_audit_event_mac_format_check
    check (event_mac ~ '^[0-9a-f]{64}$'),
  add constraint oath_audit_metadata_object_check
    check (jsonb_typeof(metadata) = 'object');

alter table oath_private.oath_billing_events
  add constraint oath_billing_event_id_length_check
    check (char_length(stripe_event_id) between 1 and 255),
  add constraint oath_billing_event_timestamp_check
    check (stripe_created_at > 0);

revoke update on oath_private.oath_audit_events from oath_runtime;
drop policy oath_runtime_audit_events on oath_private.oath_audit_events;
create policy oath_runtime_audit_events_select on oath_private.oath_audit_events
  for select to oath_runtime using (true);
create policy oath_runtime_audit_events_insert on oath_private.oath_audit_events
  for insert to oath_runtime with check (true);

update oath_private.oath_schema_metadata set version = 5 where singleton = true;

commit;
