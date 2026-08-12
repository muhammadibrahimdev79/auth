begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 13 then
    raise exception 'OATH schema must be at version 13 before applying exact RLS policies';
  end if;
end;
$$;

-- Privileges and RLS are independent gates. Replace the original FOR ALL policies so both gates
-- express the same closed command set and a future privilege grant cannot activate DELETE.
drop policy oath_runtime_accounts on oath_private.oath_accounts;
create policy oath_runtime_accounts_select on oath_private.oath_accounts
  for select to oath_runtime using (true);
create policy oath_runtime_accounts_insert on oath_private.oath_accounts
  for insert to oath_runtime with check (true);
create policy oath_runtime_accounts_update on oath_private.oath_accounts
  for update to oath_runtime using (true) with check (true);

drop policy oath_runtime_security_keys on oath_private.oath_security_keys;
create policy oath_runtime_security_keys_select on oath_private.oath_security_keys
  for select to oath_runtime using (true);
create policy oath_runtime_security_keys_insert on oath_private.oath_security_keys
  for insert to oath_runtime with check (true);
create policy oath_runtime_security_keys_update on oath_private.oath_security_keys
  for update to oath_runtime using (true) with check (true);

drop policy oath_runtime_recovery_credentials on oath_private.oath_recovery_credentials;
create policy oath_runtime_recovery_credentials_select
  on oath_private.oath_recovery_credentials
  for select to oath_runtime using (true);
create policy oath_runtime_recovery_credentials_insert
  on oath_private.oath_recovery_credentials
  for insert to oath_runtime with check (true);
create policy oath_runtime_recovery_credentials_update
  on oath_private.oath_recovery_credentials
  for update to oath_runtime using (true) with check (true);

drop policy oath_runtime_sessions on oath_private.oath_sessions;
create policy oath_runtime_sessions_select on oath_private.oath_sessions
  for select to oath_runtime using (true);
create policy oath_runtime_sessions_insert on oath_private.oath_sessions
  for insert to oath_runtime with check (true);
create policy oath_runtime_sessions_update on oath_private.oath_sessions
  for update to oath_runtime using (true) with check (true);

drop policy oath_runtime_billing_events on oath_private.oath_billing_events;
create policy oath_runtime_billing_events_select on oath_private.oath_billing_events
  for select to oath_runtime using (true);
create policy oath_runtime_billing_events_insert on oath_private.oath_billing_events
  for insert to oath_runtime with check (true);

drop policy oath_runtime_rate_limits on oath_private.oath_rate_limits;
create policy oath_runtime_rate_limits_select on oath_private.oath_rate_limits
  for select to oath_runtime using (true);
create policy oath_runtime_rate_limits_insert on oath_private.oath_rate_limits
  for insert to oath_runtime with check (true);
create policy oath_runtime_rate_limits_update on oath_private.oath_rate_limits
  for update to oath_runtime using (true) with check (true);

update oath_private.oath_schema_metadata set version = 14 where singleton = true;

commit;
