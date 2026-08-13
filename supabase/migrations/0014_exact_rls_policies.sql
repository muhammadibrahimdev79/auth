begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 13 then
    raise exception 'AUTH schema must be at version 13 before applying exact RLS policies';
  end if;
end;
$$;

-- Privileges and RLS are independent gates. Replace the original FOR ALL policies so both gates
-- express the same closed command set and a future privilege grant cannot activate DELETE.
drop policy auth_runtime_accounts on auth_private.auth_accounts;
create policy auth_runtime_accounts_select on auth_private.auth_accounts
  for select to auth_runtime using (true);
create policy auth_runtime_accounts_insert on auth_private.auth_accounts
  for insert to auth_runtime with check (true);
create policy auth_runtime_accounts_update on auth_private.auth_accounts
  for update to auth_runtime using (true) with check (true);

drop policy auth_runtime_security_keys on auth_private.auth_security_keys;
create policy auth_runtime_security_keys_select on auth_private.auth_security_keys
  for select to auth_runtime using (true);
create policy auth_runtime_security_keys_insert on auth_private.auth_security_keys
  for insert to auth_runtime with check (true);
create policy auth_runtime_security_keys_update on auth_private.auth_security_keys
  for update to auth_runtime using (true) with check (true);

drop policy auth_runtime_recovery_credentials on auth_private.auth_recovery_credentials;
create policy auth_runtime_recovery_credentials_select
  on auth_private.auth_recovery_credentials
  for select to auth_runtime using (true);
create policy auth_runtime_recovery_credentials_insert
  on auth_private.auth_recovery_credentials
  for insert to auth_runtime with check (true);
create policy auth_runtime_recovery_credentials_update
  on auth_private.auth_recovery_credentials
  for update to auth_runtime using (true) with check (true);

drop policy auth_runtime_sessions on auth_private.auth_sessions;
create policy auth_runtime_sessions_select on auth_private.auth_sessions
  for select to auth_runtime using (true);
create policy auth_runtime_sessions_insert on auth_private.auth_sessions
  for insert to auth_runtime with check (true);
create policy auth_runtime_sessions_update on auth_private.auth_sessions
  for update to auth_runtime using (true) with check (true);

drop policy auth_runtime_billing_events on auth_private.auth_billing_events;
create policy auth_runtime_billing_events_select on auth_private.auth_billing_events
  for select to auth_runtime using (true);
create policy auth_runtime_billing_events_insert on auth_private.auth_billing_events
  for insert to auth_runtime with check (true);

drop policy auth_runtime_rate_limits on auth_private.auth_rate_limits;
create policy auth_runtime_rate_limits_select on auth_private.auth_rate_limits
  for select to auth_runtime using (true);
create policy auth_runtime_rate_limits_insert on auth_private.auth_rate_limits
  for insert to auth_runtime with check (true);
create policy auth_runtime_rate_limits_update on auth_private.auth_rate_limits
  for update to auth_runtime using (true) with check (true);

update auth_private.auth_schema_metadata set version = 14 where singleton = true;

commit;
