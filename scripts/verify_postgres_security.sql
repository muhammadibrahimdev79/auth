do $$
declare
  private_table_count integer;
  public_table_count integer;
  rls_table_count integer;
  unexpected_memberships integer;
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 8 then
    raise exception 'unexpected OATH schema version';
  end if;

  select count(*) into private_table_count
  from pg_tables
  where schemaname = 'oath_private' and tablename like 'oath\_%' escape '\';
  if private_table_count <> 9 then
    raise exception 'expected 9 private OATH tables, found %', private_table_count;
  end if;

  select count(*) into public_table_count
  from pg_tables
  where schemaname = 'public' and tablename like 'oath\_%' escape '\';
  if public_table_count <> 0 then
    raise exception 'OATH tables remain exposed in the public schema';
  end if;

  select count(*) into rls_table_count
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'oath_private' and c.relkind = 'r' and c.relrowsecurity;
  if rls_table_count <> 9 then
    raise exception 'RLS is not enabled on every private OATH table';
  end if;

  if not pg_has_role('oath_app', 'oath_runtime', 'member') then
    raise exception 'oath_app is not a member of oath_runtime';
  end if;
  select count(*) into unexpected_memberships
  from pg_roles candidate
  where pg_has_role('oath_app', candidate.oid, 'member')
    and candidate.rolname not in ('oath_app', 'oath_runtime');
  if unexpected_memberships <> 0 then
    raise exception 'oath_app has unexpected role memberships';
  end if;

  if exists (
    select 1 from pg_roles
    where rolname = 'oath_app'
      and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls
           or not rolcanlogin or rolconnlimit < 1 or rolconnlimit > 25)
  ) then
    raise exception 'oath_app has unsafe role attributes';
  end if;
  if exists (
    select 1 from pg_roles
    where rolname = 'oath_runtime'
      and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls or rolcanlogin)
  ) then
    raise exception 'oath_runtime has unsafe role attributes';
  end if;

  if not has_schema_privilege('oath_app', 'oath_private', 'USAGE')
     or has_schema_privilege('oath_app', 'oath_private', 'CREATE')
     or has_schema_privilege('oath_app', 'public', 'CREATE') then
    raise exception 'oath_app schema privileges are unsafe';
  end if;

  if exists (
    select 1
    from (values
      ('oath_schema_metadata',       true,  false, false, false, false, false, false),
      ('oath_accounts',              true,  true,  true,  false, false, false, false),
      ('oath_security_keys',         true,  true,  true,  false, false, false, false),
      ('oath_recovery_credentials',  true,  true,  true,  false, false, false, false),
      ('oath_sessions',              true,  true,  true,  true,  false, false, false),
      ('oath_audit_events',          true,  true,  false, false, false, false, false),
      ('oath_billing_events',        true,  true,  false, false, false, false, false),
      ('oath_rate_limits',           true,  true,  true,  true,  false, false, false),
      ('oath_internal_request_nonces', false, true, false, true, false, false, false)
    ) as expected(table_name, can_select, can_insert, can_update, can_delete,
                  can_truncate, can_references, can_trigger)
    where has_table_privilege('oath_app', format('oath_private.%I', table_name), 'SELECT')
            is distinct from can_select
       or has_table_privilege('oath_app', format('oath_private.%I', table_name), 'INSERT')
            is distinct from can_insert
       or has_table_privilege('oath_app', format('oath_private.%I', table_name), 'UPDATE')
            is distinct from can_update
       or has_table_privilege('oath_app', format('oath_private.%I', table_name), 'DELETE')
            is distinct from can_delete
       or has_table_privilege('oath_app', format('oath_private.%I', table_name), 'TRUNCATE')
            is distinct from can_truncate
       or has_table_privilege('oath_app', format('oath_private.%I', table_name), 'REFERENCES')
            is distinct from can_references
       or has_table_privilege('oath_app', format('oath_private.%I', table_name), 'TRIGGER')
            is distinct from can_trigger
  ) then
    raise exception 'oath_app table privileges do not match the runtime policy';
  end if;

  if not has_sequence_privilege('oath_app', 'oath_private.oath_audit_events_event_id_seq', 'USAGE')
     or has_sequence_privilege('oath_app', 'oath_private.oath_audit_events_event_id_seq', 'SELECT')
     or has_sequence_privilege('oath_app', 'oath_private.oath_audit_events_event_id_seq', 'UPDATE') then
    raise exception 'oath_app sequence privileges do not match the runtime policy';
  end if;

  if has_column_privilege(
       'oath_app', 'oath_private.oath_internal_request_nonces', 'nonce_fingerprint', 'SELECT')
     or has_column_privilege(
       'oath_app', 'oath_private.oath_internal_request_nonces', 'expires_at', 'SELECT')
     or has_column_privilege(
       'oath_app', 'oath_private.oath_internal_request_nonces', 'created_at', 'SELECT') then
    raise exception 'internal-request nonce column privileges are broader than required';
  end if;

  if not exists (
    select 1
    from pg_constraint c
    join pg_class child on child.oid = c.conrelid
    join pg_namespace child_namespace on child_namespace.oid = child.relnamespace
    join pg_class parent on parent.oid = c.confrelid
    join pg_namespace parent_namespace on parent_namespace.oid = parent.relnamespace
    where c.conname = 'oath_sessions_authenticating_key_ownership_fkey'
      and c.contype = 'f'
      and c.convalidated
      and not c.condeferrable
      and c.confdeltype = 'c'
      and child_namespace.nspname = 'oath_private'
      and child.relname = 'oath_sessions'
      and parent_namespace.nspname = 'oath_private'
      and parent.relname = 'oath_security_keys'
      and c.conkey = array[
        (select attnum from pg_attribute where attrelid = child.oid and attname = 'account_id'),
        (select attnum from pg_attribute where attrelid = child.oid and attname = 'authenticating_key_id')
      ]::smallint[]
      and c.confkey = array[
        (select attnum from pg_attribute where attrelid = parent.oid and attname = 'account_id'),
        (select attnum from pg_attribute where attrelid = parent.oid and attname = 'key_id')
      ]::smallint[]
  ) then
    raise exception 'sessions are not constrained to Security Keys owned by the same account';
  end if;

  if (select count(*)
      from pg_constraint c
      join pg_class relation on relation.oid = c.conrelid
      join pg_namespace namespace on namespace.oid = relation.relnamespace
      where namespace.nspname = 'oath_private'
        and relation.relname = 'oath_accounts'
        and c.convalidated
        and c.conname in (
          'oath_accounts_billing_status_check',
          'oath_accounts_stripe_customer_id_format_check',
          'oath_accounts_stripe_subscription_id_format_check',
          'oath_accounts_stripe_event_id_format_check',
          'oath_accounts_stripe_event_pair_check',
          'oath_accounts_checkout_lease_pair_check',
          'oath_accounts_checkout_session_format_check',
          'oath_accounts_checkout_session_generation_check',
          'oath_accounts_checkout_generation_unique',
          'oath_accounts_checkout_session_unique'
        )) <> 10 then
    raise exception 'billing state-machine constraints are missing or unvalidated';
  end if;

  if exists (
    select 1 from oath_private.oath_accounts
    where (stripe_event_id is null) is distinct from (stripe_event_created_at is null)
       or (checkout_generation is null) is distinct from (checkout_lease_expires_at is null)
       or (stripe_checkout_session_id is not null and checkout_generation is null)
  ) then
    raise exception 'billing state violates event or checkout ownership invariants';
  end if;

  if (select count(*) from pg_policies
      where schemaname = 'oath_private' and tablename = 'oath_audit_events'
        and roles = array['oath_runtime']::name[] and cmd in ('SELECT', 'INSERT')) <> 2
     or exists (select 1 from pg_policies
                where schemaname = 'oath_private' and tablename = 'oath_audit_events'
                  and cmd not in ('SELECT', 'INSERT')) then
    raise exception 'audit-event RLS policies are broader than append-only runtime access';
  end if;

  if (select count(*) from pg_policies
      where schemaname = 'oath_private' and tablename = 'oath_internal_request_nonces'
        and roles = array['oath_runtime']::name[] and cmd in ('INSERT', 'DELETE')) <> 2
     or exists (select 1 from pg_policies
                where schemaname = 'oath_private'
                  and tablename = 'oath_internal_request_nonces'
                  and cmd not in ('INSERT', 'DELETE')) then
    raise exception 'internal-request nonce RLS policies are broader than required access';
  end if;

  if has_schema_privilege('anon', 'oath_private', 'USAGE')
     or has_schema_privilege('authenticated', 'oath_private', 'USAGE')
     or has_schema_privilege('service_role', 'oath_private', 'USAGE') then
    raise exception 'a Supabase API role can enter the private OATH schema';
  end if;
end;
$$;

select 'PostgreSQL security invariants verified' as result;
