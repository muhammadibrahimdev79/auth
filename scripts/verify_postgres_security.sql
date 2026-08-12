do $$
declare
  private_table_count integer;
  public_table_count integer;
  rls_table_count integer;
  unexpected_memberships integer;
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 14 then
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

  if exists (
    select 1
    from (values
      ('search_path', 'pg_catalog'),
      ('statement_timeout', '15s'),
      ('lock_timeout', '5s'),
      ('idle_in_transaction_session_timeout', '15s'),
      ('synchronous_commit', 'on'),
      ('row_security', 'on'),
      ('default_transaction_read_only', 'off'),
      ('client_encoding', 'utf8'),
      ('timezone', 'utc'),
      ('datestyle', 'iso, ymd')
    ) as expected(setting_name, setting_value)
    where not exists (
      select 1
      from pg_roles role
      cross join lateral unnest(coalesce(role.rolconfig, array[]::text[])) setting(value)
      where role.rolname = 'oath_app'
        and lower(split_part(setting.value, '=', 1)) = expected.setting_name
        and lower(substr(setting.value, length(split_part(setting.value, '=', 1)) + 2))
              = expected.setting_value
    )
  ) then
    raise exception 'oath_app session defaults do not match the runtime policy';
  end if;

  if not has_schema_privilege('oath_app', 'oath_private', 'USAGE')
     or has_schema_privilege('oath_app', 'oath_private', 'CREATE')
     or has_schema_privilege('oath_app', 'public', 'CREATE') then
    raise exception 'oath_app schema privileges are unsafe';
  end if;

  if exists (
    select 1
    from (values
      ('oath_schema_metadata',       false, false, false, false, false, false, false),
      ('oath_accounts',              false, false, false, false, false, false, false),
      ('oath_security_keys',         false, false, false, false, false, false, false),
      ('oath_recovery_credentials',  false, false, false, false, false, false, false),
      ('oath_sessions',              false, false, false, false, false, false, false),
      ('oath_audit_events',          false, false, false, false, false, false, false),
      ('oath_billing_events',        false, false, false, false, false, false, false),
      ('oath_rate_limits',           false, false, false, false, false, false, false),
      ('oath_internal_request_nonces', false, false, false, false, false, false, false)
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

  if exists (
    select 1
    from information_schema.columns column_definition
    where column_definition.table_schema = 'oath_private'
      and column_definition.table_name in (
        'oath_accounts', 'oath_security_keys', 'oath_recovery_credentials',
        'oath_sessions', 'oath_rate_limits'
      )
      and has_column_privilege(
            'oath_app',
            format('%I.%I', column_definition.table_schema, column_definition.table_name),
            column_definition.column_name,
            'UPDATE'
          ) is distinct from case column_definition.table_name
            when 'oath_accounts' then column_definition.column_name = any(array[
              'id_hash', 'id_fingerprint', 'id_key_version',
              'security_code_hash', 'security_code_key_version',
              'failed_auth_attempts', 'throttle_until',
              'recovery_failed_attempts', 'recovery_throttle_until',
              'billing_status', 'stripe_customer_id', 'stripe_subscription_id',
              'stripe_event_created_at', 'stripe_event_id',
              'checkout_generation', 'checkout_lease_expires_at',
              'stripe_checkout_session_id'
            ])
            when 'oath_security_keys' then column_definition.column_name = any(array[
              'security_key_hash', 'security_key_fingerprint',
              'security_key_key_version', 'status', 'banned_at'
            ])
            when 'oath_recovery_credentials' then
              column_definition.column_name = any(array['status', 'revoked_at'])
            when 'oath_sessions' then column_definition.column_name = 'revoked_at'
            when 'oath_rate_limits' then
              column_definition.column_name = any(array['window_started_at', 'attempts'])
            else false
          end
  ) then
    raise exception 'oath_app UPDATE column privileges do not match the exact runtime policy';
  end if;

  if exists (
    select 1
    from pg_catalog.pg_attribute column_definition
    join pg_catalog.pg_class relation on relation.oid = column_definition.attrelid
    join pg_catalog.pg_namespace namespace on namespace.oid = relation.relnamespace
    where namespace.nspname = 'oath_private'
      and relation.relname in (
        'oath_accounts', 'oath_security_keys', 'oath_recovery_credentials',
        'oath_sessions', 'oath_audit_events', 'oath_billing_events',
        'oath_rate_limits', 'oath_internal_request_nonces'
      )
      and column_definition.attnum > 0
      and not column_definition.attisdropped
      and pg_catalog.has_column_privilege(
            'oath_app', relation.oid, column_definition.attnum, 'INSERT'
          ) is distinct from case relation.relname
            when 'oath_accounts' then column_definition.attname = any(array[
              'account_id', 'id_hash', 'id_fingerprint', 'id_key_version',
              'security_code_hash', 'security_code_key_version'
            ])
            when 'oath_security_keys' then column_definition.attname = any(array[
              'key_id', 'account_id', 'security_key_hash',
              'security_key_fingerprint', 'security_key_key_version'
            ])
            when 'oath_recovery_credentials' then column_definition.attname = any(array[
              'account_id', 'recovery_key_hash', 'recovery_key_fingerprint',
              'recovery_key_key_version'
            ])
            when 'oath_sessions' then column_definition.attname = any(array[
              'account_id', 'authenticating_key_id', 'token_fingerprint', 'expires_at'
            ])
            when 'oath_audit_events' then column_definition.attname = any(array[
              'event_id', 'account_id', 'event_type', 'occurred_at',
              'previous_event_mac', 'event_mac', 'audit_key_version', 'metadata'
            ])
            when 'oath_billing_events' then column_definition.attname = any(array[
              'stripe_event_id', 'account_id', 'stripe_created_at',
              'stripe_subscription_id', 'checkout_generation'
            ])
            when 'oath_rate_limits' then
              column_definition.attname = any(array['scope', 'client_fingerprint'])
            when 'oath_internal_request_nonces' then
              column_definition.attname = any(array['nonce_fingerprint', 'expires_at'])
            else false
          end
  ) then
    raise exception 'oath_app INSERT column privileges do not match the exact runtime policy';
  end if;

  if exists (
    select 1
    from pg_catalog.pg_attribute column_definition
    join pg_catalog.pg_class relation on relation.oid = column_definition.attrelid
    join pg_catalog.pg_namespace namespace on namespace.oid = relation.relnamespace
    where namespace.nspname = 'oath_private'
      and relation.relname in (
        'oath_schema_metadata', 'oath_accounts', 'oath_security_keys',
        'oath_recovery_credentials', 'oath_sessions', 'oath_audit_events',
        'oath_billing_events', 'oath_rate_limits', 'oath_internal_request_nonces'
      )
      and column_definition.attnum > 0
      and not column_definition.attisdropped
      and pg_catalog.has_column_privilege(
            'oath_app', relation.oid, column_definition.attnum, 'SELECT'
          ) is distinct from case relation.relname
            when 'oath_schema_metadata' then
              column_definition.attname = any(array['singleton', 'version'])
            when 'oath_accounts' then column_definition.attname = any(array[
              'account_id', 'id_hash', 'id_fingerprint', 'id_key_version',
              'security_code_hash', 'security_code_key_version',
              'failed_auth_attempts', 'throttle_until',
              'recovery_failed_attempts', 'recovery_throttle_until',
              'billing_status', 'stripe_customer_id', 'stripe_subscription_id',
              'created_at', 'checkout_generation', 'checkout_lease_expires_at',
              'stripe_checkout_session_id'
            ])
            when 'oath_security_keys' then column_definition.attname = any(array[
              'key_id', 'account_id', 'security_key_hash',
              'security_key_fingerprint', 'security_key_key_version',
              'status', 'created_at'
            ])
            when 'oath_recovery_credentials' then column_definition.attname = any(array[
              'recovery_id', 'account_id', 'recovery_key_hash',
              'recovery_key_fingerprint', 'recovery_key_key_version', 'status'
            ])
            when 'oath_sessions' then column_definition.attname = any(array[
              'session_id', 'account_id', 'authenticating_key_id',
              'token_fingerprint', 'expires_at', 'created_at', 'revoked_at'
            ])
            when 'oath_audit_events' then column_definition.attname = any(array[
              'event_id', 'account_id', 'event_type', 'occurred_at',
              'previous_event_mac', 'event_mac', 'audit_key_version', 'metadata'
            ])
            when 'oath_billing_events' then column_definition.attname = 'stripe_event_id'
            when 'oath_rate_limits' then column_definition.attname = any(array[
              'scope', 'client_fingerprint', 'window_started_at', 'attempts'
            ])
            when 'oath_internal_request_nonces' then false
            else false
          end
  ) then
    raise exception 'oath_app SELECT column privileges do not match the exact runtime policy';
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

  if (select count(*)
      from pg_catalog.pg_proc procedure
      join pg_catalog.pg_namespace namespace on namespace.oid = procedure.pronamespace
      join pg_catalog.pg_roles owner on owner.oid = procedure.proowner
      join pg_catalog.pg_language language on language.oid = procedure.prolang
      where namespace.nspname = 'oath_private'
        and procedure.proname = 'oath_cleanup_expired_runtime_state'
        and procedure.pronargs = 0
        and procedure.prorettype = 'void'::regtype
        and procedure.prosecdef
        and not procedure.proleakproof
        and procedure.provolatile = 'v'
        and procedure.proparallel = 'u'
        and owner.rolname not in ('oath_app', 'oath_runtime')
        and language.lanname = 'plpgsql'
        and coalesce(procedure.proconfig, array[]::text[])
              @> array['search_path=pg_catalog']) <> 1 then
    raise exception 'constrained maintenance function is missing or unsafe';
  end if;
  if not has_function_privilege(
       'oath_app', 'oath_private.oath_cleanup_expired_runtime_state()', 'EXECUTE')
     or has_function_privilege(
       'anon', 'oath_private.oath_cleanup_expired_runtime_state()', 'EXECUTE')
     or has_function_privilege(
       'authenticated', 'oath_private.oath_cleanup_expired_runtime_state()', 'EXECUTE')
     or has_function_privilege(
       'service_role', 'oath_private.oath_cleanup_expired_runtime_state()', 'EXECUTE') then
    raise exception 'constrained maintenance function execution grants are unsafe';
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
      where schemaname = 'oath_private'
        and tablename in (
          'oath_schema_metadata', 'oath_accounts', 'oath_security_keys',
          'oath_recovery_credentials', 'oath_sessions', 'oath_audit_events',
          'oath_billing_events', 'oath_rate_limits', 'oath_internal_request_nonces'
        )) <> 21
     or exists (
       select 1
       from (values
         ('oath_schema_metadata', 'SELECT'),
         ('oath_accounts', 'SELECT'), ('oath_accounts', 'INSERT'),
           ('oath_accounts', 'UPDATE'),
         ('oath_security_keys', 'SELECT'), ('oath_security_keys', 'INSERT'),
           ('oath_security_keys', 'UPDATE'),
         ('oath_recovery_credentials', 'SELECT'),
           ('oath_recovery_credentials', 'INSERT'),
           ('oath_recovery_credentials', 'UPDATE'),
         ('oath_sessions', 'SELECT'), ('oath_sessions', 'INSERT'),
           ('oath_sessions', 'UPDATE'),
         ('oath_audit_events', 'SELECT'), ('oath_audit_events', 'INSERT'),
         ('oath_billing_events', 'SELECT'), ('oath_billing_events', 'INSERT'),
         ('oath_rate_limits', 'SELECT'), ('oath_rate_limits', 'INSERT'),
           ('oath_rate_limits', 'UPDATE'),
         ('oath_internal_request_nonces', 'INSERT')
       ) expected(table_name, command_name)
       where not exists (
         select 1 from pg_policies policy
         where policy.schemaname = 'oath_private'
           and policy.tablename = expected.table_name
           and policy.cmd = expected.command_name
           and policy.roles = array['oath_runtime']::name[]
           and policy.qual is not distinct from
             case when expected.command_name in ('SELECT', 'UPDATE') then 'true' else null end
           and policy.with_check is not distinct from
             case when expected.command_name in ('INSERT', 'UPDATE') then 'true' else null end
       )
     ) then
    raise exception 'OATH RLS policies do not match the exact runtime command matrix';
  end if;

  if has_schema_privilege('anon', 'oath_private', 'USAGE')
     or has_schema_privilege('authenticated', 'oath_private', 'USAGE')
     or has_schema_privilege('service_role', 'oath_private', 'USAGE') then
    raise exception 'a Supabase API role can enter the private OATH schema';
  end if;
end;
$$;

do $$
declare
  scope_name text;
  test_fingerprint text;
begin
  foreach scope_name in array array[
    'register', 'login', 'recovery', 'signed_source', 'account_read',
    'security_key_mutation', 'security_code_mutation',
    'billing_checkout', 'billing_checkout_finalize', 'billing_portal'
  ] loop
    test_fingerprint := repeat(md5('oath-rate-policy:' || scope_name), 2);
    insert into oath_private.oath_rate_limits(scope, client_fingerprint)
      values (scope_name, test_fingerprint);
    delete from oath_private.oath_rate_limits
      where scope = scope_name and client_fingerprint = test_fingerprint;
  end loop;

  begin
    insert into oath_private.oath_rate_limits(scope, client_fingerprint)
      values ('unexpected_scope', repeat(md5('oath-rate-policy:invalid'), 2));
    raise exception 'rate-limit scope constraint accepted an unexpected scope';
  exception
    when check_violation then null;
  end;
end;
$$;

select 'PostgreSQL security invariants verified' as result;
