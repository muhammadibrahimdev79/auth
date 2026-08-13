do $$
declare
  private_table_count integer;
  public_table_count integer;
  rls_table_count integer;
  unexpected_memberships integer;
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 15 then
    raise exception 'unexpected AUTH schema version';
  end if;

  select count(*) into private_table_count
  from pg_tables
  where schemaname = 'auth_private' and tablename like 'auth\_%' escape '\';
  if private_table_count <> 9 then
    raise exception 'expected 9 private AUTH tables, found %', private_table_count;
  end if;

  select count(*) into public_table_count
  from pg_tables
  where schemaname = 'public' and tablename like 'auth\_%' escape '\';
  if public_table_count <> 0 then
    raise exception 'AUTH tables remain exposed in the public schema';
  end if;

  select count(*) into rls_table_count
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'auth_private' and c.relkind = 'r' and c.relrowsecurity;
  if rls_table_count <> 9 then
    raise exception 'RLS is not enabled on every private AUTH table';
  end if;

  if not pg_has_role('auth_app', 'auth_runtime', 'member') then
    raise exception 'auth_app is not a member of auth_runtime';
  end if;
  select count(*) into unexpected_memberships
  from pg_roles candidate
  where pg_has_role('auth_app', candidate.oid, 'member')
    and candidate.rolname not in ('auth_app', 'auth_runtime');
  if unexpected_memberships <> 0 then
    raise exception 'auth_app has unexpected role memberships';
  end if;

  if exists (
    select 1 from pg_roles
    where rolname = 'auth_app'
      and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls
           or not rolcanlogin or rolconnlimit < 1 or rolconnlimit > 25)
  ) then
    raise exception 'auth_app has unsafe role attributes';
  end if;
  if exists (
    select 1 from pg_roles
    where rolname = 'auth_runtime'
      and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls or rolcanlogin)
  ) then
    raise exception 'auth_runtime has unsafe role attributes';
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
      ('datestyle', 'iso, mdy')
    ) as expected(setting_name, setting_value)
    where not exists (
      select 1
      from pg_roles role
      cross join lateral unnest(coalesce(role.rolconfig, array[]::text[])) setting(value)
      where role.rolname = 'auth_app'
        and lower(split_part(setting.value, '=', 1)) = expected.setting_name
        and lower(substr(setting.value, length(split_part(setting.value, '=', 1)) + 2))
              = expected.setting_value
    )
  ) then
    raise exception 'auth_app session defaults do not match the runtime policy';
  end if;

  if not has_schema_privilege('auth_app', 'auth_private', 'USAGE')
     or has_schema_privilege('auth_app', 'auth_private', 'CREATE')
     or has_schema_privilege('auth_app', 'public', 'CREATE') then
    raise exception 'auth_app schema privileges are unsafe';
  end if;

  if exists (
    select 1
    from (values
      ('auth_schema_metadata',       false, false, false, false, false, false, false),
      ('auth_accounts',              false, false, false, false, false, false, false),
      ('auth_security_keys',         false, false, false, false, false, false, false),
      ('auth_recovery_credentials',  false, false, false, false, false, false, false),
      ('auth_sessions',              false, false, false, false, false, false, false),
      ('auth_audit_events',          false, false, false, false, false, false, false),
      ('auth_billing_events',        false, false, false, false, false, false, false),
      ('auth_rate_limits',           false, false, false, false, false, false, false),
      ('auth_internal_request_nonces', false, false, false, false, false, false, false)
    ) as expected(table_name, can_select, can_insert, can_update, can_delete,
                  can_truncate, can_references, can_trigger)
    where has_table_privilege('auth_app', format('auth_private.%I', table_name), 'SELECT')
            is distinct from can_select
       or has_table_privilege('auth_app', format('auth_private.%I', table_name), 'INSERT')
            is distinct from can_insert
       or has_table_privilege('auth_app', format('auth_private.%I', table_name), 'UPDATE')
            is distinct from can_update
       or has_table_privilege('auth_app', format('auth_private.%I', table_name), 'DELETE')
            is distinct from can_delete
       or has_table_privilege('auth_app', format('auth_private.%I', table_name), 'TRUNCATE')
            is distinct from can_truncate
       or has_table_privilege('auth_app', format('auth_private.%I', table_name), 'REFERENCES')
            is distinct from can_references
       or has_table_privilege('auth_app', format('auth_private.%I', table_name), 'TRIGGER')
            is distinct from can_trigger
  ) then
    raise exception 'auth_app table privileges do not match the runtime policy';
  end if;

  if exists (
    select 1
    from information_schema.columns column_definition
    where column_definition.table_schema = 'auth_private'
      and column_definition.table_name in (
        'auth_accounts', 'auth_security_keys', 'auth_recovery_credentials',
        'auth_sessions', 'auth_rate_limits'
      )
      and has_column_privilege(
            'auth_app',
            format('%I.%I', column_definition.table_schema, column_definition.table_name),
            column_definition.column_name,
            'UPDATE'
          ) is distinct from case column_definition.table_name
            when 'auth_accounts' then column_definition.column_name = any(array[
              'id_hash', 'id_fingerprint', 'id_key_version',
              'security_code_hash', 'security_code_key_version',
              'failed_auth_attempts', 'throttle_until',
              'recovery_failed_attempts', 'recovery_throttle_until',
              'billing_status', 'stripe_customer_id', 'stripe_subscription_id',
              'stripe_event_created_at', 'stripe_event_id',
              'checkout_generation', 'checkout_lease_expires_at',
              'stripe_checkout_session_id'
            ])
            when 'auth_security_keys' then column_definition.column_name = any(array[
              'security_key_hash', 'security_key_fingerprint',
              'security_key_key_version', 'status', 'banned_at'
            ])
            when 'auth_recovery_credentials' then
              column_definition.column_name = any(array['status', 'revoked_at'])
            when 'auth_sessions' then column_definition.column_name = 'revoked_at'
            when 'auth_rate_limits' then
              column_definition.column_name = any(array['window_started_at', 'attempts'])
            else false
          end
  ) then
    raise exception 'auth_app UPDATE column privileges do not match the exact runtime policy';
  end if;

  if exists (
    select 1
    from pg_catalog.pg_attribute column_definition
    join pg_catalog.pg_class relation on relation.oid = column_definition.attrelid
    join pg_catalog.pg_namespace namespace on namespace.oid = relation.relnamespace
    where namespace.nspname = 'auth_private'
      and relation.relname in (
        'auth_accounts', 'auth_security_keys', 'auth_recovery_credentials',
        'auth_sessions', 'auth_audit_events', 'auth_billing_events',
        'auth_rate_limits', 'auth_internal_request_nonces'
      )
      and column_definition.attnum > 0
      and not column_definition.attisdropped
      and pg_catalog.has_column_privilege(
            'auth_app', relation.oid, column_definition.attnum, 'INSERT'
          ) is distinct from case relation.relname
            when 'auth_accounts' then column_definition.attname = any(array[
              'account_id', 'id_hash', 'id_fingerprint', 'id_key_version',
              'security_code_hash', 'security_code_key_version'
            ])
            when 'auth_security_keys' then column_definition.attname = any(array[
              'key_id', 'account_id', 'security_key_hash',
              'security_key_fingerprint', 'security_key_key_version'
            ])
            when 'auth_recovery_credentials' then column_definition.attname = any(array[
              'account_id', 'recovery_key_hash', 'recovery_key_fingerprint',
              'recovery_key_key_version'
            ])
            when 'auth_sessions' then column_definition.attname = any(array[
              'account_id', 'authenticating_key_id', 'token_fingerprint', 'expires_at'
            ])
            when 'auth_audit_events' then column_definition.attname = any(array[
              'event_id', 'account_id', 'event_type', 'occurred_at',
              'previous_event_mac', 'event_mac', 'audit_key_version', 'metadata'
            ])
            when 'auth_billing_events' then column_definition.attname = any(array[
              'stripe_event_id', 'account_id', 'stripe_created_at',
              'stripe_subscription_id', 'checkout_generation'
            ])
            when 'auth_rate_limits' then
              column_definition.attname = any(array['scope', 'client_fingerprint'])
            when 'auth_internal_request_nonces' then
              column_definition.attname = any(array['nonce_fingerprint', 'expires_at'])
            else false
          end
  ) then
    raise exception 'auth_app INSERT column privileges do not match the exact runtime policy';
  end if;

  if exists (
    select 1
    from pg_catalog.pg_attribute column_definition
    join pg_catalog.pg_class relation on relation.oid = column_definition.attrelid
    join pg_catalog.pg_namespace namespace on namespace.oid = relation.relnamespace
    where namespace.nspname = 'auth_private'
      and relation.relname in (
        'auth_schema_metadata', 'auth_accounts', 'auth_security_keys',
        'auth_recovery_credentials', 'auth_sessions', 'auth_audit_events',
        'auth_billing_events', 'auth_rate_limits', 'auth_internal_request_nonces'
      )
      and column_definition.attnum > 0
      and not column_definition.attisdropped
      and pg_catalog.has_column_privilege(
            'auth_app', relation.oid, column_definition.attnum, 'SELECT'
          ) is distinct from case relation.relname
            when 'auth_schema_metadata' then
              column_definition.attname = any(array['singleton', 'version'])
            when 'auth_accounts' then column_definition.attname = any(array[
              'account_id', 'id_hash', 'id_fingerprint', 'id_key_version',
              'security_code_hash', 'security_code_key_version',
              'failed_auth_attempts', 'throttle_until',
              'recovery_failed_attempts', 'recovery_throttle_until',
              'billing_status', 'stripe_customer_id', 'stripe_subscription_id',
              'created_at', 'checkout_generation', 'checkout_lease_expires_at',
              'stripe_checkout_session_id'
            ])
            when 'auth_security_keys' then column_definition.attname = any(array[
              'key_id', 'account_id', 'security_key_hash',
              'security_key_fingerprint', 'security_key_key_version',
              'status', 'created_at'
            ])
            when 'auth_recovery_credentials' then column_definition.attname = any(array[
              'recovery_id', 'account_id', 'recovery_key_hash',
              'recovery_key_fingerprint', 'recovery_key_key_version', 'status'
            ])
            when 'auth_sessions' then column_definition.attname = any(array[
              'session_id', 'account_id', 'authenticating_key_id',
              'token_fingerprint', 'expires_at', 'created_at', 'revoked_at'
            ])
            when 'auth_audit_events' then column_definition.attname = any(array[
              'event_id', 'account_id', 'event_type', 'occurred_at',
              'previous_event_mac', 'event_mac', 'audit_key_version', 'metadata'
            ])
            when 'auth_billing_events' then column_definition.attname = 'stripe_event_id'
            when 'auth_rate_limits' then column_definition.attname = any(array[
              'scope', 'client_fingerprint', 'window_started_at', 'attempts'
            ])
            when 'auth_internal_request_nonces' then false
            else false
          end
  ) then
    raise exception 'auth_app SELECT column privileges do not match the exact runtime policy';
  end if;

  if not has_sequence_privilege('auth_app', 'auth_private.auth_audit_events_event_id_seq', 'USAGE')
     or has_sequence_privilege('auth_app', 'auth_private.auth_audit_events_event_id_seq', 'SELECT')
     or has_sequence_privilege('auth_app', 'auth_private.auth_audit_events_event_id_seq', 'UPDATE') then
    raise exception 'auth_app sequence privileges do not match the runtime policy';
  end if;

  if has_column_privilege(
       'auth_app', 'auth_private.auth_internal_request_nonces', 'nonce_fingerprint', 'SELECT')
     or has_column_privilege(
       'auth_app', 'auth_private.auth_internal_request_nonces', 'expires_at', 'SELECT')
     or has_column_privilege(
       'auth_app', 'auth_private.auth_internal_request_nonces', 'created_at', 'SELECT') then
    raise exception 'internal-request nonce column privileges are broader than required';
  end if;

  if (select count(*)
      from pg_catalog.pg_proc procedure
      join pg_catalog.pg_namespace namespace on namespace.oid = procedure.pronamespace
      join pg_catalog.pg_roles owner on owner.oid = procedure.proowner
      join pg_catalog.pg_language language on language.oid = procedure.prolang
      where namespace.nspname = 'auth_private'
        and procedure.proname = 'auth_cleanup_expired_runtime_state'
        and procedure.pronargs = 0
        and procedure.prorettype = 'void'::regtype
        and procedure.prosecdef
        and not procedure.proleakproof
        and procedure.provolatile = 'v'
        and procedure.proparallel = 'u'
        and owner.rolname not in ('auth_app', 'auth_runtime')
        and language.lanname = 'plpgsql'
        and coalesce(procedure.proconfig, array[]::text[])
              @> array['search_path=pg_catalog']) <> 1 then
    raise exception 'constrained maintenance function is missing or unsafe';
  end if;
  if not has_function_privilege(
       'auth_app', 'auth_private.auth_cleanup_expired_runtime_state()', 'EXECUTE')
     or has_function_privilege(
       'anon', 'auth_private.auth_cleanup_expired_runtime_state()', 'EXECUTE')
     or has_function_privilege(
       'authenticated', 'auth_private.auth_cleanup_expired_runtime_state()', 'EXECUTE')
     or has_function_privilege(
       'service_role', 'auth_private.auth_cleanup_expired_runtime_state()', 'EXECUTE') then
    raise exception 'constrained maintenance function execution grants are unsafe';
  end if;

  if not exists (
    select 1
    from pg_constraint c
    join pg_class child on child.oid = c.conrelid
    join pg_namespace child_namespace on child_namespace.oid = child.relnamespace
    join pg_class parent on parent.oid = c.confrelid
    join pg_namespace parent_namespace on parent_namespace.oid = parent.relnamespace
    where c.conname = 'auth_sessions_authenticating_key_ownership_fkey'
      and c.contype = 'f'
      and c.convalidated
      and not c.condeferrable
      and c.confdeltype = 'c'
      and child_namespace.nspname = 'auth_private'
      and child.relname = 'auth_sessions'
      and parent_namespace.nspname = 'auth_private'
      and parent.relname = 'auth_security_keys'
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
      where namespace.nspname = 'auth_private'
        and relation.relname = 'auth_accounts'
        and c.convalidated
        and c.conname in (
          'auth_accounts_billing_status_check',
          'auth_accounts_stripe_customer_id_format_check',
          'auth_accounts_stripe_subscription_id_format_check',
          'auth_accounts_stripe_event_id_format_check',
          'auth_accounts_stripe_event_pair_check',
          'auth_accounts_checkout_lease_pair_check',
          'auth_accounts_checkout_session_format_check',
          'auth_accounts_checkout_session_generation_check',
          'auth_accounts_checkout_generation_unique',
          'auth_accounts_checkout_session_unique'
        )) <> 10 then
    raise exception 'billing state-machine constraints are missing or unvalidated';
  end if;

  if exists (
    select 1 from auth_private.auth_accounts
    where (stripe_event_id is null) is distinct from (stripe_event_created_at is null)
       or (checkout_generation is null) is distinct from (checkout_lease_expires_at is null)
       or (stripe_checkout_session_id is not null and checkout_generation is null)
  ) then
    raise exception 'billing state violates event or checkout ownership invariants';
  end if;

  if (select count(*) from pg_policies
      where schemaname = 'auth_private'
        and tablename in (
          'auth_schema_metadata', 'auth_accounts', 'auth_security_keys',
          'auth_recovery_credentials', 'auth_sessions', 'auth_audit_events',
          'auth_billing_events', 'auth_rate_limits', 'auth_internal_request_nonces'
        )) <> 21
     or exists (
       select 1
       from (values
         ('auth_schema_metadata', 'SELECT'),
         ('auth_accounts', 'SELECT'), ('auth_accounts', 'INSERT'),
           ('auth_accounts', 'UPDATE'),
         ('auth_security_keys', 'SELECT'), ('auth_security_keys', 'INSERT'),
           ('auth_security_keys', 'UPDATE'),
         ('auth_recovery_credentials', 'SELECT'),
           ('auth_recovery_credentials', 'INSERT'),
           ('auth_recovery_credentials', 'UPDATE'),
         ('auth_sessions', 'SELECT'), ('auth_sessions', 'INSERT'),
           ('auth_sessions', 'UPDATE'),
         ('auth_audit_events', 'SELECT'), ('auth_audit_events', 'INSERT'),
         ('auth_billing_events', 'SELECT'), ('auth_billing_events', 'INSERT'),
         ('auth_rate_limits', 'SELECT'), ('auth_rate_limits', 'INSERT'),
           ('auth_rate_limits', 'UPDATE'),
         ('auth_internal_request_nonces', 'INSERT')
       ) expected(table_name, command_name)
       where not exists (
         select 1 from pg_policies policy
         where policy.schemaname = 'auth_private'
           and policy.tablename = expected.table_name
           and policy.cmd = expected.command_name
           and policy.roles = array['auth_runtime']::name[]
           and policy.qual is not distinct from
             case when expected.command_name in ('SELECT', 'UPDATE') then 'true' else null end
           and policy.with_check is not distinct from
             case when expected.command_name in ('INSERT', 'UPDATE') then 'true' else null end
       )
     ) then
    raise exception 'AUTH RLS policies do not match the exact runtime command matrix';
  end if;

  if has_schema_privilege('anon', 'auth_private', 'USAGE')
     or has_schema_privilege('authenticated', 'auth_private', 'USAGE')
     or has_schema_privilege('service_role', 'auth_private', 'USAGE') then
    raise exception 'a Supabase API role can enter the private AUTH schema';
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
    test_fingerprint := repeat(md5('auth-rate-policy:' || scope_name), 2);
    insert into auth_private.auth_rate_limits(scope, client_fingerprint)
      values (scope_name, test_fingerprint);
    delete from auth_private.auth_rate_limits
      where scope = scope_name and client_fingerprint = test_fingerprint;
  end loop;

  begin
    insert into auth_private.auth_rate_limits(scope, client_fingerprint)
      values ('unexpected_scope', repeat(md5('auth-rate-policy:invalid'), 2));
    raise exception 'rate-limit scope constraint accepted an unexpected scope';
  exception
    when check_violation then null;
  end;
end;
$$;

select 'PostgreSQL security invariants verified' as result;
