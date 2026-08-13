-- AUTH clean installation.
-- WARNING: this permanently deletes every existing AUTH account and audit record.
begin;

drop schema if exists auth_private cascade;

drop table if exists public.auth_internal_request_nonces cascade;
drop table if exists public.auth_rate_limits cascade;
drop table if exists public.auth_billing_events cascade;
drop table if exists public.auth_audit_events cascade;
drop table if exists public.auth_sessions cascade;
drop table if exists public.auth_recovery_credentials cascade;
drop table if exists public.auth_security_keys cascade;
drop table if exists public.auth_accounts cascade;
drop table if exists public.auth_schema_metadata cascade;
drop function if exists public.auth_set_updated_at() cascade;

commit;

-- ============================================================================
-- Migration: 0001_auth.sql
-- ============================================================================
create extension if not exists pgcrypto;

create table public.auth_schema_metadata (
  singleton boolean primary key default true check (singleton),
  version integer not null check (version > 0)
);

insert into public.auth_schema_metadata(singleton, version) values (true, 1);

create table public.auth_accounts (
  account_id uuid primary key default gen_random_uuid(),
  id_hash text not null,
  id_fingerprint text not null unique,
  id_key_version bigint not null check (id_key_version > 0),
  security_code_hash text not null,
  security_code_key_version bigint not null check (security_code_key_version > 0),
  failed_auth_attempts bigint not null default 0 check (failed_auth_attempts >= 0),
  throttle_until timestamptz,
  recovery_failed_attempts bigint not null default 0 check (recovery_failed_attempts >= 0),
  recovery_throttle_until timestamptz,
  billing_status text not null default 'unpaid'
    check (billing_status in ('trialing', 'active', 'past_due', 'paused', 'canceled', 'unpaid')),
  stripe_customer_id text unique,
  stripe_subscription_id text unique,
  stripe_event_created_at bigint,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.auth_security_keys (
  key_id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.auth_accounts(account_id) on delete cascade,
  security_key_hash text not null,
  security_key_fingerprint text not null unique,
  security_key_key_version bigint not null check (security_key_key_version > 0),
  status text not null default 'active' check (status in ('active', 'banned')),
  created_at timestamptz not null default now(),
  banned_at timestamptz
);

create index auth_security_keys_account_idx
  on public.auth_security_keys(account_id, created_at);

create table public.auth_recovery_credentials (
  recovery_id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.auth_accounts(account_id) on delete cascade,
  recovery_key_hash text not null,
  recovery_key_fingerprint text not null unique,
  recovery_key_key_version bigint not null check (recovery_key_key_version > 0),
  status text not null default 'active' check (status in ('active', 'revoked')),
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);

create unique index auth_one_active_recovery_per_account
  on public.auth_recovery_credentials(account_id) where status = 'active';

create table public.auth_sessions (
  session_id uuid primary key default gen_random_uuid(),
  account_id uuid not null references public.auth_accounts(account_id) on delete cascade,
  authenticating_key_id uuid not null references public.auth_security_keys(key_id) on delete cascade,
  token_fingerprint text not null unique,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  revoked_at timestamptz
);

create index auth_sessions_account_idx on public.auth_sessions(account_id, expires_at);

create table public.auth_audit_events (
  event_id bigint generated always as identity primary key,
  account_id uuid,
  event_type text not null,
  occurred_at timestamptz not null default now(),
  previous_event_mac text not null,
  event_mac text not null,
  audit_key_version bigint not null check (audit_key_version > 0),
  metadata jsonb not null default '{}'::jsonb
);

create index auth_audit_events_account_idx
  on public.auth_audit_events(account_id, event_id);

create table public.auth_billing_events (
  stripe_event_id text primary key,
  account_id uuid not null,
  stripe_created_at bigint not null,
  processed_at timestamptz not null default now()
);

create table public.auth_rate_limits (
  scope text not null,
  client_fingerprint text not null,
  window_started_at timestamptz not null default now(),
  attempts integer not null default 1 check (attempts > 0),
  primary key (scope, client_fingerprint)
);

create index auth_rate_limits_window_idx on public.auth_rate_limits(window_started_at);

alter table public.auth_accounts enable row level security;
alter table public.auth_schema_metadata enable row level security;
alter table public.auth_security_keys enable row level security;
alter table public.auth_recovery_credentials enable row level security;
alter table public.auth_sessions enable row level security;
alter table public.auth_audit_events enable row level security;
alter table public.auth_billing_events enable row level security;
alter table public.auth_rate_limits enable row level security;

-- Intentionally no anon/authenticated policies. Only the Fly.io security core connects with a
-- server-side database role. Browser clients never receive direct table access or database keys.

create or replace function public.auth_set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

create trigger auth_accounts_set_updated_at
before update on public.auth_accounts
for each row execute function public.auth_set_updated_at();

revoke all on all tables in schema public from anon, authenticated;
revoke all on all sequences in schema public from anon, authenticated;

-- ============================================================================
-- Migration: 0002_hardening.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from public.auth_schema_metadata where singleton = true) is distinct from 1 then
    raise exception 'AUTH schema must be at version 1 before applying hardening migration';
  end if;
end;
$$;

alter table public.auth_security_keys
  add constraint auth_security_keys_status_timestamp_check
  check (
    (status = 'active' and banned_at is null)
    or (status = 'banned' and banned_at is not null)
  );

alter table public.auth_recovery_credentials
  add constraint auth_recovery_status_timestamp_check
  check (
    (status = 'active' and revoked_at is null)
    or (status = 'revoked' and revoked_at is not null)
  );

alter table public.auth_sessions
  add constraint auth_sessions_expiry_check check (expires_at > created_at);

alter table public.auth_rate_limits
  add constraint auth_rate_limit_scope_check check (scope in ('register', 'login', 'recovery')),
  add constraint auth_rate_limit_fingerprint_check check (client_fingerprint ~ '^[0-9a-f]{64}$');

create index auth_sessions_expiry_cleanup_idx
  on public.auth_sessions(expires_at);

create index auth_sessions_revoked_cleanup_idx
  on public.auth_sessions(revoked_at)
  where revoked_at is not null;

update public.auth_schema_metadata set version = 2 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0003_least_privilege.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from public.auth_schema_metadata where singleton = true) is distinct from 2 then
    raise exception 'AUTH schema must be at version 2 before applying least-privilege migration';
  end if;
end;
$$;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'auth_runtime') then
    create role auth_runtime nologin;
  end if;
  if not exists (select 1 from pg_roles where rolname = 'auth_app') then
    create role auth_app login inherit connection limit 25 password null;
  end if;
end;
$$;

alter role auth_runtime nologin;
alter role auth_app login inherit connection limit 25;

do $$
begin
  if exists (
    select 1
    from pg_roles
    where rolname in ('auth_runtime', 'auth_app')
      and (rolsuper or rolcreatedb or rolcreaterole or rolreplication or rolbypassrls)
  ) then
    raise exception 'AUTH roles have unsafe privileges and cannot be used';
  end if;
end;
$$;

alter role auth_app set search_path = pg_catalog;
alter role auth_app set statement_timeout = '15s';
alter role auth_app set lock_timeout = '5s';
alter role auth_app set idle_in_transaction_session_timeout = '15s';

revoke create on schema public from public;
revoke all on schema public from auth_runtime, auth_app;
revoke all on all tables in schema public from auth_runtime, auth_app;
revoke all on all sequences in schema public from auth_runtime, auth_app;

grant usage on schema public to auth_runtime;
grant select on public.auth_schema_metadata to auth_runtime;
grant select, insert, update on public.auth_accounts to auth_runtime;
grant select, insert, update on public.auth_security_keys to auth_runtime;
grant select, insert, update on public.auth_recovery_credentials to auth_runtime;
grant select, insert, update, delete on public.auth_sessions to auth_runtime;
grant select, insert, update on public.auth_audit_events to auth_runtime;
grant select, insert on public.auth_billing_events to auth_runtime;
grant select, insert, update, delete on public.auth_rate_limits to auth_runtime;
grant usage, select on sequence public.auth_audit_events_event_id_seq to auth_runtime;

grant auth_runtime to auth_app;

create policy auth_runtime_schema_metadata on public.auth_schema_metadata
  for select to auth_runtime using (true);
create policy auth_runtime_accounts on public.auth_accounts
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_security_keys on public.auth_security_keys
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_recovery_credentials on public.auth_recovery_credentials
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_sessions on public.auth_sessions
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_audit_events on public.auth_audit_events
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_billing_events on public.auth_billing_events
  for all to auth_runtime using (true) with check (true);
create policy auth_runtime_rate_limits on public.auth_rate_limits
  for all to auth_runtime using (true) with check (true);

update public.auth_schema_metadata set version = 3 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0004_private_schema.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from public.auth_schema_metadata where singleton = true) is distinct from 3 then
    raise exception 'AUTH schema must be at version 3 before applying private-schema migration';
  end if;
end;
$$;

create schema auth_private;
revoke all on schema auth_private from public;

alter table public.auth_schema_metadata set schema auth_private;
alter table public.auth_accounts set schema auth_private;
alter table public.auth_security_keys set schema auth_private;
alter table public.auth_recovery_credentials set schema auth_private;
alter table public.auth_sessions set schema auth_private;
alter table public.auth_audit_events set schema auth_private;
alter table public.auth_billing_events set schema auth_private;
alter table public.auth_rate_limits set schema auth_private;
alter function public.auth_set_updated_at() set schema auth_private;

revoke all on schema public from auth_runtime, auth_app;
grant usage on schema auth_private to auth_runtime;
revoke select, update on sequence auth_private.auth_audit_events_event_id_seq from auth_runtime;
grant usage on sequence auth_private.auth_audit_events_event_id_seq to auth_runtime;
revoke all on function auth_private.auth_set_updated_at() from public;
grant execute on function auth_private.auth_set_updated_at() to auth_runtime;

update auth_private.auth_schema_metadata set version = 4 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0005_append_only_audit.sql
-- ============================================================================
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

-- ============================================================================
-- Migration: 0006_session_key_ownership.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 5 then
    raise exception 'AUTH schema must be at version 5 before applying session-key ownership migration';
  end if;

  if exists (
    select 1
    from auth_private.auth_sessions s
    join auth_private.auth_security_keys k on k.key_id = s.authenticating_key_id
    where k.account_id <> s.account_id
  ) then
    raise exception 'cross-account Security Key references exist in AUTH sessions';
  end if;
end;
$$;

alter table auth_private.auth_security_keys
  add constraint auth_security_keys_account_key_unique unique (account_id, key_id);

alter table auth_private.auth_sessions
  drop constraint auth_sessions_authenticating_key_id_fkey,
  add constraint auth_sessions_authenticating_key_ownership_fkey
    foreign key (account_id, authenticating_key_id)
    references auth_private.auth_security_keys(account_id, key_id)
    on delete cascade;

update auth_private.auth_schema_metadata set version = 6 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0007_signed_internal_requests.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 6 then
    raise exception 'AUTH schema must be at version 6 before applying signed-request migration';
  end if;
end;
$$;

create table auth_private.auth_internal_request_nonces (
  nonce_fingerprint text primary key check (nonce_fingerprint ~ '^[0-9a-f]{64}$'),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  constraint auth_internal_request_nonce_expiry_check check (expires_at > created_at)
);

create index auth_internal_request_nonces_expiry_idx
  on auth_private.auth_internal_request_nonces(expires_at);

alter table auth_private.auth_internal_request_nonces enable row level security;
grant insert, delete on auth_private.auth_internal_request_nonces to auth_runtime;
create policy auth_runtime_internal_request_nonces_insert
  on auth_private.auth_internal_request_nonces
  for insert to auth_runtime with check (true);
create policy auth_runtime_internal_request_nonces_delete
  on auth_private.auth_internal_request_nonces
  for delete to auth_runtime using (true);
update auth_private.auth_schema_metadata set version = 7 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0008_billing_state_machine.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 7 then
    raise exception 'AUTH schema must be at version 7 before applying billing-state migration';
  end if;
end;
$$;

alter table auth_private.auth_accounts
  add column stripe_event_id text,
  add column checkout_generation uuid,
  add column checkout_lease_expires_at timestamptz,
  add column stripe_checkout_session_id text;

update auth_private.auth_accounts account
set stripe_event_id = (
  select stripe_event_id
  from auth_private.auth_billing_events event
  where event.account_id = account.account_id
    and event.stripe_created_at = account.stripe_event_created_at
  order by stripe_event_id desc
  limit 1
)
where account.stripe_event_created_at is not null;

alter table auth_private.auth_accounts
  drop constraint auth_accounts_billing_status_check,
  add constraint auth_accounts_billing_status_check
    check (billing_status in ('trialing', 'active', 'past_due', 'paused', 'canceled',
                              'unpaid', 'incomplete', 'incomplete_expired')),
  add constraint auth_accounts_stripe_event_backfill_check
    check (stripe_event_created_at is null or stripe_event_id is not null),
  add constraint auth_accounts_stripe_customer_id_format_check
    check (stripe_customer_id is null or stripe_customer_id ~ '^cus_[A-Za-z0-9_]{1,251}$'),
  add constraint auth_accounts_stripe_subscription_id_format_check
    check (stripe_subscription_id is null or stripe_subscription_id ~ '^sub_[A-Za-z0-9_]{1,251}$'),
  add constraint auth_accounts_stripe_event_id_format_check
    check (stripe_event_id is null or stripe_event_id ~ '^evt_[A-Za-z0-9_]{1,251}$'),
  add constraint auth_accounts_stripe_event_pair_check
    check ((stripe_event_id is null) = (stripe_event_created_at is null)),
  add constraint auth_accounts_checkout_lease_pair_check
    check ((checkout_generation is null) = (checkout_lease_expires_at is null)),
  add constraint auth_accounts_checkout_session_format_check
    check (stripe_checkout_session_id is null
           or stripe_checkout_session_id ~ '^cs_(test_|live_)[A-Za-z0-9_]{1,247}$'),
  add constraint auth_accounts_checkout_session_generation_check
    check (stripe_checkout_session_id is null or checkout_generation is not null),
  add constraint auth_accounts_checkout_generation_unique unique (checkout_generation),
  add constraint auth_accounts_checkout_session_unique unique (stripe_checkout_session_id);

alter table auth_private.auth_billing_events
  add column stripe_subscription_id text,
  add column checkout_generation uuid,
  drop constraint auth_billing_event_id_length_check,
  add constraint auth_billing_event_id_format_check
    check (stripe_event_id ~ '^evt_[A-Za-z0-9_]{1,251}$'),
  add constraint auth_billing_event_subscription_format_check
    check (stripe_subscription_id is null or stripe_subscription_id ~ '^sub_[A-Za-z0-9_]{1,251}$');

update auth_private.auth_schema_metadata set version = 8 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0009_runtime_session_policy.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 8 then
    raise exception 'AUTH schema must be at version 8 before applying runtime-session-policy migration';
  end if;
end;
$$;

-- Reassert every security-relevant session default used by the runtime role. The core verifies
-- the effective values on its real pooled connection, so connection-string overrides fail closed.
alter role auth_app set search_path = pg_catalog;
alter role auth_app set statement_timeout = '15s';
alter role auth_app set lock_timeout = '5s';
alter role auth_app set idle_in_transaction_session_timeout = '15s';
alter role auth_app set synchronous_commit = 'on';
alter role auth_app set row_security = 'on';
alter role auth_app set default_transaction_read_only = 'off';
alter role auth_app set client_encoding = 'UTF8';
alter role auth_app set timezone = 'UTC';
alter role auth_app set datestyle = 'ISO, YMD';

update auth_private.auth_schema_metadata set version = 9 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0010_column_privileges_and_rate_scopes.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 9 then
    raise exception 'AUTH schema must be at version 9 before applying column-privilege migration';
  end if;
end;
$$;

-- Remove table-wide UPDATE authority, then grant only columns mutated by the security core.
revoke update on auth_private.auth_accounts from auth_runtime, auth_app;
grant update (
  id_hash, id_fingerprint, id_key_version,
  security_code_hash, security_code_key_version,
  failed_auth_attempts, throttle_until,
  recovery_failed_attempts, recovery_throttle_until,
  billing_status, stripe_customer_id, stripe_subscription_id,
  stripe_event_created_at, stripe_event_id,
  checkout_generation, checkout_lease_expires_at, stripe_checkout_session_id
) on auth_private.auth_accounts to auth_runtime;

revoke update on auth_private.auth_security_keys from auth_runtime, auth_app;
grant update (
  security_key_hash, security_key_fingerprint, security_key_key_version, status, banned_at
) on auth_private.auth_security_keys to auth_runtime;

revoke update on auth_private.auth_recovery_credentials from auth_runtime, auth_app;
grant update (status, revoked_at)
  on auth_private.auth_recovery_credentials to auth_runtime;

revoke update on auth_private.auth_sessions from auth_runtime, auth_app;
grant update (revoked_at) on auth_private.auth_sessions to auth_runtime;

revoke update on auth_private.auth_rate_limits from auth_runtime, auth_app;
grant update (window_started_at, attempts) on auth_private.auth_rate_limits to auth_runtime;

-- Every scope is a closed protocol value. Adding code that uses a new scope requires a migration,
-- preventing misspellings from silently creating ineffective independent counters.
alter table auth_private.auth_rate_limits
  drop constraint auth_rate_limit_scope_check,
  add constraint auth_rate_limit_scope_check check (scope in (
    'register', 'login', 'recovery', 'signed_source', 'account_read',
    'security_key_mutation', 'security_code_mutation',
    'billing_checkout', 'billing_checkout_finalize', 'billing_portal'
  ));

update auth_private.auth_schema_metadata set version = 10 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0011_insert_column_privileges.sql
-- ============================================================================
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

-- ============================================================================
-- Migration: 0012_select_column_privileges.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 11 then
    raise exception 'AUTH schema must be at version 11 before applying SELECT-column migration';
  end if;
end;
$$;

-- Replace table-wide reads with the exact columns referenced by runtime SELECT, UPDATE, DELETE,
-- ON CONFLICT, and RETURNING expressions. Future columns therefore remain unreadable by default.
revoke select on auth_private.auth_schema_metadata from auth_runtime, auth_app;
grant select (singleton, version)
  on auth_private.auth_schema_metadata to auth_runtime;

revoke select on auth_private.auth_accounts from auth_runtime, auth_app;
grant select (
  account_id, id_hash, id_fingerprint, id_key_version,
  security_code_hash, security_code_key_version,
  failed_auth_attempts, throttle_until,
  recovery_failed_attempts, recovery_throttle_until,
  billing_status, stripe_customer_id, stripe_subscription_id,
  created_at, checkout_generation, checkout_lease_expires_at,
  stripe_checkout_session_id
) on auth_private.auth_accounts to auth_runtime;

revoke select on auth_private.auth_security_keys from auth_runtime, auth_app;
grant select (
  key_id, account_id, security_key_hash, security_key_fingerprint,
  security_key_key_version, status, created_at
) on auth_private.auth_security_keys to auth_runtime;

revoke select on auth_private.auth_recovery_credentials from auth_runtime, auth_app;
grant select (
  recovery_id, account_id, recovery_key_hash,
  recovery_key_fingerprint, recovery_key_key_version, status
) on auth_private.auth_recovery_credentials to auth_runtime;

revoke select on auth_private.auth_sessions from auth_runtime, auth_app;
grant select (
  session_id, account_id, authenticating_key_id,
  token_fingerprint, expires_at, created_at, revoked_at
) on auth_private.auth_sessions to auth_runtime;

revoke select on auth_private.auth_audit_events from auth_runtime, auth_app;
grant select (
  event_id, account_id, event_type, occurred_at,
  previous_event_mac, event_mac, audit_key_version, metadata
) on auth_private.auth_audit_events to auth_runtime;

revoke select on auth_private.auth_billing_events from auth_runtime, auth_app;
-- ON CONFLICT (stripe_event_id) requires read access to its conflict target.
grant select (stripe_event_id)
  on auth_private.auth_billing_events to auth_runtime;

revoke select on auth_private.auth_rate_limits from auth_runtime, auth_app;
grant select (scope, client_fingerprint, window_started_at, attempts)
  on auth_private.auth_rate_limits to auth_runtime;

revoke select on auth_private.auth_internal_request_nonces from auth_runtime, auth_app;
-- DELETE ... WHERE expires_at < now() requires SELECT on the condition column.
grant select (expires_at)
  on auth_private.auth_internal_request_nonces to auth_runtime;

update auth_private.auth_schema_metadata set version = 12 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0013_constrained_maintenance.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 12 then
    raise exception 'AUTH schema must be at version 12 before applying constrained maintenance';
  end if;
end;
$$;

-- The runtime may request cleanup, but the database owner fixes which rows qualify. This prevents
-- a stolen runtime role from clearing live replay nonces, active throttles, or current sessions.
create or replace function auth_private.auth_cleanup_expired_runtime_state()
returns void
language plpgsql
security definer
set search_path = pg_catalog
as $$
begin
  delete from auth_private.auth_internal_request_nonces
    where expires_at < pg_catalog.now();
  delete from auth_private.auth_rate_limits
    where window_started_at < pg_catalog.now() - interval '1 day';
  delete from auth_private.auth_sessions
    where expires_at < pg_catalog.now() - interval '1 day'
       or revoked_at < pg_catalog.now() - interval '1 day';
end;
$$;

revoke all on function auth_private.auth_cleanup_expired_runtime_state()
  from public, auth_runtime, auth_app;
grant execute on function auth_private.auth_cleanup_expired_runtime_state()
  to auth_runtime;

revoke delete on auth_private.auth_sessions from auth_runtime, auth_app;
revoke delete on auth_private.auth_rate_limits from auth_runtime, auth_app;
revoke delete on auth_private.auth_internal_request_nonces from auth_runtime, auth_app;
revoke select (expires_at) on auth_private.auth_internal_request_nonces
  from auth_runtime, auth_app;

drop policy auth_runtime_internal_request_nonces_delete
  on auth_private.auth_internal_request_nonces;

update auth_private.auth_schema_metadata set version = 13 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0014_exact_rls_policies.sql
-- ============================================================================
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

-- ============================================================================
-- Migration: 0015_sqlx_session_compatibility.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 14 then
    raise exception 'AUTH schema must be at version 14 before applying SQLx session compatibility migration';
  end if;
end;
$$;

-- SQLx normalizes PostgreSQL DateStyle to ISO, MDY for deterministic typed decoding.
-- Record the same closed session default so the configured role and effective connection agree.
alter role auth_app set datestyle = 'ISO, MDY';

update auth_private.auth_schema_metadata set version = 15 where singleton = true;

commit;

-- ============================================================================
-- Migration: 0016_recovery_transaction_timeout.sql
-- ============================================================================
begin;

do $$
begin
  if (select version from auth_private.auth_schema_metadata where singleton = true) is distinct from 15 then
    raise exception 'AUTH schema must be at version 15 before applying recovery transaction timeout migration';
  end if;
end;
$$;

-- Recovery performs deliberately expensive Argon2 verification while holding account locks.
-- Keep the idle transaction timeout bounded, but above the measured recovery work duration.
alter role auth_app set idle_in_transaction_session_timeout = '30s';

update auth_private.auth_schema_metadata set version = 16 where singleton = true;

commit;
