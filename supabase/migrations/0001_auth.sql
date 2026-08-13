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
