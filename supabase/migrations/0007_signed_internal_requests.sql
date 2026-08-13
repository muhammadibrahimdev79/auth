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
