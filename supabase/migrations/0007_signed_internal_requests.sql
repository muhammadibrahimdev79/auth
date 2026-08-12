begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 6 then
    raise exception 'OATH schema must be at version 6 before applying signed-request migration';
  end if;
end;
$$;

create table oath_private.oath_internal_request_nonces (
  nonce_fingerprint text primary key check (nonce_fingerprint ~ '^[0-9a-f]{64}$'),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  constraint oath_internal_request_nonce_expiry_check check (expires_at > created_at)
);

create index oath_internal_request_nonces_expiry_idx
  on oath_private.oath_internal_request_nonces(expires_at);

alter table oath_private.oath_internal_request_nonces enable row level security;
grant insert, delete on oath_private.oath_internal_request_nonces to oath_runtime;
create policy oath_runtime_internal_request_nonces_insert
  on oath_private.oath_internal_request_nonces
  for insert to oath_runtime with check (true);
create policy oath_runtime_internal_request_nonces_delete
  on oath_private.oath_internal_request_nonces
  for delete to oath_runtime using (true);
update oath_private.oath_schema_metadata set version = 7 where singleton = true;

commit;
