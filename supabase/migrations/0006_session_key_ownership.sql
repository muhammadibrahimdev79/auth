begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 5 then
    raise exception 'OATH schema must be at version 5 before applying session-key ownership migration';
  end if;

  if exists (
    select 1
    from oath_private.oath_sessions s
    join oath_private.oath_security_keys k on k.key_id = s.authenticating_key_id
    where k.account_id <> s.account_id
  ) then
    raise exception 'cross-account Security Key references exist in OATH sessions';
  end if;
end;
$$;

alter table oath_private.oath_security_keys
  add constraint oath_security_keys_account_key_unique unique (account_id, key_id);

alter table oath_private.oath_sessions
  drop constraint oath_sessions_authenticating_key_id_fkey,
  add constraint oath_sessions_authenticating_key_ownership_fkey
    foreign key (account_id, authenticating_key_id)
    references oath_private.oath_security_keys(account_id, key_id)
    on delete cascade;

update oath_private.oath_schema_metadata set version = 6 where singleton = true;

commit;
