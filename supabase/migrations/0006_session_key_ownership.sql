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
