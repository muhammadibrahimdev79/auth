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
