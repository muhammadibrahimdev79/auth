begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 8 then
    raise exception 'OATH schema must be at version 8 before applying runtime-session-policy migration';
  end if;
end;
$$;

-- Reassert every security-relevant session default used by the runtime role. The core verifies
-- the effective values on its real pooled connection, so connection-string overrides fail closed.
alter role oath_app set search_path = pg_catalog;
alter role oath_app set statement_timeout = '15s';
alter role oath_app set lock_timeout = '5s';
alter role oath_app set idle_in_transaction_session_timeout = '15s';
alter role oath_app set synchronous_commit = 'on';
alter role oath_app set row_security = 'on';
alter role oath_app set default_transaction_read_only = 'off';
alter role oath_app set client_encoding = 'UTF8';
alter role oath_app set timezone = 'UTC';
alter role oath_app set datestyle = 'ISO, YMD';

update oath_private.oath_schema_metadata set version = 9 where singleton = true;

commit;
