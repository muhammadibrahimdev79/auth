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
