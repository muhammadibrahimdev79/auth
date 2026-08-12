begin;

do $$
begin
  if (select version from oath_private.oath_schema_metadata where singleton = true) is distinct from 7 then
    raise exception 'OATH schema must be at version 7 before applying billing-state migration';
  end if;
end;
$$;

alter table oath_private.oath_accounts
  add column stripe_event_id text,
  add column checkout_generation uuid,
  add column checkout_lease_expires_at timestamptz,
  add column stripe_checkout_session_id text;

update oath_private.oath_accounts account
set stripe_event_id = (
  select stripe_event_id
  from oath_private.oath_billing_events event
  where event.account_id = account.account_id
    and event.stripe_created_at = account.stripe_event_created_at
  order by stripe_event_id desc
  limit 1
)
where account.stripe_event_created_at is not null;

alter table oath_private.oath_accounts
  drop constraint oath_accounts_billing_status_check,
  add constraint oath_accounts_billing_status_check
    check (billing_status in ('trialing', 'active', 'past_due', 'paused', 'canceled',
                              'unpaid', 'incomplete', 'incomplete_expired')),
  add constraint oath_accounts_stripe_event_backfill_check
    check (stripe_event_created_at is null or stripe_event_id is not null),
  add constraint oath_accounts_stripe_customer_id_format_check
    check (stripe_customer_id is null or stripe_customer_id ~ '^cus_[A-Za-z0-9_]{1,251}$'),
  add constraint oath_accounts_stripe_subscription_id_format_check
    check (stripe_subscription_id is null or stripe_subscription_id ~ '^sub_[A-Za-z0-9_]{1,251}$'),
  add constraint oath_accounts_stripe_event_id_format_check
    check (stripe_event_id is null or stripe_event_id ~ '^evt_[A-Za-z0-9_]{1,251}$'),
  add constraint oath_accounts_stripe_event_pair_check
    check ((stripe_event_id is null) = (stripe_event_created_at is null)),
  add constraint oath_accounts_checkout_lease_pair_check
    check ((checkout_generation is null) = (checkout_lease_expires_at is null)),
  add constraint oath_accounts_checkout_session_format_check
    check (stripe_checkout_session_id is null
           or stripe_checkout_session_id ~ '^cs_(test_|live_)[A-Za-z0-9_]{1,247}$'),
  add constraint oath_accounts_checkout_session_generation_check
    check (stripe_checkout_session_id is null or checkout_generation is not null),
  add constraint oath_accounts_checkout_generation_unique unique (checkout_generation),
  add constraint oath_accounts_checkout_session_unique unique (stripe_checkout_session_id);

alter table oath_private.oath_billing_events
  add column stripe_subscription_id text,
  add column checkout_generation uuid,
  drop constraint oath_billing_event_id_length_check,
  add constraint oath_billing_event_id_format_check
    check (stripe_event_id ~ '^evt_[A-Za-z0-9_]{1,251}$'),
  add constraint oath_billing_event_subscription_format_check
    check (stripe_subscription_id is null or stripe_subscription_id ~ '^sub_[A-Za-z0-9_]{1,251}$');

update oath_private.oath_schema_metadata set version = 8 where singleton = true;

commit;
