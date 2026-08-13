# AUTH

AUTH is a paid authentication service with an intentionally narrow customer credential model:

- normal access requires **ID + Security Code + Security Key**;
- recovery requires **ID + Recovery Key + a new Security Code** and rotates the Security Code, Security Key, and Recovery Key;
- local and network recovery expose no officer token, administrator key, alternate identity proof, or override path;
- email, password, social login, magic links, phone numbers, passkeys, and usernames are not account credentials.

Stripe may collect payment and billing-contact details inside its hosted Checkout. Those details
remain billing data and are never accepted or stored by the AUTH security core as login identity.

The repository contains a Next.js application for Vercel, one Rust security-core source file for
Fly.io, ordered Supabase PostgreSQL migrations, and Stripe subscription synchronization.

## Architecture

```text
Browser ──HTTPS──> Next.js / Vercel ──HTTPS──> Rust / Fly.io ──TLS──> Supabase Postgres
                         │                         ▲
                         └──── Stripe Checkout ───┘ billing webhook
```

The browser never receives a Supabase key, database connection string, or Rust-core service
secret. Next.js authenticates every `/v1` request with a short-lived HMAC signature binding the
method, path, body, authorization capability, and forwarded rate-limit identity, plus
a PostgreSQL-enforced one-time nonce. The Rust core rejects query strings, absolute-form targets,
unknown route/method pairs, noncanonical content types, and unexpected empty or nonempty bodies
before signature verification. After the Rust core
verifies all three login credentials, Next.js validates the returned 576-bit URL-safe session
capability and stores it in a 15-minute `HttpOnly`, `Secure`, `SameSite=Strict` cookie. Billing is attached to the internal account
UUID and never becomes an authentication method.

## Local verification

```text
cargo test
cargo clippy --all-targets -- -D warnings
cargo run -- server

cd web
pnpm install --frozen-lockfile
pnpm test
pnpm lint
pnpm audit
pnpm build
pnpm dev
```

Dependency installation is lockfile-enforced. pnpm quarantines ordinary releases for three days,
denies unreviewed install scripts, and permits only audited exact build-script versions. The
deployment workflow uses the repository-locked Vercel CLI rather than installing a mutable global
tool. CI also runs Cargo advisory/license/source policy checks and scans the complete Git history
for committed secrets.

Apply every SQL file in [`supabase/migrations`](supabase/migrations) in filename order before
starting server mode. Copy
the root `.env.example` values into your local secret manager and `web/.env.example` into
`web/.env.local`. Never commit real values.

## Supabase

1. Create a Supabase project and obtain its **session pooler** PostgreSQL connection string (port
   5432), which Supabase recommends for a persistent IPv4 backend such as a Fly Machine.
2. Enable database SSL enforcement, download the project CA certificate from Database Settings,
   and store the base64-encoded PEM as Fly secret `AUTH_DATABASE_CA_CERT_BASE64`. Production builds
   force PostgreSQL `verify-full`; a connection string cannot weaken this setting.
3. Apply every file in `supabase/migrations` in filename order using the administrative `postgres`
   connection. The migrations create `auth_app` with no password and grant only the operations the
   security core requires.
4. Set the runtime password out-of-band. In an interactive administrative `psql` session, run
   `\password auth_app`; do not put the generated password in a migration or shell history.
5. Build Fly's `DATABASE_URL` with the runtime username `auth_app.PROJECT_REF` for the shared
   session pooler. Keep the administrative migration URL separate from the runtime secret.
6. Give the runtime `DATABASE_URL` only to Fly.io. The core refuses owner, superuser, `BYPASSRLS`,
   schema-creator, or unexpected role memberships at startup. AUTH tables live in the private
   `auth_private` schema, outside the Supabase Data API, with RLS retained as another boundary.
   Schema v9 also pins the runtime role's secure search path, timeouts, synchronous commit, RLS,
   UTF-8, UTC, and transaction defaults; the live pooled connection must match them exactly.
   Schema v10 replaces table-wide updates with exact column grants and closes the database
   allowlist over every rate-limit scope used by the core. Schema v11 likewise replaces
   table-wide inserts with exact column grants, leaving database defaults and immutable lifecycle
   fields outside the runtime's INSERT authority. Schema v12 applies the same deny-by-default
   policy to reads. Schema v13 removes direct cleanup deletes and nonce reads from the runtime;
   an owner-executed routine can delete only already-expired nonce, throttle, and session state.
   Schema v14 replaces legacy `FOR ALL` RLS policies with the same exact command matrix enforced by
   runtime privileges.

## Fly.io security core

1. Change the globally unique `app` value in `fly.toml` if necessary.
2. Generate independent high-entropy values for the master key and internal service boundary;
   for example, `openssl rand -hex 32` for `AUTH_MASTER_SECRET_HEX` and
   `openssl rand -base64 48` for `AUTH_INTERNAL_API_SECRET`. Startup rejects short or structurally
   low-diversity material. Never derive one from the other.
3. Configure secrets and deploy:

```text
fly secrets set DATABASE_URL="postgresql://auth_app.PROJECT_REF:...@HOST:5432/postgres" AUTH_DATABASE_CA_CERT_BASE64="..." AUTH_MASTER_SECRET_HEX="..." AUTH_INTERNAL_API_SECRET="..." AUTH_ALLOWED_ORIGIN="https://YOUR_VERCEL_DOMAIN"
fly deploy
```

Keep at least 1 GB RAM. Each production Argon2id operation uses 64 MiB, and the default global
admission limit permits two concurrent credential requests per machine.

For zero-downtime rotation of the Vercel/Fly service secret, deploy Fly with the new
`AUTH_INTERNAL_API_SECRET` and the old value in `AUTH_PREVIOUS_INTERNAL_API_SECRET`, update Vercel's
`AUTH_INTERNAL_API_SECRET`, then remove the previous Fly secret immediately. Never retain two
accepted values as a steady state.

Configure a Fly log drain with independent retention. The core emits the committed audit-chain
head every minute; those external checkpoints make database-tail truncation detectable outside the
database itself.

## Stripe and Vercel

1. Create a recurring Stripe Price and set `STRIPE_PRICE_ID` in Vercel.
   Use a live-mode restricted Stripe key granting only the Checkout, Customer, Subscription, and
   Billing Portal operations used by the server; production rejects test-mode API keys.
2. Point a Stripe webhook at `https://YOUR_VERCEL_DOMAIN/api/stripe/webhook` and subscribe to
   `customer.subscription.created`, `.updated`, and `.deleted`.
3. Set all values from `web/.env.example` in the Vercel project. `AUTH_INTERNAL_API_SECRET` must
   match Fly.io; `AUTH_CORE_URL` is the Fly HTTPS origin. Set `NEXT_PUBLIC_APP_URL` to the exact
   public Vercel origin without a trailing slash.
4. Import the repository into Vercel with **Root Directory** set to `web`, then deploy.

Checkout creation uses a PostgreSQL-backed 35-minute generation lease and a matching Stripe
idempotency key. A Checkout Session expires first, after 31 minutes, so a crashed or abandoned
attempt cannot overlap its replacement. Completed subscriptions reuse the account's bound Stripe
Customer; nonterminal subscriptions are sent to the portal instead of creating a duplicate.
Webhook processing retrieves current subscription state, verifies the exact configured Price and
quantity, and accepts a new subscription only when its signed metadata matches the live checkout
generation. Configure Stripe to deliver only the three event types listed above and enable the
customer portal.

Deployment itself requires access to the owner's Supabase, Fly.io, Stripe, and Vercel accounts.
After those projects and secrets exist, `.github/workflows/deploy.yml` provides a manual,
production-environment-gated release. It first passes Rust and web verification, then proceeds in
dependency order: database migration with the owner URL, Fly core using its separate runtime URL,
then the Vercel web application. It expects repository secrets
`SUPABASE_DB_URL`, `FLY_API_TOKEN`,
`VERCEL_TOKEN`, `VERCEL_ORG_ID`, and `VERCEL_PROJECT_ID`.

## Security boundaries

Credentials are Argon2id-hashed after domain-separated HMAC peppering. Lookup fingerprints,
session fingerprints, and the audit chain use separately derived HKDF keys. The database contains
no plaintext customer credential. Recovery requires a different Security Code and revokes all
sessions and active Security Keys before issuing replacements. See [SECURITY.md](SECURITY.md) for
remaining operational requirements.
