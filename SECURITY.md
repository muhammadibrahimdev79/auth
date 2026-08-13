# AUTH Rust-core security model

This document describes the Rust security core, its Supabase/PostgreSQL API mode, and the retained
local SQLite CLI mode. It is not a claim that an unconfigured deployment is production-ready.

## Assets and attackers

Assets are plaintext credentials while in use, versioned master-secret material, derived peppers
and HMAC keys, the SQLite database, and the audit trail. Relevant
attackers include a remote caller through the network API, a malicious local user, a
database thief, and a compromised application host.

## Protections provided here

- ID, Security Code, Security Key, and Recovery Key are stored as salted Argon2id hashes with
  domain-separated HKDF/HMAC peppers. Lookup identifiers are domain-separated HMAC fingerprints.
- Generated credentials use direct OS randomness and a tested 90-symbol alphabet with no duplicate
  entries; the 77-character Recovery Key alone carries approximately 500 bits of generated entropy.
- Authentication requires ID + Security Code + an owned active Security Key. The web recovery API
  requires ID + the active Recovery Key and a genuinely new Security Code, then atomically rotates
  every access credential. The local recovery CLI uses the identical credential model; there is no
  officer token, administrative override, alternate identity proof, or recovery bypass.
  SQLite schema v9 atomically removes the obsolete authority-identity audit field and rechains
  retained events under the domain-separated `AUDIT/v3` format during migration.
- Dummy hashes are generated once per process and failed lookups retain comparable Argon2 work.
  Login and recovery also use a fixed number of indexed database lookups for known and unknown IDs,
  including during multi-version key rotation, to reduce account-enumeration timing signals. A
  keyed per-ID transaction advisory lock is acquired before lookup for both existing and unknown
  IDs, removing the row-lock contention distinction under coordinated concurrent attempts. The
  oldest accepted ID key keeps that lock namespace stable during one-version rolling rotations.
- SQLite mutations use `BEGIN IMMEDIATE`; PostgreSQL mutations use ordered account/session row
  locks. Both paths use parameterized SQL, ownership predicates, foreign keys, unique constraints,
  and persistent progressive throttling. A composite foreign key makes it impossible for a session
  row to reference a Security Key owned by another account; authenticated queries repeat that
  ownership predicate as defense in depth.
- Audit records form a versioned HMAC chain. PostgreSQL audit access is append-only for the runtime
  role, and database constraints reject malformed hashes, fingerprints, MACs, and metadata.
  Startup verifies the complete PostgreSQL chain in bounded-memory pages, then maintenance verifies
  each appended segment and confirms that the last committed checkpoint still exists unchanged.
  A cryptographic mismatch or missing committed checkpoint permanently latches the running process
  unhealthy; health checks and authenticated API work remain fail-closed even if the damaged tail
  is later removed. Recovery requires remediation followed by a restart that re-verifies the full
  chain. A three-minute heartbeat also fails health checks and authenticated work closed if the
  detached audit monitor stalls or terminates. Historical subject IDs are immutable even after an
  account is deleted.
  SQLite integrity and foreign-key checks run after schema migration.
- Release builds require an external master secret. Development key fallbacks are compiled only
  into debug builds.
- Rust and JavaScript dependencies are committed in lockfiles and audited in CI. `cargo-deny`
  rejects unknown registries, Git dependencies, wildcard requirements, unapproved licenses, and
  undocumented duplicate versions. pnpm delays ordinary new releases for three days, rejects
  unreviewed package install scripts, and applies narrowly documented patched-version overrides.
  The exact Vercel CLI is part of the audited lockfile. A checksum-verified Gitleaks binary scans
  the full Git history in verification and immediately before a production deployment can begin.
- The production Rust binary runs as the distroless image's fixed non-root identity. Its
  digest-pinned runtime contains the C runtime and certificates needed by the binary, but no shell
  or package manager. CI and the production gate verify Google's keyless Sigstore identity for the
  exact runtime digest. The copied executable is non-writable and Rust backtraces are disabled.
  Release compilation enables checked arithmetic, whole-program LTO, one codegen unit, stripped
  symbols, and abort-on-panic so an invariant failure terminates rather than unwinding through the
  security service.

## Network API and Supabase

`auth server` exposes bounded JSON endpoints for registration, login, recovery, session lookup,
session revocation, Security Key management, Security Code rotation, and internal billing updates.
Successful login creates a 576-bit random, opaque, 15-minute session capability encoded with
unpadded URL-safe Base64; only its keyed fingerprint is persisted. Its dedicated alphabet is safe
for both `__Host-` cookies and `Authorization: Bearer` transport and is not reused for customer
credentials. Explicit logout revokes the session and records that revocation in the audit chain.
The browser retains its cookie if the core cannot confirm that revocation, allowing a safe retry
instead of silently abandoning a potentially live token. A definitive `401` proves the capability
is already unusable, so account checks and logout erase the stale local cookie and site storage;
transient `429`/`5xx` failures retain it for a later revocation retry.
Next.js treats even successful core responses as untrusted protocol input: response bodies are
byte-bounded, decoded as strict UTF-8 JSON, checked against exact shapes and credential alphabets,
and reduced to expected fields before anything reaches browser JavaScript. Session expiration is
also constrained to the core's short issuance window.
Each account is bounded to eight live sessions and ten active Security Keys; the oldest live
sessions are revoked when the session bound is reached. Recovery revokes all live sessions and
active Security Keys.
The server drains in-flight requests on Ctrl+C and Unix SIGTERM so deploy shutdowns do not
arbitrarily interrupt committed security operations.
Every `/v1` request is authenticated with a versioned HMAC-SHA256 signature derived from the
Vercel/Fly shared service secret. The signature binds the timestamp, fresh 256-bit nonce, HTTP
method, exact path, SHA-256 body digest, authorization capability, and forwarded rate-limit
identity. The core accepts only its exact route/method matrix, canonical query-free origin-form
targets, one exact `application/json` header, and the expected empty-versus-JSON body shape,
eliminating alternate request representations before signature work.
Duplicate signed or security-relevant headers are rejected. The core accepts only a 30-second clock window and
atomically consumes each nonce in PostgreSQL, preventing cross-instance replay and request
alteration. The frontend forwards Vercel's canonical client address; the core
parses and canonicalizes it, stores only its keyed fingerprint, and enforces shared PostgreSQL
per-minute limits before Argon2. Rate-limit counters saturate instead of risking integer overflow.
The core refuses startup with a pre-2024 wall clock; later backward clock jumps make the audit
heartbeat appear future-dated and fail authenticated work closed.
Argon2 operations are also guarded by a process-wide concurrency semaphore. CORS accepts exactly
the configured frontend origin, while the Vercel application calls the core server-to-server.
After Fly has parsed and forwarded request headers, an outer 20-second application deadline covers
body receipt, service-signature verification, database work, and handlers, so an unsigned slow
body cannot retain a core request slot indefinitely. Fly remains responsible for client-facing
header and connection timeouts.
Canceled Argon tasks keep their owned admission permits until the blocking work actually ends.
Release startup requires that origin to be bare HTTPS, and Argon2 concurrency is constrained to
1–8 to make memory consumption operationally bounded. The frontend applies the same bare-HTTPS
origin validation to browser-origin checks and Stripe redirect URLs.
Fly request admission is capped just above the 20-connection database pool, and its 30-second
SIGTERM window allows the core to drain in-flight work before machine termination.
The core can temporarily accept one distinct previous service secret so Vercel and Fly can rotate
that boundary without downtime; operators remove the previous secret immediately after rollout.
Both the Rust core and Next.js reject service secrets shorter than a 32-byte Base64 encoding,
non-visible-ASCII values, and obvious low-diversity patterns before they can protect requests.
Application state retains only fixed-length domain-separated HMAC signing keys, and signature
verification is constant-time, rather than retaining long-lived plaintext copies loaded from the
environment. The core replaces caller-supplied request IDs, removes service-signature headers
before handlers run, emits no-store/nosniff/referrer response policy, and records only Rust error
categories rather than database messages that could contain constraint or row details. The Next.js
service refuses redirects from the configured Rust origin, preventing 307/308 forwarding of
credential-bearing request bodies or signed headers to another host.

The Supabase migrations move every AUTH table into the non-exposed `auth_private` schema, retain
RLS, and create policies only for the narrowly granted `auth_runtime` group. The passwordless
`auth_app` login receives that membership and no schema-creation, owner, superuser, or `BYPASSRLS`
authority; its password is provisioned out-of-band. The core requires the exact `auth_app` role,
its bounded connection limit, those privilege invariants, and live TLS at startup. Schema v9 pins
the login role to `pg_catalog` search resolution, 15-second statement and idle-transaction
timeouts, a 5-second lock timeout, synchronous commit, active RLS, writable transactions, UTF-8,
UTC, and ISO dates. The core checks the effective values on its actual pooled connection and
refuses connection-string overrides or configuration drift. Schema v10 removes table-wide UPDATE
from accounts, Security Keys, recovery records, sessions, and rate-limit state. Exact column grants
leave ownership identifiers, record identifiers, creation times, session capabilities and expiry,
and recovery credential material immutable to the runtime role. Startup and deployment compare
every mutable column against that allowlist. Schema v11 also removes table-wide INSERT from every
writable table. Exact per-table column grants
allow only the fields supplied by the core's parameterized statements; database-generated IDs,
timestamps, initial status, counters, and revocation state cannot be injected by the runtime.
Schema v12 replaces table-wide SELECT with exact read-column grants, so newly added fields remain
unreadable by default. Schema v13 removes the runtime's direct DELETE authority over sessions,
rate limits, and replay nonces, as well as every nonce read. Scheduled maintenance invokes a
fixed-search-path `SECURITY DEFINER` routine whose owner-controlled predicates remove only expired
state. Schema v14 replaces every remaining `FOR ALL` RLS rule with separate SELECT, INSERT, and
UPDATE policies only where required; no runtime table has a DELETE policy. Startup, deployment
verification, and live CI probes enforce these operation-specific allowlists, the exact 21-policy
RLS matrix, and the routine boundary. The browser
receives neither a Supabase key nor `DATABASE_URL`. Release builds
force PostgreSQL `verify-full` with the configured Supabase CA; only debug builds can explicitly opt
into plaintext local PostgreSQL. Stripe signs webhook requests with its separate webhook secret;
verified billing changes cross the internal service boundary and are added to the audit chain.
Billing never becomes an authentication factor. Checkout uses a database-serialized generation
lease plus a generation-scoped Stripe idempotency key; the shorter Stripe Session lifetime makes
replacement generations non-overlapping. Subscription metadata must match that generation, the
exact configured Price, quantity one, the account-bound Customer, and the current subscription
state. Terminal events clear the subscription binding while retaining the Customer for safe reuse;
late events from an old subscription cannot re-bind it. Event IDs are deduplicated and live
subscription retrieval makes out-of-order webhook delivery converge on Stripe's current state.

## Local SQLite database configuration

Connections initialized by `migrate_database` enable foreign keys, WAL, a five-second busy timeout,
`synchronous=FULL`, `secure_delete=ON`, `trusted_schema=OFF`, memory-backed temporary storage, and
SQLite defensive mode. WAL improves reader/writer concurrency but its `-wal` and `-shm` files are
part of the sensitive database state and must be protected and backed up consistently. `FULL`
synchronous favors crash durability over throughput. `secure_delete` reduces ordinary deleted-page
residue but is not a substitute for encrypted storage or media sanitization. Memory temp storage
avoids plaintext temp files at the cost of bounded process memory pressure.

## Key rotation

Set `AUTH_KEY_VERSION` to the new positive version and `AUTH_MASTER_SECRET_HEX` to its secret. During
transition, set `AUTH_PREVIOUS_MASTER_SECRETS` to comma-separated `version:hex` entries. Previous
versions must be unique and lower than the current version; all master-secret material must also be
distinct, 32–64 CSPRNG-generated bytes, and contain at least 16 distinct byte values. New hashes,
fingerprints, and audit
events always use the current version; reads select the exact configured version recorded beside
the protected value. A successful three-credential login transactionally re-hashes and
re-fingerprints the ID, Security Code, and authenticating Security Key when any uses an older key
version. Audit events carry `audit_key_version`, so mixed-version chains remain verifiable while
the corresponding old audit keys are configured. Session fingerprints intentionally have no
rotation grace: changing the master secret invalidates all pre-rotation 15-minute session
capabilities and requires fresh three-credential authentication.

One-way hashes and keyed fingerprints cannot be migrated without plaintext. Users must
authenticate or complete approved recovery before an old version can be retired. An operator must
not remove a previous key until database version counts show that no live credential or retained
audit event needs it. Retained audit history makes old audit keys long-lived unless an
externally anchored, explicitly authorized audit re-chaining/export process is introduced.

## Denial of service and resource limits

Production Argon2id uses 64 MiB, three passes, and one lane. A normal attempt and a recovery attempt
each perform three verifications; a successful recovery additionally computes three new hashes.
Invalid-user timing equalization deliberately retains this
work. The API adds bounded request bodies, global Argon2 concurrency admission, per-account
progressive throttling, and PostgreSQL-backed per-source rate limits using keyed address
fingerprints. IPv6 privacy addresses are aggregated into canonical `/64` source buckets, while
IPv4 and IPv4-mapped IPv6 addresses share the same exact-address bucket. Blocking Argon2 tasks
retain an owned admission permit even if their HTTP handler is cancelled, preventing disconnects
from bypassing the memory bound. The signature middleware applies a 600-request/minute source
ceiling after HMAC verification but before replay-nonce insertion; the source-counter update and
accepted nonce are committed atomically. Over-limit traffic therefore cannot create unbounded
nonce rows or reach session lookup. Every customer-session endpoint also requires that source
address inside the signed request. Authenticated metadata
reads are additionally limited to 120/minute per account, Security Key mutations to 20/minute, and
Security Code mutations to 3/minute. A trusted edge is still required
for volumetric and widely distributed denial-of-service traffic. In-process secrets can be read by
a fully compromised host, and
swapping/core dumps may copy sensitive memory despite `Zeroize`.

## Limitations and production blockers

- The API enforces keyed per-source rate limits, but Fly.io or another trusted edge must still
  absorb volumetric and widely distributed attacks before they consume application connections.
- The environment is a replaceable `SecretProvider`, but environment variables are not an ideal
  production secret transport; use an HSM/KMS/TPM/OS-backed provider in deployment.
- A local database attacker who can truncate the final audit records can evade detection without an
  external signed checkpoint, transparency log, or remote append-only sink. The server emits the
  committed audit head every minute for an external Fly log drain to retain; operators must
  actually configure that independent retention. Modification, middle deletion, reordering, and
  insertion are detected locally.
- SQLite files are not encrypted by this layer. Disk/database encryption, filesystem permissions,
  backups, rollback protection, monitoring, and incident response are deployment responsibilities.
- Nine decimal digits provide limited online-guessing entropy; throttling and network controls are
  mandatory. A compromised application host can capture credentials and master keys.
- Availability under process crashes, power loss, disk-full conditions, hostile filesystem
  rollback, and very high contention still requires platform-specific integration testing.

