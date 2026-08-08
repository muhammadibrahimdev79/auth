# OAT Rust-core security model

This document describes the current Rust and SQLite layer. It is not a claim that the complete
system is production-ready.

## Assets and attackers

Assets are plaintext credentials while in use, versioned master-secret material, derived peppers
and HMAC keys, officer recovery capabilities, the SQLite database, and the audit trail. Relevant
attackers include a remote caller through a future network layer, a malicious local user, a
database thief, a compromised application host, and a malicious or compromised officer.

## Protections provided here

- ID, Security Code, Security Key, and Recovery Key are stored as salted Argon2id hashes with
  domain-separated HKDF/HMAC peppers. Lookup identifiers are domain-separated HMAC fingerprints.
- Authentication requires ID + Security Code + an owned active Security Key. Recovery requires ID
  + the active Recovery Key + a short-lived capability from the configured officer authenticator.
- Dummy hashes are generated once per process and failed lookups retain comparable Argon2 work.
- Mutations use `BEGIN IMMEDIATE`, parameterized SQL, ownership predicates, foreign keys, unique
  constraints, and persistent progressive throttling.
- Audit records form a versioned HMAC chain. Historical subject IDs are immutable even after an
  account is deleted. SQLite integrity and foreign-key checks run after schema migration.
- Release builds require an external master secret and external officer authenticator command.
  The development fallbacks are compiled only into debug builds.

## Database configuration

Connections initialized by `migrate_database` enable foreign keys, WAL, a five-second busy timeout,
`synchronous=FULL`, `secure_delete=ON`, `trusted_schema=OFF`, memory-backed temporary storage, and
SQLite defensive mode. WAL improves reader/writer concurrency but its `-wal` and `-shm` files are
part of the sensitive database state and must be protected and backed up consistently. `FULL`
synchronous favors crash durability over throughput. `secure_delete` reduces ordinary deleted-page
residue but is not a substitute for encrypted storage or media sanitization. Memory temp storage
avoids plaintext temp files at the cost of bounded process memory pressure.

## Key rotation

Set `OAT_KEY_VERSION` to the new positive version and `OAT_MASTER_SECRET_HEX` to its secret. During
transition, set `OAT_PREVIOUS_MASTER_SECRETS` to comma-separated `version:hex` entries. Previous
versions must be unique and lower than the current version. New hashes, fingerprints, and audit
events always use the current version; reads select the exact configured version recorded beside
the protected value. Audit events carry `audit_key_version`, so mixed-version chains remain
verifiable while the corresponding old audit keys are configured.

One-way hashes and keyed fingerprints cannot be migrated without plaintext. Users must
authenticate or complete approved recovery and receive reissued credentials before an old version
can be retired. The current CLI does not automatically rehash every credential during login, so an
operator must not remove a previous key until database version counts show that no live credential
or retained audit event needs it. Retained audit history makes old audit keys long-lived unless an
externally anchored, explicitly authorized audit re-chaining/export process is introduced.

## Denial of service and resource limits

Production Argon2id uses 64 MiB, three passes, and one lane. A normal attempt performs three
verifications; recovery performs two. Invalid-user timing equalization deliberately retains this
work. The application-level persistent throttle is account-oriented and cannot rate-limit random
IDs. Any network service must add bounded request bodies, connection limits, concurrency admission,
and source/IP/device-aware rate limiting before calling this core. In-process secrets can be read by
a fully compromised host, and swapping/core dumps may copy sensitive memory despite `Zeroize`.

## Limitations and production blockers

- No network-edge rate limiter or global Argon2 concurrency semaphore exists in this CLI core.
- The environment is a replaceable `SecretProvider`, but environment variables are not an ideal
  production secret transport; use an HSM/KMS/TPM/OS-backed provider in deployment.
- The external officer command is only an integration boundary. Its IAM strength, executable
  integrity, identity lifecycle, and in-person procedure are outside this crate.
- A local database attacker who can truncate the final audit records can evade detection without an
  external signed checkpoint, transparency log, or remote append-only sink. Modification, middle
  deletion, reordering, and insertion are detected.
- SQLite files are not encrypted by this layer. Disk/database encryption, filesystem permissions,
  backups, rollback protection, monitoring, and incident response are deployment responsibilities.
- Nine decimal digits provide limited online-guessing entropy; throttling and network controls are
  mandatory. A compromised application host can capture credentials and master keys.
- Availability under process crashes, power loss, disk-full conditions, hostile filesystem
  rollback, and very high contention still requires platform-specific integration testing.

