// The complete AUTH authentication implementation lives in this single Rust source file.
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::Rng;
use rusqlite::{
    Connection, Error, ErrorCode, OptionalExtension, Transaction, TransactionBehavior,
    config::DbConfig, params,
};
use sha2::{Digest, Sha256};
use std::{
    env,
    io::{self, BufRead, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
use std::cell::Cell;

const SCHEMA_VERSION: i64 = 9;
const DEFAULT_KEY_VERSION: i64 = 1;
const AUTH_ID_LENGTH: usize = 99;
const SECURITY_KEY_LENGTH: usize = 999;
const RECOVERY_KEY_LENGTH: usize = 77;
const CODE_LENGTH: usize = 9;
const MAX_ACTIVE_SECURITY_KEYS: i64 = 10;
const CREDENTIAL_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~";
const MAX_THROTTLE_SECONDS: i64 = 300;
const MAX_CLI_INPUT_BYTES: u64 = 2048;
const DUMMY_CODE: &str = "000000000";
const DUMMY_ID: &str = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const DUMMY_SECURITY_KEY: &str = concat!(
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000"
);
const DEVELOPMENT_MASTER_SECRET: &[u8] =
    b"AUTH DEBUG ONLY master secret 2026; never deploy this value";
type HmacSha256 = Hmac<Sha256>;
pub type AppResult<T> = Result<T, Box<dyn std::error::Error>>;
type AuditEventForRechain = (i64, Option<i64>, String, i64, i64);

#[cfg(test)]
thread_local! {
    static ARGON2_HASH_CALLS: Cell<usize> = const { Cell::new(0) };
    static ARGON2_VERIFY_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[derive(Zeroize)]
#[zeroize(drop)]
pub struct KeySet {
    version: i64,
    code_pepper: [u8; 32],
    id_pepper: [u8; 32],
    id_fingerprint: [u8; 32],
    key_pepper: [u8; 32],
    key_fingerprint: [u8; 32],
    recovery_pepper: [u8; 32],
    recovery_fingerprint: [u8; 32],
    session_fingerprint: [u8; 32],
    rate_limit_fingerprint: [u8; 32],
    audit: [u8; 32],
    previous: Vec<KeySet>,
}

#[derive(Zeroize)]
#[zeroize(drop)]
pub struct DummyHashes {
    id_hash: String,
    code_hash: String,
    key_hash: String,
    recovery_hash: String,
}

pub fn create_dummy_hashes(keys: &KeySet) -> Result<DummyHashes, String> {
    let dummy_recovery = Zeroizing::new("0".repeat(RECOVERY_KEY_LENGTH));
    Ok(DummyHashes {
        id_hash: hash_secret(DUMMY_ID, &keys.id_pepper)?,
        code_hash: hash_secret(DUMMY_CODE, &keys.code_pepper)?,
        key_hash: hash_secret(DUMMY_SECURITY_KEY, &keys.key_pepper)?,
        recovery_hash: hash_secret(&dummy_recovery, &keys.recovery_pepper)?,
    })
}

impl KeySet {
    fn derive(master: &[u8], version: i64) -> Result<Self, String> {
        fn expand(hkdf: &Hkdf<Sha256>, label: &[u8]) -> Result<[u8; 32], String> {
            let mut output = [0; 32];
            hkdf.expand(label, &mut output)
                .map_err(|_| "HKDF expansion failed".to_string())?;
            Ok(output)
        }
        let hkdf = Hkdf::<Sha256>::new(Some(b"AUTH-HKDF-SHA256-v1"), master);
        Ok(Self {
            version,
            code_pepper: expand(&hkdf, b"SECURITY_CODE_PEPPER/v1")?,
            id_pepper: expand(&hkdf, b"AUTH_ID_PEPPER/v1")?,
            id_fingerprint: expand(&hkdf, b"AUTH_ID_FINGERPRINT_KEY/v1")?,
            key_pepper: expand(&hkdf, b"SECURITY_KEY_PEPPER/v1")?,
            key_fingerprint: expand(&hkdf, b"SECURITY_KEY_FINGERPRINT_KEY/v1")?,
            recovery_pepper: expand(&hkdf, b"RECOVERY_KEY_PEPPER/v1")?,
            recovery_fingerprint: expand(&hkdf, b"RECOVERY_KEY_FINGERPRINT_KEY/v1")?,
            session_fingerprint: expand(&hkdf, b"SESSION_FINGERPRINT_KEY/v1")?,
            rate_limit_fingerprint: expand(&hkdf, b"RATE_LIMIT_CLIENT_FINGERPRINT_KEY/v1")?,
            audit: expand(&hkdf, b"AUDIT_LOG_KEY/v1")?,
            previous: Vec::new(),
        })
    }

    fn for_version(&self, version: i64) -> Option<&Self> {
        (self.version == version)
            .then_some(self)
            .or_else(|| self.previous.iter().find(|keys| keys.version == version))
    }

    fn accepted(&self) -> impl Iterator<Item = &Self> {
        std::iter::once(self).chain(self.previous.iter())
    }
}

/// Replaceable source for versioned master-secret material. Implementations must not log,
/// cache outside protected memory, or otherwise expose returned values.
pub trait SecretProvider {
    fn load_current(&self) -> AppResult<(i64, Zeroizing<Vec<u8>>)>;
    fn load_previous(&self) -> AppResult<Vec<(i64, Zeroizing<Vec<u8>>)>> {
        Ok(Vec::new())
    }
}

pub struct EnvironmentSecretProvider;

impl SecretProvider for EnvironmentSecretProvider {
    fn load_current(&self) -> AppResult<(i64, Zeroizing<Vec<u8>>)> {
        let version = env::var("AUTH_KEY_VERSION")
            .map(|value| value.parse::<i64>())
            .unwrap_or(Ok(DEFAULT_KEY_VERSION))
            .map_err(|_| io::Error::other("AUTH_KEY_VERSION must be a positive integer"))?;
        if version <= 0 {
            return Err(io::Error::other("AUTH_KEY_VERSION must be a positive integer").into());
        }
        let master =
            match env::var("AUTH_MASTER_SECRET_HEX") {
                Ok(encoded) => {
                    let encoded = Zeroizing::new(encoded);
                    Zeroizing::new(hex::decode(encoded.as_bytes()).map_err(|_| {
                        io::Error::other("AUTH_MASTER_SECRET_HEX must be valid hex")
                    })?)
                }
                Err(_) if cfg!(debug_assertions) => {
                    eprintln!("WARNING: DEVELOPMENT CRYPTOGRAPHIC KEY IN USE");
                    Zeroizing::new(DEVELOPMENT_MASTER_SECRET.to_vec())
                }
                Err(_) => {
                    return Err(
                        io::Error::other("release builds require AUTH_MASTER_SECRET_HEX").into(),
                    );
                }
            };
        validate_master_secret(&master)?;
        if !cfg!(debug_assertions) && master.as_slice() == DEVELOPMENT_MASTER_SECRET {
            return Err(io::Error::other(
                "the development master secret is forbidden in release builds",
            )
            .into());
        }
        Ok((version, master))
    }

    fn load_previous(&self) -> AppResult<Vec<(i64, Zeroizing<Vec<u8>>)>> {
        let Ok(value) = env::var("AUTH_PREVIOUS_MASTER_SECRETS") else {
            return Ok(Vec::new());
        };
        let value = Zeroizing::new(value);
        let mut previous = Vec::new();
        for entry in value.split(',').filter(|entry| !entry.is_empty()) {
            let (version, encoded) = entry.split_once(':').ok_or_else(|| {
                io::Error::other("AUTH_PREVIOUS_MASTER_SECRETS must use version:hex entries")
            })?;
            let version = version.parse::<i64>().map_err(|_| {
                io::Error::other("previous master-secret version must be a positive integer")
            })?;
            let secret = Zeroizing::new(
                hex::decode(encoded)
                    .map_err(|_| io::Error::other("previous master secrets must be valid hex"))?,
            );
            if version <= 0 {
                return Err(io::Error::other(
                    "previous master-secret version must be a positive integer",
                )
                .into());
            }
            validate_master_secret(&secret)?;
            previous.push((version, secret));
        }
        Ok(previous)
    }
}

fn validate_master_secret(master: &[u8]) -> AppResult<()> {
    if !(32..=64).contains(&master.len()) {
        return Err(
            io::Error::other("AUTH master secret must contain between 32 and 64 bytes").into(),
        );
    }
    let mut observed = [false; 256];
    for byte in master {
        observed[usize::from(*byte)] = true;
    }
    if observed.into_iter().filter(|present| *present).count() < 16 {
        return Err(io::Error::other(
            "AUTH master secret is structurally weak; use CSPRNG-generated bytes",
        )
        .into());
    }
    Ok(())
}

pub fn load_keys_from(provider: &impl SecretProvider) -> AppResult<KeySet> {
    let (version, master) = provider.load_current()?;
    validate_master_secret(&master)?;
    let mut keys = KeySet::derive(&master, version).map_err(io::Error::other)?;
    for (previous_version, previous_master) in provider.load_previous()? {
        validate_master_secret(&previous_master)?;
        if previous_master.as_slice() == master.as_slice() {
            return Err(
                io::Error::other("current and previous master secrets must be distinct").into(),
            );
        }
        if previous_version >= version
            || previous_version == keys.version
            || keys
                .previous
                .iter()
                .any(|candidate| candidate.version == previous_version)
        {
            return Err(io::Error::other(
                "previous key versions must be unique and lower than the current version",
            )
            .into());
        }
        let previous_keys =
            KeySet::derive(&previous_master, previous_version).map_err(io::Error::other)?;
        if keys
            .previous
            .iter()
            .any(|candidate| candidate.audit == previous_keys.audit)
        {
            return Err(io::Error::other("previous master secrets must be distinct").into());
        }
        keys.previous.push(previous_keys);
    }
    Ok(keys)
}

pub fn load_keys() -> AppResult<KeySet> {
    load_keys_from(&EnvironmentSecretProvider)
}

// 64 MiB, three passes, one lane: a memory-hard production baseline. PHC strings retain these
// parameters. Operators must benchmark the deployed hardware before changing concurrency.
fn argon2id() -> Argon2<'static> {
    #[cfg(test)]
    let params = Params::new(8 * 1024, 1, 1, None).expect("valid test Argon2 parameters");
    #[cfg(not(test))]
    let params = Params::new(64 * 1024, 3, 1, None).expect("valid production Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hmac_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn fingerprint(key: &[u8], value: &str) -> String {
    hex::encode(hmac_bytes(key, value.as_bytes()))
}

fn hash_secret(value: &str, pepper: &[u8]) -> Result<String, String> {
    #[cfg(test)]
    ARGON2_HASH_CALLS.with(|count| count.set(count.get() + 1));
    let mut peppered = hmac_bytes(pepper, value.as_bytes());
    let salt = SaltString::generate(&mut OsRng);
    let result = argon2id()
        .hash_password(&peppered, &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| e.to_string());
    peppered.zeroize();
    result
}

fn verify_secret(value: &str, pepper: &[u8], stored: &str) -> bool {
    #[cfg(test)]
    ARGON2_VERIFY_CALLS.with(|count| count.set(count.get() + 1));
    let mut peppered = hmac_bytes(pepper, value.as_bytes());
    let result = PasswordHash::new(stored)
        .is_ok_and(|hash| argon2id().verify_password(&peppered, &hash).is_ok());
    peppered.zeroize();
    result
}

fn schema_current() -> &'static str {
    "
    CREATE TABLE users (
      user_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,
      id_hash TEXT NOT NULL,
      id_fingerprint TEXT NOT NULL UNIQUE,
      id_key_version INTEGER NOT NULL CHECK(id_key_version > 0),
      security_code_hash TEXT NOT NULL,
      security_code_key_version INTEGER NOT NULL CHECK(security_code_key_version > 0),
      failed_auth_attempts INTEGER NOT NULL DEFAULT 0 CHECK(failed_auth_attempts >= 0),
      throttle_until INTEGER,
      recovery_failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK(recovery_failed_attempts >= 0),
      recovery_throttle_until INTEGER,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE security_keys (
      key_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_internal_id INTEGER NOT NULL,
      security_key_hash TEXT NOT NULL,
      security_key_fingerprint TEXT NOT NULL UNIQUE,
      security_key_key_version INTEGER NOT NULL CHECK(security_key_key_version > 0),
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','banned')),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      banned_at TEXT,
      FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE
    );
    CREATE TABLE audit_events (
      event_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_internal_id INTEGER,
      event_type TEXT NOT NULL,
      timestamp INTEGER NOT NULL,
      previous_event_mac TEXT NOT NULL,
      event_mac TEXT NOT NULL,
      audit_key_version INTEGER NOT NULL CHECK(audit_key_version > 0)
    );
    CREATE TABLE recovery_credentials (
      recovery_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_internal_id INTEGER NOT NULL,
      recovery_key_hash TEXT NOT NULL,
      recovery_key_fingerprint TEXT NOT NULL UNIQUE,
      recovery_key_key_version INTEGER NOT NULL CHECK(recovery_key_key_version > 0),
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      revoked_at TEXT,
      FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE
    );
    CREATE UNIQUE INDEX one_active_recovery_per_user
      ON recovery_credentials(user_internal_id) WHERE status='active';
    CREATE TABLE legacy_accounts (
      legacy_user_id INTEGER PRIMARY KEY,
      created_at TEXT NOT NULL,
      migrated_at INTEGER NOT NULL
    );
    CREATE TABLE legacy_security_keys (
      legacy_key_id INTEGER PRIMARY KEY,
      legacy_user_id INTEGER NOT NULL,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      migrated_at INTEGER NOT NULL
    );"
}

struct AuditMacFields<'a> {
    key_version: i64,
    previous: &'a str,
    id: i64,
    user: Option<i64>,
    event: &'a str,
    timestamp: i64,
}

fn audit_mac(key: &[u8], fields: &AuditMacFields<'_>) -> String {
    let AuditMacFields {
        key_version,
        previous,
        id,
        user,
        event,
        timestamp,
    } = fields;
    let canonical = format!(
        "AUDIT/v3|{key_version}|{previous}|{id}|{}|{}|{timestamp}|{event}",
        user.map_or_else(|| "null".into(), |value| value.to_string()),
        event.len()
    );
    fingerprint(key, &canonical)
}

fn append_audit(
    tx: &Transaction<'_>,
    keys: &KeySet,
    user: Option<i64>,
    event: &str,
    timestamp: i64,
) -> rusqlite::Result<()> {
    let previous: String = tx
        .query_row(
            "SELECT event_mac FROM audit_events ORDER BY event_id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "GENESIS".into());
    tx.execute("INSERT INTO audit_events(user_internal_id,event_type,timestamp,previous_event_mac,event_mac,audit_key_version) VALUES(?1,?2,?3,?4,'',?5)", params![user,event,timestamp,previous,keys.version])?;
    let id = tx.last_insert_rowid();
    let mac = audit_mac(
        &keys.audit,
        &AuditMacFields {
            key_version: keys.version,
            previous: &previous,
            id,
            user,
            event,
            timestamp,
        },
    );
    tx.execute(
        "UPDATE audit_events SET event_mac=?1 WHERE event_id=?2",
        params![mac, id],
    )?;
    Ok(())
}

fn rechain_audit_events(tx: &Transaction<'_>, keys: &KeySet) -> rusqlite::Result<()> {
    let events: Vec<AuditEventForRechain> = {
        let mut statement = tx.prepare(
            "SELECT event_id,user_internal_id,event_type,timestamp,audit_key_version FROM audit_events ORDER BY event_id",
        )?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?
            .collect::<Result<_, _>>()?
    };
    let mut previous = "GENESIS".to_string();
    for (id, user, event, timestamp, audit_key_version) in events {
        let audit_keys = keys.for_version(audit_key_version).ok_or_else(|| {
            rusqlite::Error::InvalidParameterName(format!(
                "missing audit key version {audit_key_version}"
            ))
        })?;
        let mac = audit_mac(
            &audit_keys.audit,
            &AuditMacFields {
                key_version: audit_key_version,
                previous: &previous,
                id,
                user,
                event: &event,
                timestamp,
            },
        );
        tx.execute(
            "UPDATE audit_events SET previous_event_mac=?1,event_mac=?2 WHERE event_id=?3",
            params![previous, mac, id],
        )?;
        previous = mac;
    }
    Ok(())
}

fn upgrade_audit_to_v9(tx: &Transaction<'_>, keys: &KeySet) -> rusqlite::Result<()> {
    let has_key_version: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit_events') WHERE name='audit_key_version')",
        [],
        |row| row.get(0),
    )?;
    tx.execute_batch(
        "CREATE TABLE audit_events_v9 (
           event_id INTEGER PRIMARY KEY AUTOINCREMENT,
           user_internal_id INTEGER,
           event_type TEXT NOT NULL,
           timestamp INTEGER NOT NULL,
           previous_event_mac TEXT NOT NULL,
           event_mac TEXT NOT NULL,
           audit_key_version INTEGER NOT NULL CHECK(audit_key_version > 0)
         );",
    )?;
    let copy = if has_key_version {
        "INSERT INTO audit_events_v9
           (event_id,user_internal_id,event_type,timestamp,previous_event_mac,event_mac,audit_key_version)
         SELECT event_id,user_internal_id,event_type,timestamp,previous_event_mac,event_mac,audit_key_version
         FROM audit_events"
    } else {
        "INSERT INTO audit_events_v9
           (event_id,user_internal_id,event_type,timestamp,previous_event_mac,event_mac,audit_key_version)
         SELECT event_id,user_internal_id,event_type,timestamp,previous_event_mac,event_mac,1
         FROM audit_events"
    };
    tx.execute(copy, [])?;
    tx.execute_batch(
        "DROP TABLE audit_events;
         ALTER TABLE audit_events_v9 RENAME TO audit_events;",
    )?;
    rechain_audit_events(tx, keys)
}

pub fn verify_audit_chain(db: &Connection, keys: &KeySet) -> rusqlite::Result<bool> {
    let mut statement = db.prepare("SELECT event_id,user_internal_id,event_type,timestamp,previous_event_mac,event_mac,audit_key_version FROM audit_events ORDER BY event_id")?;
    let mut rows = statement.query([])?;
    let mut expected_previous = "GENESIS".to_string();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let user: Option<i64> = row.get(1)?;
        let event: String = row.get(2)?;
        let timestamp: i64 = row.get(3)?;
        let previous: String = row.get(4)?;
        let stored: String = row.get(5)?;
        let audit_key_version: i64 = row.get(6)?;
        let Some(audit_keys) = keys.for_version(audit_key_version) else {
            return Ok(false);
        };
        if previous != expected_previous {
            return Ok(false);
        }
        let expected = audit_mac(
            &audit_keys.audit,
            &AuditMacFields {
                key_version: audit_key_version,
                previous: &previous,
                id,
                user,
                event: &event,
                timestamp,
            },
        );
        let Ok(bytes) = hex::decode(&stored) else {
            return Ok(false);
        };
        let Ok(expected_bytes) = hex::decode(&expected) else {
            return Ok(false);
        };
        if bytes != expected_bytes || stored != expected {
            return Ok(false);
        }
        expected_previous = stored;
    }
    Ok(true)
}

pub fn migrate_database(db: &mut Connection, keys: &KeySet) -> AppResult<()> {
    db.execute_batch(
        "PRAGMA foreign_keys=ON;
         PRAGMA journal_mode=WAL;
         PRAGMA busy_timeout=5000;
         PRAGMA synchronous=FULL;
         PRAGMA secure_delete=ON;
         PRAGMA trusted_schema=OFF;
         PRAGMA temp_store=MEMORY;",
    )?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(io::Error::other("database schema is newer than this program").into());
    }
    if version == SCHEMA_VERSION {
        validate_database(db)?;
        return Ok(());
    }
    if version == 8 {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        upgrade_audit_to_v9(&tx, keys)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        append_audit(
            &tx,
            keys,
            None,
            "migration_v8_to_v9_four_credentials",
            now(),
        )?;
        tx.commit()?;
        validate_database(db)?;
        return Ok(());
    }
    if version == 7 {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        upgrade_audit_to_v9(&tx, keys)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        append_audit(&tx, keys, None, "migration_v7_to_v9_audit_hardened", now())?;
        tx.commit()?;
        validate_database(db)?;
        return Ok(());
    }
    if version == 6 {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "DROP INDEX one_active_recovery_per_user;
             CREATE TABLE recovery_credentials_v7 (
               recovery_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_internal_id INTEGER NOT NULL,
               recovery_key_hash TEXT NOT NULL,
               recovery_key_fingerprint TEXT NOT NULL UNIQUE,
               recovery_key_key_version INTEGER NOT NULL CHECK(recovery_key_key_version > 0),
               status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               revoked_at TEXT,
               FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE
             );
             INSERT INTO recovery_credentials_v7
               (recovery_internal_id,user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version,status,created_at,revoked_at)
             SELECT recovery_internal_id,user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version,
               CASE WHEN recovery_key_format_version=1 THEN 'revoked' ELSE status END,
               created_at,
               CASE WHEN recovery_key_format_version=1 THEN COALESCE(revoked_at,CURRENT_TIMESTAMP) ELSE revoked_at END
             FROM recovery_credentials;
             DROP TABLE recovery_credentials;
             ALTER TABLE recovery_credentials_v7 RENAME TO recovery_credentials;
             CREATE UNIQUE INDEX one_active_recovery_per_user
               ON recovery_credentials(user_internal_id) WHERE status='active';",
        )?;
        upgrade_audit_to_v9(&tx, keys)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        append_audit(
            &tx,
            keys,
            None,
            "migration_v6_to_v7_legacy_recovery_revoked",
            now(),
        )?;
        tx.commit()?;
        validate_database(db)?;
        return Ok(());
    }
    if version == 5 {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "DROP INDEX one_active_recovery_per_user;
             CREATE TABLE recovery_credentials_v7 (
               recovery_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_internal_id INTEGER NOT NULL,
               recovery_key_hash TEXT NOT NULL,
               recovery_key_fingerprint TEXT NOT NULL UNIQUE,
               recovery_key_key_version INTEGER NOT NULL CHECK(recovery_key_key_version > 0),
               status TEXT NOT NULL CHECK(status IN ('active','revoked')),
               created_at TEXT NOT NULL,
               revoked_at TEXT,
               FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE
             );
             INSERT INTO recovery_credentials_v7
             SELECT recovery_internal_id,user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version,'revoked',created_at,COALESCE(revoked_at,CURRENT_TIMESTAMP)
             FROM recovery_credentials;
             DROP TABLE recovery_credentials;
             ALTER TABLE recovery_credentials_v7 RENAME TO recovery_credentials;
             CREATE UNIQUE INDEX one_active_recovery_per_user ON recovery_credentials(user_internal_id) WHERE status='active';",
        )?;
        upgrade_audit_to_v9(&tx, keys)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        append_audit(
            &tx,
            keys,
            None,
            "migration_v5_to_v7_legacy_recovery_revoked",
            now(),
        )?;
        tx.commit()?;
        validate_database(db)?;
        return Ok(());
    }
    if version == 4 {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "ALTER TABLE users ADD COLUMN recovery_failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK(recovery_failed_attempts >= 0);
             ALTER TABLE users ADD COLUMN recovery_throttle_until INTEGER;
             CREATE TABLE recovery_credentials (
               recovery_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_internal_id INTEGER NOT NULL,
               recovery_key_hash TEXT NOT NULL,
               recovery_key_fingerprint TEXT NOT NULL UNIQUE,
               recovery_key_key_version INTEGER NOT NULL CHECK(recovery_key_key_version > 0),
               status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               revoked_at TEXT,
               FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE
             );
             CREATE UNIQUE INDEX one_active_recovery_per_user
               ON recovery_credentials(user_internal_id) WHERE status='active';",
        )?;
        upgrade_audit_to_v9(&tx, keys)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        append_audit(
            &tx,
            keys,
            None,
            "migration_v4_to_v7_recovery_not_enrolled",
            now(),
        )?;
        tx.commit()?;
        validate_database(db)?;
        return Ok(());
    }
    let has_users: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='users')",
        [],
        |r| r.get(0),
    )?;
    if !has_users {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(schema_current())?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        append_audit(&tx, keys, None, "schema_created_v9", now())?;
        tx.commit()?;
        validate_database(db)?;
        return Ok(());
    }
    // The four-credential account model is intentionally incompatible with every earlier model.
    // Preserve only non-secret history; all legacy authentication material is quarantined.
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let legacy_users: Vec<(i64, String)> = {
        let mut s = tx
            .prepare("SELECT serial_number,created_at FROM users")
            .or_else(|_| tx.prepare("SELECT user_internal_id,created_at FROM users"))?;
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?
    };
    let legacy_keys: Vec<(i64, i64, String, String)> = {
        let mut s = tx
            .prepare(
                "SELECT key_serial_number,user_serial_number,status,created_at FROM security_keys",
            )
            .or_else(|_| {
                tx.prepare(
                    "SELECT key_internal_id,user_internal_id,status,created_at FROM security_keys",
                )
            })?;
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<Result<_, _>>()?
    };
    let old_audit: Vec<(String, i64)> = if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_events')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        let mut s =
            tx.prepare("SELECT event_type,timestamp FROM audit_events ORDER BY event_id")?;
        s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?
    } else {
        Vec::new()
    };
    tx.execute_batch(
        "DROP TABLE IF EXISTS audit_events; DROP TABLE security_keys; DROP TABLE users;",
    )?;
    tx.execute_batch(schema_current())?;
    let migrated_at = now();
    for (id, created) in legacy_users {
        tx.execute(
            "INSERT INTO legacy_accounts VALUES(?1,?2,?3)",
            params![id, created, migrated_at],
        )?;
    }
    for (id, user, status, created) in legacy_keys {
        tx.execute(
            "INSERT INTO legacy_security_keys VALUES(?1,?2,?3,?4,?5)",
            params![id, user, status, created, migrated_at],
        )?;
    }
    for (event, timestamp) in old_audit {
        append_audit(&tx, keys, None, &event, timestamp)?;
    }
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    append_audit(
        &tx,
        keys,
        None,
        "migration_to_v9_legacy_quarantined",
        migrated_at,
    )?;
    tx.commit()?;
    validate_database(db)?;
    Ok(())
}

fn validate_database(db: &Connection) -> AppResult<()> {
    if db.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? != "ok" {
        return Err(io::Error::other("database integrity check failed").into());
    }
    if db.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
        r.get::<_, i64>(0)
    })? != 0
    {
        return Err(io::Error::other("database foreign-key check failed").into());
    }
    Ok(())
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX)
}
fn validate_code(value: &str) -> bool {
    validate_decimal(value, CODE_LENGTH)
}
fn validate_decimal(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| b.is_ascii_digit())
}
fn validate_generated_credential(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| CREDENTIAL_ALPHABET.contains(&byte))
}
fn generate_credential(length: usize) -> Zeroizing<String> {
    let mut rng = rand::rngs::OsRng;
    Zeroizing::new(
        (0..length)
            .map(|_| char::from(CREDENTIAL_ALPHABET[rng.gen_range(0..CREDENTIAL_ALPHABET.len())]))
            .collect(),
    )
}
fn generate_auth_id() -> Zeroizing<String> {
    generate_credential(AUTH_ID_LENGTH)
}
fn generate_security_key() -> Zeroizing<String> {
    generate_credential(SECURITY_KEY_LENGTH)
}
fn generate_recovery_key() -> Zeroizing<String> {
    generate_credential(RECOVERY_KEY_LENGTH)
}
fn constraint(error: &Error) -> bool {
    matches!(error, Error::SqliteFailure(e, _) if e.code == ErrorCode::ConstraintViolation)
}

#[derive(Zeroize)]
#[zeroize(drop)]
struct Credentials {
    id: String,
    code: String,
    security_key: String,
}
struct Authenticated {
    user_internal_id: i64,
    created_at: String,
    authenticating_key_internal_id: i64,
    code_hash: String,
}

fn throttle_delay(failures: i64) -> i64 {
    1_i64
        .checked_shl((failures.saturating_sub(1).min(9)) as u32)
        .unwrap_or(MAX_THROTTLE_SECONDS)
        .min(MAX_THROTTLE_SECONDS)
}

fn next_throttle_state(failures: i64, timestamp: i64) -> (i64, i64, i64) {
    let next = failures.saturating_add(1);
    let delay = throttle_delay(next);
    (next, delay, timestamp.saturating_add(delay))
}

fn authenticate(
    db: &mut Connection,
    keys: &KeySet,
    dummy_hashes: &DummyHashes,
    credentials: &Credentials,
    timestamp: i64,
) -> AppResult<Option<Authenticated>> {
    let id_input = if credentials.id.len() <= AUTH_ID_LENGTH {
        credentials.id.as_str()
    } else {
        DUMMY_ID
    };
    let code_input = if credentials.code.len() <= CODE_LENGTH {
        credentials.code.as_str()
    } else {
        DUMMY_CODE
    };
    let key_input = if credentials.security_key.len() <= SECURITY_KEY_LENGTH {
        credentials.security_key.as_str()
    } else {
        DUMMY_SECURITY_KEY
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut user = None;
    for candidate in keys.accepted() {
        let id_fp = fingerprint(&candidate.id_fingerprint, id_input);
        user = tx.query_row("SELECT user_internal_id,id_hash,id_key_version,security_code_hash,security_code_key_version,failed_auth_attempts,throttle_until,created_at FROM users WHERE id_fingerprint=?1", [&id_fp], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,Option<i64>>(6)?,r.get::<_,String>(7)?))).optional()?;
        if user.is_some() {
            break;
        }
    }
    let mut key = None;
    if let Some(user) = &user {
        for candidate in keys.accepted() {
            let security_key_fp = fingerprint(&candidate.key_fingerprint, key_input);
            key = tx.query_row("SELECT key_internal_id,security_key_hash,security_key_key_version,status FROM security_keys WHERE security_key_fingerprint=?1 AND user_internal_id=?2", params![security_key_fp,user.0], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?))).optional()?;
            if key.is_some() {
                break;
            }
        }
    }
    let (user_internal_id, id_hash, id_v, code_hash, code_v, failures, throttle, created) =
        user.as_ref().map_or(
            (
                0,
                &dummy_hashes.id_hash,
                0,
                &dummy_hashes.code_hash,
                0,
                0,
                None,
                "",
            ),
            |u| (u.0, &u.1, u.2, &u.3, u.4, u.5, u.6, u.7.as_str()),
        );
    let (key_internal_id, key_hash, key_v, status) = key
        .as_ref()
        .map_or((0, &dummy_hashes.key_hash, 0, "banned"), |k| {
            (k.0, &k.1, k.2, k.3.as_str())
        });
    let id_keys = keys.for_version(id_v).unwrap_or(keys);
    let code_keys = keys.for_version(code_v).unwrap_or(keys);
    let key_keys = keys.for_version(key_v).unwrap_or(keys);
    let id_ok = verify_secret(id_input, &id_keys.id_pepper, id_hash)
        && keys.for_version(id_v).is_some()
        && validate_generated_credential(&credentials.id, AUTH_ID_LENGTH);
    let code_ok = validate_code(&credentials.code)
        && verify_secret(code_input, &code_keys.code_pepper, code_hash)
        && keys.for_version(code_v).is_some();
    let key_ok = verify_secret(key_input, &key_keys.key_pepper, key_hash)
        && keys.for_version(key_v).is_some()
        && status == "active"
        && validate_generated_credential(&credentials.security_key, SECURITY_KEY_LENGTH);
    let throttled = throttle.is_some_and(|until| until > timestamp);
    if user.is_none() || !id_ok || !code_ok || !key_ok || throttled {
        if user.is_some() && !throttled {
            let (next, delay, throttle_until) = next_throttle_state(failures, timestamp);
            tx.execute(
                "UPDATE users SET failed_auth_attempts=?1,throttle_until=?2 WHERE user_internal_id=?3",
                params![next, throttle_until, user_internal_id],
            )?;
            if delay == MAX_THROTTLE_SECONDS {
                append_audit(
                    &tx,
                    keys,
                    Some(user_internal_id),
                    "throttle_maximum",
                    timestamp,
                )?;
            }
        }
        append_audit(
            &tx,
            keys,
            user.as_ref().map(|_| user_internal_id),
            "authentication_failed",
            timestamp,
        )?;
        tx.commit()?;
        return Ok(None);
    }
    let mut returned_code_hash = code_hash.to_string();
    if id_v != keys.version || code_v != keys.version || key_v != keys.version {
        let upgraded_id_hash =
            hash_secret(&credentials.id, &keys.id_pepper).map_err(io::Error::other)?;
        let upgraded_id_fingerprint = fingerprint(&keys.id_fingerprint, &credentials.id);
        let upgraded_code_hash =
            hash_secret(&credentials.code, &keys.code_pepper).map_err(io::Error::other)?;
        let upgraded_key_hash =
            hash_secret(&credentials.security_key, &keys.key_pepper).map_err(io::Error::other)?;
        let upgraded_key_fingerprint =
            fingerprint(&keys.key_fingerprint, &credentials.security_key);
        tx.execute(
            "UPDATE users SET id_hash=?1,id_fingerprint=?2,id_key_version=?3,
             security_code_hash=?4,security_code_key_version=?3 WHERE user_internal_id=?5",
            params![
                upgraded_id_hash,
                upgraded_id_fingerprint,
                keys.version,
                upgraded_code_hash,
                user_internal_id
            ],
        )?;
        tx.execute(
            "UPDATE security_keys SET security_key_hash=?1,security_key_fingerprint=?2,
             security_key_key_version=?3 WHERE key_internal_id=?4 AND user_internal_id=?5",
            params![
                upgraded_key_hash,
                upgraded_key_fingerprint,
                keys.version,
                key_internal_id,
                user_internal_id
            ],
        )?;
        returned_code_hash = upgraded_code_hash;
        append_audit(
            &tx,
            keys,
            Some(user_internal_id),
            "credential_key_version_upgraded",
            timestamp,
        )?;
    }
    tx.execute(
        "UPDATE users SET failed_auth_attempts=0,throttle_until=NULL WHERE user_internal_id=?1",
        [user_internal_id],
    )?;
    append_audit(
        &tx,
        keys,
        Some(user_internal_id),
        "authentication_succeeded",
        timestamp,
    )?;
    tx.commit()?;
    Ok(Some(Authenticated {
        user_internal_id,
        created_at: created.to_string(),
        authenticating_key_internal_id: key_internal_id,
        code_hash: returned_code_hash,
    }))
}

fn read(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut input = Vec::with_capacity(128);
    io::stdin()
        .lock()
        .take(MAX_CLI_INPUT_BYTES + 1)
        .read_until(b'\n', &mut input)?;
    if input.len() as u64 > MAX_CLI_INPUT_BYTES {
        return Err(io::Error::other("input exceeds maximum length"));
    }
    let value = String::from_utf8(input).map_err(|_| io::Error::other("input must be UTF-8"))?;
    Ok(value.trim().into())
}
fn authenticate_cli(
    db: &mut Connection,
    keys: &KeySet,
    dummy_hashes: &DummyHashes,
) -> AppResult<Option<Authenticated>> {
    let id = read("ID: ")?;
    let code = rpassword::prompt_password("Security Code: ")?;
    let security_key = rpassword::prompt_password("Security Key: ")?;
    let credentials = Credentials {
        id,
        code,
        security_key,
    };
    let result = authenticate(db, keys, dummy_hashes, &credentials, now())?;
    if result.is_none() {
        println!("Authentication failed.");
    }
    Ok(result)
}

struct RegistrationOutput {
    id: Zeroizing<String>,
    security_key: Zeroizing<String>,
    recovery_key: Zeroizing<String>,
}

fn register_account(
    db: &mut Connection,
    keys: &KeySet,
    code: &str,
) -> AppResult<RegistrationOutput> {
    let code_hash = hash_secret(code, &keys.code_pepper).map_err(io::Error::other)?;
    loop {
        let id = generate_auth_id();
        let security_key = generate_security_key();
        let recovery_key = generate_recovery_key();
        let id_hash = hash_secret(&id, &keys.id_pepper).map_err(io::Error::other)?;
        let id_fp = fingerprint(&keys.id_fingerprint, &id);
        let key_hash = hash_secret(&security_key, &keys.key_pepper).map_err(io::Error::other)?;
        let key_fp = fingerprint(&keys.key_fingerprint, &security_key);
        let recovery_hash =
            hash_secret(&recovery_key, &keys.recovery_pepper).map_err(io::Error::other)?;
        let recovery_fp = fingerprint(&keys.recovery_fingerprint, &recovery_key);
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result=tx.execute("INSERT INTO users(id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version) VALUES(?1,?2,?3,?4,?5)",params![id_hash,id_fp,keys.version,code_hash,keys.version]);
        if let Err(e) = result {
            if constraint(&e) {
                drop(tx);
                continue;
            }
            return Err(e.into());
        }
        let user_internal_id = tx.last_insert_rowid();
        if let Err(e)=tx.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version) VALUES(?1,?2,?3,?4)",params![user_internal_id,key_hash,key_fp,keys.version]){if constraint(&e){drop(tx);continue}return Err(e.into())}
        if let Err(e)=tx.execute("INSERT INTO recovery_credentials(user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version) VALUES(?1,?2,?3,?4)",params![user_internal_id,recovery_hash,recovery_fp,keys.version]){if constraint(&e){drop(tx);continue}return Err(e.into())}
        append_audit(
            &tx,
            keys,
            Some(user_internal_id),
            "account_registered",
            now(),
        )?;
        tx.commit()?;
        return Ok(RegistrationOutput {
            id,
            security_key,
            recovery_key,
        });
    }
}

fn register(db: &mut Connection, keys: &KeySet) -> AppResult<()> {
    println!("\n=== REGISTER ===");
    let code = Zeroizing::new(rpassword::prompt_password(
        "Choose your 9-digit Security Code: ",
    )?);
    if !validate_code(&code) {
        println!("Invalid security code.");
        return Ok(());
    }
    let output = register_account(db, keys, &code)?;
    println!(
        "Registration Successful\n\nID:\n{}\n\nSecurity Key:\n{}\n\nRecovery Key:\n{}\n\nStore the Recovery Key offline.\nIt cannot be used for normal login.\nIt is required for account recovery.\nAUTH does not store its plaintext form.",
        output.id.as_str(),
        output.security_key.as_str(),
        output.recovery_key.as_str()
    );
    Ok(())
}

fn login(db: &mut Connection, keys: &KeySet, dummy_hashes: &DummyHashes) -> AppResult<()> {
    println!("\n=== LOGIN ===");
    let Some(user) = authenticate_cli(db, keys, dummy_hashes)? else {
        return Ok(());
    };
    println!(
        "AUTH ACCOUNT\n\nAccount Created: {}\n\nSecurity Keys:",
        user.created_at
    );
    let mut s=db.prepare("SELECT key_internal_id,status,created_at,banned_at FROM security_keys WHERE user_internal_id=?1 ORDER BY key_internal_id")?;
    for (index, row) in s
        .query_map([user.user_internal_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?
        .enumerate()
    {
        let (_, status, created, banned) = row?;
        println!("Key #{}\nStatus: {status}\nCreated: {created}", index + 1);
        if let Some(at) = banned {
            println!("Banned: {at}")
        }
    }
    Ok(())
}

fn create_key(db: &mut Connection, keys: &KeySet, dummy_hashes: &DummyHashes) -> AppResult<()> {
    println!("\n=== CREATE SECURITY KEY ===");
    let Some(user) = authenticate_cli(db, keys, dummy_hashes)? else {
        return Ok(());
    };
    loop {
        let security_key = generate_security_key();
        let hash = hash_secret(&security_key, &keys.key_pepper).map_err(io::Error::other)?;
        let fp = fingerprint(&keys.key_fingerprint, &security_key);
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM security_keys WHERE user_internal_id=?1 AND status='active'",
            [user.user_internal_id],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_SECURITY_KEYS {
            println!(
                "An account can have at most {MAX_ACTIVE_SECURITY_KEYS} active Security Keys."
            );
            return Ok(());
        }
        match tx.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(?1,?2,?3,?4)",params![user.user_internal_id,hash,fp,keys.version]){Ok(_)=>{append_audit(&tx,keys,Some(user.user_internal_id),"security_key_created",now())?;tx.commit()?;println!("New Security Key:\n{}\n\nSave it securely. AUTH will not display it again.", security_key.as_str());return Ok(())},Err(e)if constraint(&e)=>{drop(tx);continue},Err(e)=>return Err(e.into())}
    }
}

fn ban_key(db: &mut Connection, keys: &KeySet, dummy_hashes: &DummyHashes) -> AppResult<()> {
    println!("\n=== BAN SECURITY KEY ===");
    let Some(user) = authenticate_cli(db, keys, dummy_hashes)? else {
        return Ok(());
    };
    let key_records: Vec<(i64, String, String)> = {
        let mut statement = db.prepare("SELECT key_internal_id,status,created_at FROM security_keys WHERE user_internal_id=?1 ORDER BY key_internal_id")?;
        statement
            .query_map([user.user_internal_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<Result<_, _>>()?
    };
    for (index, (_, status, created)) in key_records.iter().enumerate() {
        println!("Key #{} — {status} — Created: {created}", index + 1);
    }
    let selection: usize = match read("Key # to ban: ")?.parse() {
        Ok(value) if value > 0 && value <= key_records.len() => value,
        _ => {
            println!("Unable to ban that Security Key.");
            return Ok(());
        }
    };
    let target = key_records[selection - 1].0;
    if target == user.authenticating_key_internal_id {
        println!("Authenticate with another active Security Key before banning this one.");
        return Ok(());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let status = tx
        .query_row(
            "SELECT status FROM security_keys WHERE key_internal_id=?1 AND user_internal_id=?2",
            params![target, user.user_internal_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    if status.as_deref() != Some("active") {
        println!("Unable to ban that Security Key.");
        return Ok(());
    }
    let active: i64 = tx.query_row(
        "SELECT COUNT(*) FROM security_keys WHERE user_internal_id=?1 AND status='active'",
        [user.user_internal_id],
        |r| r.get(0),
    )?;
    if active <= 1 {
        println!("Cannot ban the last active security key.");
        return Ok(());
    }
    tx.execute("UPDATE security_keys SET status='banned',banned_at=CURRENT_TIMESTAMP WHERE key_internal_id=?1 AND user_internal_id=?2 AND status='active'",params![target,user.user_internal_id])?;
    append_audit(
        &tx,
        keys,
        Some(user.user_internal_id),
        "security_key_banned",
        now(),
    )?;
    tx.commit()?;
    println!("Security Key Banned");
    Ok(())
}

fn delete_security_key_record(
    db: &mut Connection,
    keys: &KeySet,
    user: &Authenticated,
    target_key_internal_id: i64,
    confirmation: &str,
) -> AppResult<bool> {
    if confirmation != "DELETE" || target_key_internal_id == user.authenticating_key_internal_id {
        return Ok(false);
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let deleted = tx.execute(
        "DELETE FROM security_keys WHERE key_internal_id=?1 AND user_internal_id=?2",
        params![target_key_internal_id, user.user_internal_id],
    )?;
    if deleted != 1 {
        return Ok(false);
    }
    append_audit(
        &tx,
        keys,
        Some(user.user_internal_id),
        "security_key_deleted",
        now(),
    )?;
    tx.commit()?;
    Ok(true)
}

fn delete_security_key(
    db: &mut Connection,
    keys: &KeySet,
    dummy_hashes: &DummyHashes,
) -> AppResult<()> {
    println!("\n=== DELETE SECURITY KEY ===");
    let Some(user) = authenticate_cli(db, keys, dummy_hashes)? else {
        return Ok(());
    };
    let key_records: Vec<(i64, String, String)> = {
        let mut statement = db.prepare("SELECT key_internal_id,status,created_at FROM security_keys WHERE user_internal_id=?1 ORDER BY key_internal_id")?;
        statement
            .query_map([user.user_internal_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?
            .collect::<Result<_, _>>()?
    };
    for (index, (_, status, created)) in key_records.iter().enumerate() {
        println!("Key #{}\nStatus: {status}\nCreated: {created}", index + 1);
    }
    let selection: usize = match read("Security Key # to delete: ")?.parse() {
        Ok(value) if value > 0 && value <= key_records.len() => value,
        _ => {
            println!("Unable to delete that Security Key.");
            return Ok(());
        }
    };
    let confirmation = read("Type DELETE to permanently delete this Security Key: ")?;
    if delete_security_key_record(db, keys, &user, key_records[selection - 1].0, &confirmation)? {
        println!("Security Key Deleted");
    } else {
        println!("Unable to delete that Security Key.");
    }
    Ok(())
}

fn change_code(db: &mut Connection, keys: &KeySet, dummy_hashes: &DummyHashes) -> AppResult<()> {
    println!("\n=== CHANGE SECURITY CODE ===");
    let Some(user) = authenticate_cli(db, keys, dummy_hashes)? else {
        return Ok(());
    };
    let new = Zeroizing::new(rpassword::prompt_password("New 9-digit Security Code: ")?);
    let confirm = Zeroizing::new(rpassword::prompt_password(
        "Confirm New 9-digit Security Code: ",
    )?);
    if *new != *confirm
        || !validate_code(&new)
        || verify_secret(&new, &keys.code_pepper, &user.code_hash)
    {
        println!("Security code change rejected.");
        return Ok(());
    }
    let hash = hash_secret(&new, &keys.code_pepper).map_err(io::Error::other)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute("UPDATE users SET security_code_hash=?1,security_code_key_version=?2 WHERE user_internal_id=?3",params![hash,keys.version,user.user_internal_id])?;
    append_audit(
        &tx,
        keys,
        Some(user.user_internal_id),
        "security_code_changed",
        now(),
    )?;
    tx.commit()?;
    println!("Security code changed successfully.");
    Ok(())
}

fn delete_account(db: &mut Connection, keys: &KeySet, dummy_hashes: &DummyHashes) -> AppResult<()> {
    println!("\n=== DELETE ACCOUNT ===");
    let Some(user) = authenticate_cli(db, keys, dummy_hashes)? else {
        return Ok(());
    };
    if read("Type DELETE to permanently delete this account: ")? != "DELETE" {
        println!("Account deletion cancelled.");
        return Ok(());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Audit subjects are deliberately retained as immutable historical numeric identifiers;
    // audit_events no longer has a mutating foreign key to the live users table.
    append_audit(
        &tx,
        keys,
        Some(user.user_internal_id),
        "account_deleted",
        now(),
    )?;
    tx.execute(
        "DELETE FROM users WHERE user_internal_id=?1",
        [user.user_internal_id],
    )?;
    tx.commit()?;
    println!("Account Deleted Successfully");
    Ok(())
}

#[derive(Zeroize)]
#[zeroize(drop)]
pub struct RecoveryOutput {
    pub security_key: String,
    pub recovery_key: String,
}

pub struct RecoveryRequest<'a> {
    auth_id: &'a str,
    recovery_key: &'a str,
    new_code: &'a str,
    timestamp: i64,
}

impl<'a> RecoveryRequest<'a> {
    pub fn new(auth_id: &'a str, recovery_key: &'a str, new_code: &'a str, timestamp: i64) -> Self {
        Self {
            auth_id,
            recovery_key,
            new_code,
            timestamp,
        }
    }
}

pub fn recover_account(
    db: &mut Connection,
    keys: &KeySet,
    dummy: &DummyHashes,
    request: &RecoveryRequest<'_>,
) -> AppResult<Option<RecoveryOutput>> {
    let RecoveryRequest {
        auth_id,
        recovery_key,
        new_code,
        timestamp,
    } = request;
    let timestamp = *timestamp;
    let id_input = if auth_id.len() <= AUTH_ID_LENGTH {
        *auth_id
    } else {
        DUMMY_ID
    };
    let recovery_input = if recovery_key.len() <= RECOVERY_KEY_LENGTH {
        *recovery_key
    } else {
        ""
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut user = None;
    for candidate in keys.accepted() {
        let id_fp = fingerprint(&candidate.id_fingerprint, id_input);
        user = tx.query_row("SELECT user_internal_id,id_hash,id_key_version,security_code_hash,security_code_key_version,recovery_failed_attempts,recovery_throttle_until FROM users WHERE id_fingerprint=?1",[&id_fp],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,Option<i64>>(6)?))).optional()?;
        if user.is_some() {
            break;
        }
    }
    let mut recovery = None;
    if let Some(user) = &user {
        for candidate in keys.accepted() {
            let recovery_fp = fingerprint(&candidate.recovery_fingerprint, recovery_input);
            recovery = tx.query_row("SELECT recovery_internal_id,recovery_key_hash,recovery_key_key_version,status FROM recovery_credentials WHERE user_internal_id=?1 AND recovery_key_fingerprint=?2",params![user.0,recovery_fp],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?))).optional()?;
            if recovery.is_some() {
                break;
            }
        }
    }
    let (user_id, id_hash, id_version, current_code_hash, current_code_version, failures, throttle) =
        user.as_ref()
            .map_or((0, &dummy.id_hash, 0, &dummy.code_hash, 0, 0, None), |u| {
                (u.0, &u.1, u.2, &u.3, u.4, u.5, u.6)
            });
    let (recovery_id, recovery_hash, recovery_version, status) = recovery
        .as_ref()
        .map_or((0, &dummy.recovery_hash, 0, "revoked"), |r| {
            (r.0, &r.1, r.2, r.3.as_str())
        });
    let id_keys = keys.for_version(id_version).unwrap_or(keys);
    let code_keys = keys.for_version(current_code_version).unwrap_or(keys);
    let recovery_keys = keys.for_version(recovery_version).unwrap_or(keys);
    let id_ok = verify_secret(id_input, &id_keys.id_pepper, id_hash)
        && keys.for_version(id_version).is_some()
        && validate_generated_credential(auth_id, AUTH_ID_LENGTH);
    let recovery_ok = verify_secret(
        recovery_input,
        &recovery_keys.recovery_pepper,
        recovery_hash,
    ) && keys.for_version(recovery_version).is_some()
        && status == "active"
        && validate_generated_credential(recovery_key, RECOVERY_KEY_LENGTH);
    let code_unchanged = verify_secret(new_code, &code_keys.code_pepper, current_code_hash)
        && keys.for_version(current_code_version).is_some();
    let throttled = throttle.is_some_and(|until| until > timestamp);
    if user.is_none() || !id_ok || !recovery_ok || throttled || !validate_code(new_code) {
        if user.is_some() && !throttled {
            let (next, delay, throttle_until) = next_throttle_state(failures, timestamp);
            tx.execute("UPDATE users SET recovery_failed_attempts=?1,recovery_throttle_until=?2 WHERE user_internal_id=?3",params![next,throttle_until,user_id])?;
            if delay == MAX_THROTTLE_SECONDS {
                append_audit(
                    &tx,
                    keys,
                    Some(user_id),
                    "recovery_throttle_maximum",
                    timestamp,
                )?;
            }
        }
        append_audit(
            &tx,
            keys,
            user.as_ref().map(|_| user_id),
            "recovery_failed",
            timestamp,
        )?;
        tx.commit()?;
        return Ok(None);
    }
    if code_unchanged {
        append_audit(
            &tx,
            keys,
            Some(user_id),
            "recovery_rejected_unchanged_security_code",
            timestamp,
        )?;
        tx.commit()?;
        return Ok(None);
    }
    append_audit(&tx, keys, Some(user_id), "recovery_authorized", timestamp)?;
    let new_security_key = generate_security_key();
    let new_recovery_key = generate_recovery_key();
    let code_hash = hash_secret(new_code, &keys.code_pepper).map_err(io::Error::other)?;
    let key_hash = hash_secret(&new_security_key, &keys.key_pepper).map_err(io::Error::other)?;
    let key_fp = fingerprint(&keys.key_fingerprint, &new_security_key);
    let new_recovery_hash =
        hash_secret(&new_recovery_key, &keys.recovery_pepper).map_err(io::Error::other)?;
    let new_recovery_fp = fingerprint(&keys.recovery_fingerprint, &new_recovery_key);
    if tx.execute("UPDATE security_keys SET status='banned',banned_at=CURRENT_TIMESTAMP WHERE user_internal_id=?1 AND status='active'",[user_id])? == 0 {
        return Err(io::Error::other("recovery found no active Security Key").into());
    }
    append_audit(
        &tx,
        keys,
        Some(user_id),
        "security_keys_revoked_for_recovery",
        timestamp,
    )?;
    if tx.execute("UPDATE users SET security_code_hash=?1,security_code_key_version=?2,failed_auth_attempts=0,throttle_until=NULL,recovery_failed_attempts=0,recovery_throttle_until=NULL WHERE user_internal_id=?3",params![code_hash,keys.version,user_id])? != 1 {
        return Err(io::Error::other("recovery account update invariant failed").into());
    }
    append_audit(
        &tx,
        keys,
        Some(user_id),
        "security_code_replaced_for_recovery",
        timestamp,
    )?;
    tx.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(?1,?2,?3,?4)",params![user_id,key_hash,key_fp,keys.version])?;
    if tx.execute("UPDATE recovery_credentials SET status='revoked',revoked_at=CURRENT_TIMESTAMP WHERE recovery_internal_id=?1 AND status='active'",[recovery_id])? != 1 {
        return Err(io::Error::other("recovery credential rotation invariant failed").into());
    }
    tx.execute("INSERT INTO recovery_credentials(user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version)VALUES(?1,?2,?3,?4)",params![user_id,new_recovery_hash,new_recovery_fp,keys.version])?;
    append_audit(&tx, keys, Some(user_id), "recovery_key_rotated", timestamp)?;
    append_audit(&tx, keys, Some(user_id), "account_recovered", timestamp)?;
    tx.commit()?;
    Ok(Some(RecoveryOutput {
        security_key: new_security_key.to_string(),
        recovery_key: new_recovery_key.to_string(),
    }))
}

const USER_MENU: &str = "\n1. Register\n2. Login\n3. Create Security Key\n4. Ban Security Key\n5. Delete Security Key\n6. Change Security Code\n7. Delete Account\n8. Exit";

fn menu(db: &mut Connection, keys: &KeySet, dummy_hashes: &DummyHashes) -> AppResult<()> {
    loop {
        println!("{USER_MENU}");
        match read("Select: ")?.as_str() {
            "1" => register(db, keys)?,
            "2" => login(db, keys, dummy_hashes)?,
            "3" => create_key(db, keys, dummy_hashes)?,
            "4" => ban_key(db, keys, dummy_hashes)?,
            "5" => delete_security_key(db, keys, dummy_hashes)?,
            "6" => change_code(db, keys, dummy_hashes)?,
            "7" => delete_account(db, keys, dummy_hashes)?,
            "8" => break,
            _ => println!("Invalid option."),
        }
    }
    Ok(())
}

pub fn run_user_cli() -> AppResult<()> {
    let keys = load_keys()?;
    let dummy_hashes = create_dummy_hashes(&keys).map_err(io::Error::other)?;
    let mut db = Connection::open("auth.db")?;
    migrate_database(&mut db, &keys)?;
    if !verify_audit_chain(&db, &keys)? {
        return Err(io::Error::other("audit chain verification failed").into());
    }
    menu(&mut db, &keys, &dummy_hashes)
}

fn recover_from_cli(db: &mut Connection, keys: &KeySet, dummy: &DummyHashes) -> AppResult<()> {
    let id = Zeroizing::new(read("ID: ")?);
    let recovery_key = Zeroizing::new(rpassword::prompt_password("Recovery Key: ")?);
    let new_code = Zeroizing::new(rpassword::prompt_password("New 9-digit Security Code: ")?);
    let confirmation = Zeroizing::new(rpassword::prompt_password(
        "Confirm New 9-digit Security Code: ",
    )?);
    if *new_code != *confirmation {
        println!("Account recovery failed.");
        return Ok(());
    }

    let request = RecoveryRequest::new(&id, &recovery_key, &new_code, now());
    match recover_account(db, keys, dummy, &request)? {
        Some(output) => println!(
            "Account Recovery Successful\n\nNew Security Key:\n{}\n\nNew Recovery Key:\n{}",
            output.security_key, output.recovery_key
        ),
        None => println!("Account recovery failed."),
    }
    Ok(())
}

pub fn run_recovery_cli() -> AppResult<()> {
    let keys = load_keys()?;
    let dummy = create_dummy_hashes(&keys).map_err(io::Error::other)?;
    let mut db = Connection::open("auth.db")?;
    migrate_database(&mut db, &keys)?;
    if !verify_audit_chain(&db, &keys)? {
        return Err(io::Error::other("audit chain verification failed").into());
    }
    recover_from_cli(&mut db, &keys, &dummy)
}

pub fn run_argon2_benchmark() -> AppResult<()> {
    let params =
        Params::new(64 * 1024, 3, 1, None).map_err(|error| io::Error::other(error.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let secret = b"AUTH synthetic benchmark input; not a credential";
    let salt = SaltString::generate(&mut OsRng);
    let encoded = argon2
        .hash_password(secret, &salt)
        .map_err(|error| io::Error::other(error.to_string()))?
        .to_string();
    let parsed =
        PasswordHash::new(&encoded).map_err(|error| io::Error::other(error.to_string()))?;
    let samples = 5_u32;
    let started = std::time::Instant::now();
    for _ in 0..samples {
        argon2
            .verify_password(std::hint::black_box(secret), &parsed)
            .map_err(|error| io::Error::other(error.to_string()))?;
    }
    let elapsed = started.elapsed();
    println!(
        "argon2id m=65536 KiB t=3 p=1: {samples} verifications, {:.2} ms average, 64 MiB working memory per concurrent verification",
        elapsed.as_secs_f64() * 1000.0 / f64::from(samples)
    );
    Ok(())
}

mod api {
    use super::*;
    use axum::{
        Json, Router,
        body::{Body, to_bytes},
        extract::{DefaultBodyLimit, Path, State},
        http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header},
        middleware::{self, Next},
        response::{IntoResponse, Response},
        routing::{delete, get, post, put},
    };
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use sqlx_core::{row::Row, transaction::Transaction};
    use sqlx_postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode, Postgres};
    use std::{
        net::{IpAddr, Ipv6Addr, SocketAddr},
        str::FromStr,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicI64, Ordering},
        },
    };
    use subtle::ConstantTimeEq;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};
    use tower_http::{
        cors::{AllowOrigin, CorsLayer},
        request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
        set_header::SetResponseHeaderLayer,
        timeout::TimeoutLayer,
        trace::TraceLayer,
    };
    use uuid::Uuid;

    mod sqlx {
        pub use sqlx_core::{Error, query::query, query_as::query_as, query_scalar::query_scalar};
    }

    const SESSION_LENGTH: usize = 96;
    const SESSION_ENTROPY_BYTES: usize = 72;
    const SESSION_TTL_SECONDS: i64 = 15 * 60;
    const MAX_ACTIVE_SESSIONS: i64 = 8;
    const MAX_JSON_BYTES: usize = 16 * 1024;
    const POSTGRES_SCHEMA_VERSION: i32 = 16;
    const INTERNAL_REQUEST_MAX_SKEW_SECONDS: i64 = 30;
    const MINIMUM_TRUSTED_UNIX_TIMESTAMP: i64 = 1_704_067_200;
    const REQUEST_TIMEOUT_SECONDS: u64 = 20;
    const INTERNAL_NONCE_LENGTH: usize = 43;
    const INTERNAL_AUTH_MARKER: &str = "hmac-v1-verified";
    const AUDIT_MONITOR_MAX_STALENESS_SECONDS: i64 = 3 * 60;
    const CUSTOMER_API_SOURCE_REQUESTS_PER_MINUTE: i32 = 600;
    const ACCOUNT_READ_REQUESTS_PER_MINUTE: i32 = 120;
    const SECURITY_KEY_MUTATIONS_PER_MINUTE: i32 = 20;
    const SECURITY_CODE_MUTATIONS_PER_MINUTE: i32 = 3;
    const RATE_LIMIT_UPSERT_SQL: &str =
        "insert into auth_private.auth_rate_limits(scope,client_fingerprint)
         values ($1,$2)
         on conflict (scope,client_fingerprint) do update set
           attempts=case when auth_rate_limits.window_started_at <= now()-interval '1 minute'
                         then 1 else least(auth_rate_limits.attempts,$3-1)+1 end,
           window_started_at=case when auth_rate_limits.window_started_at <= now()-interval '1 minute'
                                  then now() else auth_rate_limits.window_started_at end
         returning attempts";

    #[derive(Clone, Copy)]
    enum AuditCheckOutcome {
        Verified,
        IntegrityViolation,
        Unavailable,
    }

    fn audit_health_after_check(integrity_latched: &mut bool, outcome: AuditCheckOutcome) -> bool {
        if matches!(outcome, AuditCheckOutcome::IntegrityViolation) {
            *integrity_latched = true;
        }
        !*integrity_latched && matches!(outcome, AuditCheckOutcome::Verified)
    }

    fn audit_monitor_is_fresh(heartbeat: i64, current_time: i64) -> bool {
        (0..=AUDIT_MONITOR_MAX_STALENESS_SECONDS).contains(&current_time.saturating_sub(heartbeat))
    }

    #[derive(Clone)]
    struct ApiState {
        pool: PgPool,
        keys: Arc<KeySet>,
        dummy: Arc<DummyHashes>,
        argon_slots: Arc<Semaphore>,
        internal_signing_keys: Arc<Zeroizing<Vec<[u8; 32]>>>,
        audit_healthy: Arc<AtomicBool>,
        audit_monitor_heartbeat: Arc<AtomicI64>,
    }

    fn audit_security_is_healthy(state: &ApiState) -> bool {
        state.audit_healthy.load(Ordering::Acquire)
            && audit_monitor_is_fresh(state.audit_monitor_heartbeat.load(Ordering::Acquire), now())
    }

    struct ApiError {
        status: StatusCode,
        code: &'static str,
    }

    impl ApiError {
        fn bad_request(code: &'static str) -> Self {
            Self {
                status: StatusCode::BAD_REQUEST,
                code,
            }
        }

        fn unauthorized() -> Self {
            Self {
                status: StatusCode::UNAUTHORIZED,
                code: "authentication_failed",
            }
        }

        fn too_many_requests() -> Self {
            Self {
                status: StatusCode::TOO_MANY_REQUESTS,
                code: "security_core_busy",
            }
        }

        fn audit_unavailable() -> Self {
            Self {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "audit_integrity_unhealthy",
            }
        }

        fn internal<T: std::fmt::Display>(error: T) -> Self {
            // Database errors can include constraint details or failing-row values. Keep those out
            // of logs while retaining the concrete Rust error category for operational triage.
            tracing::error!(
                error_type = std::any::type_name::<T>(),
                "security core request failed"
            );
            drop(error);
            Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "internal_error",
            }
        }

        fn database(error: sqlx::Error) -> Self {
            let database_error_code = error
                .as_database_error()
                .and_then(|database_error| database_error.code())
                .map(|code| code.into_owned())
                .unwrap_or_else(|| "not_available".to_string());
            tracing::error!(%database_error_code, "security core database operation failed");
            Self::internal(error)
        }
    }

    fn require_exactly_one(rows: u64, operation: &'static str) -> Result<(), ApiError> {
        if rows == 1 {
            Ok(())
        } else {
            Err(ApiError::internal(format!(
                "{operation} affected {rows} rows; expected exactly one"
            )))
        }
    }

    fn require_at_least_one(rows: u64, operation: &'static str) -> Result<(), ApiError> {
        if rows > 0 {
            Ok(())
        } else {
            Err(ApiError::internal(format!("{operation} affected no rows")))
        }
    }

    fn acquire_argon_admission(state: &ApiState) -> Result<Arc<OwnedSemaphorePermit>, ApiError> {
        Arc::clone(&state.argon_slots)
            .try_acquire_owned()
            .map(Arc::new)
            .map_err(|_| ApiError::too_many_requests())
    }

    fn validate_internal_service_secret(secret: &str, name: &'static str) -> AppResult<()> {
        let valid_length = (43..=256).contains(&secret.len());
        let visible_ascii = secret.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
        let mut observed = [false; 256];
        for byte in secret.bytes() {
            observed[usize::from(byte)] = true;
        }
        let sufficiently_diverse = observed.into_iter().filter(|present| *present).count() >= 12;
        if valid_length && visible_ascii && sufficiently_diverse {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{name} must be 43-256 diverse visible ASCII bytes generated by a CSPRNG"
            ))
            .into())
        }
    }

    fn internal_service_signing_key(secret: &str) -> [u8; 32] {
        let mut derivation = HmacSha256::new_from_slice(secret.as_bytes())
            .expect("HMAC accepts arbitrary key sizes");
        derivation.update(b"AUTH_INTERNAL_REQUEST_SIGNING_KEY/v1");
        derivation.finalize().into_bytes().into()
    }

    fn valid_lower_hex(value: &str, bytes: usize) -> bool {
        value.len() == bytes * 2
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn valid_internal_nonce(value: &str) -> bool {
        value.len() == INTERNAL_NONCE_LENGTH
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && URL_SAFE_NO_PAD
                .decode(value)
                .is_ok_and(|decoded| decoded.len() == 32)
    }

    fn valid_stripe_identifier(value: &str, prefix: &str) -> bool {
        value.len() > prefix.len()
            && value.len() <= 255
            && value.starts_with(prefix)
            && value[prefix.len()..]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }

    fn valid_stripe_checkout_session_id(value: &str) -> bool {
        valid_stripe_identifier(value, "cs_test_") || valid_stripe_identifier(value, "cs_live_")
    }

    fn valid_allowed_origin(value: &str, require_https: bool) -> bool {
        if value.len() > 512 {
            return false;
        }
        let Ok(origin): Result<Uri, _> = value.parse() else {
            return false;
        };
        let Some(authority) = origin.authority() else {
            return false;
        };
        let scheme_allowed = match origin.scheme_str() {
            Some("https") => true,
            Some("http") => !require_https,
            _ => false,
        };
        scheme_allowed
            && !authority.as_str().contains('@')
            && origin.query().is_none()
            && origin.path() == "/"
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum InternalRequestKind {
        Health,
        EmptyBody,
        JsonBody,
    }

    fn canonical_security_key_path(path: &str) -> bool {
        let Some(key_id) = path.strip_prefix("/v1/security-keys/") else {
            return false;
        };
        Uuid::parse_str(key_id).is_ok_and(|parsed| {
            parsed.get_version_num() == 4 && parsed.hyphenated().to_string() == key_id
        })
    }

    fn internal_request_kind(method: &Method, uri: &Uri) -> Option<InternalRequestKind> {
        if uri.scheme().is_some() || uri.authority().is_some() || uri.query().is_some() {
            return None;
        }
        let path = uri.path();
        match (method.as_str(), path) {
            ("GET", "/healthz") => Some(InternalRequestKind::Health),
            ("POST", "/v1/accounts")
            | ("POST", "/v1/sessions")
            | ("PUT", "/v1/security-code")
            | ("POST", "/v1/recovery")
            | ("PUT", "/v1/billing/checkout")
            | ("PUT", "/v1/internal/billing") => Some(InternalRequestKind::JsonBody),
            ("DELETE", "/v1/sessions/current")
            | ("GET", "/v1/account")
            | ("GET", "/v1/security-keys")
            | ("POST", "/v1/security-keys")
            | ("POST", "/v1/billing/checkout")
            | ("GET", "/v1/billing/portal") => Some(InternalRequestKind::EmptyBody),
            ("DELETE", _) if canonical_security_key_path(path) => {
                Some(InternalRequestKind::EmptyBody)
            }
            _ => None,
        }
    }

    fn remove_untrusted_service_headers(headers: &mut HeaderMap) {
        for name in ["x-auth-internal-authenticated", "x-request-id"] {
            headers.remove(name);
        }
    }

    fn scrub_verified_service_headers(headers: &mut HeaderMap) {
        for name in [
            "x-auth-timestamp",
            "x-auth-nonce",
            "x-auth-content-sha256",
            "x-auth-signature",
        ] {
            headers.remove(name);
        }
    }

    fn valid_billing_status(value: &str) -> bool {
        matches!(
            value,
            "trialing"
                | "active"
                | "past_due"
                | "paused"
                | "canceled"
                | "unpaid"
                | "incomplete"
                | "incomplete_expired"
        )
    }

    fn billing_status_is_terminal(value: &str) -> bool {
        matches!(value, "canceled" | "incomplete_expired")
    }

    fn billing_event_matches_account_state(
        current_subscription: Option<&str>,
        current_generation: Option<Uuid>,
        incoming_subscription: &str,
        incoming_generation: Option<Uuid>,
    ) -> bool {
        current_subscription.is_some_and(|value| value == incoming_subscription)
            || (current_subscription.is_none()
                && incoming_generation.is_some()
                && incoming_generation == current_generation)
    }

    fn account_attempt_lock_key(keys: &KeySet, id: &str) -> i64 {
        // The oldest accepted ID key is shared by old and new instances during the documented
        // one-version-at-a-time rotation sequence, so a rolling deployment retains one lock
        // namespace. The keyed digest prevents callers from engineering advisory-lock collisions.
        let lock_keys = keys
            .accepted()
            .min_by_key(|candidate| candidate.version)
            .expect("the current key is always accepted");
        let mut authenticator = HmacSha256::new_from_slice(&lock_keys.id_fingerprint)
            .expect("HMAC accepts 32-byte keys");
        authenticator.update(b"AUTH_ACCOUNT_ATTEMPT_LOCK/v1\0");
        authenticator.update(id.as_bytes());
        let digest = authenticator.finalize().into_bytes();
        i64::from_be_bytes(
            digest[..8]
                .try_into()
                .expect("HMAC output contains 8 bytes"),
        )
    }

    fn unique_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
        let mut values = headers.get_all(name).iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(());
        }
        value.to_str().map(Some).map_err(|_| ())
    }

    fn has_canonical_json_content_type(headers: &HeaderMap) -> bool {
        matches!(
            unique_header_value(headers, header::CONTENT_TYPE.as_str()),
            Ok(Some("application/json"))
        )
    }

    fn valid_internal_signature(
        signing_keys: &[[u8; 32]],
        canonical: &[u8],
        signature: &[u8],
    ) -> bool {
        let mut authorized = false;
        for key in signing_keys {
            let mut authenticator =
                HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte signing keys");
            authenticator.update(canonical);
            authorized |= authenticator.verify_slice(signature).is_ok();
        }
        authorized
    }

    impl IntoResponse for ApiError {
        fn into_response(self) -> Response {
            (self.status, Json(json!({ "error": self.code }))).into_response()
        }
    }

    #[derive(Deserialize, Zeroize)]
    #[zeroize(drop)]
    #[serde(deny_unknown_fields)]
    struct RegisterRequest {
        security_code: String,
    }

    #[derive(Serialize)]
    struct RegisterResponse {
        account_id: Uuid,
        id: String,
        security_key: String,
        recovery_key: String,
        billing_status: &'static str,
    }

    impl Drop for RegisterResponse {
        fn drop(&mut self) {
            self.id.zeroize();
            self.security_key.zeroize();
            self.recovery_key.zeroize();
        }
    }

    #[derive(Deserialize, Zeroize)]
    #[zeroize(drop)]
    #[serde(deny_unknown_fields)]
    struct LoginRequest {
        id: String,
        security_code: String,
        security_key: String,
    }

    #[derive(Serialize)]
    struct SessionResponse {
        session_token: String,
        expires_at: i64,
        account: AccountResponse,
    }

    impl Drop for SessionResponse {
        fn drop(&mut self) {
            self.session_token.zeroize();
        }
    }

    #[derive(Serialize)]
    struct AccountResponse {
        account_id: Uuid,
        billing_status: String,
        created_at: String,
    }

    #[derive(Serialize)]
    struct SecurityKeyResponse {
        key_id: Uuid,
        status: String,
        created_at: String,
        current: bool,
    }

    #[derive(Serialize)]
    struct CreatedSecurityKeyResponse {
        key_id: Uuid,
        security_key: String,
    }

    impl Drop for CreatedSecurityKeyResponse {
        fn drop(&mut self) {
            self.security_key.zeroize();
        }
    }

    #[derive(Deserialize, Zeroize)]
    #[zeroize(drop)]
    #[serde(deny_unknown_fields)]
    struct ChangeCodeRequest {
        new_security_code: String,
    }

    #[derive(Deserialize, Zeroize)]
    #[zeroize(drop)]
    #[serde(deny_unknown_fields)]
    struct RecoveryRequestBody {
        id: String,
        recovery_key: String,
        new_security_code: String,
    }

    #[derive(Serialize)]
    struct RecoveryResponse {
        security_key: String,
        recovery_key: String,
    }

    impl Drop for RecoveryResponse {
        fn drop(&mut self) {
            self.security_key.zeroize();
            self.recovery_key.zeroize();
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BillingUpdate {
        account_id: Uuid,
        billing_status: String,
        stripe_customer_id: String,
        stripe_subscription_id: String,
        checkout_generation: Option<Uuid>,
        stripe_event_id: String,
        stripe_event_created_at: i64,
    }

    #[derive(Serialize)]
    struct BillingCheckoutResponse {
        account_id: Uuid,
        action: &'static str,
        stripe_customer_id: Option<String>,
        checkout_generation: Option<Uuid>,
        stripe_checkout_session_id: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BillingCheckoutFinalize {
        checkout_generation: Uuid,
        stripe_checkout_session_id: String,
    }

    #[derive(Serialize)]
    struct BillingPortalResponse {
        stripe_customer_id: String,
    }

    struct AccountRecord {
        account_id: Uuid,
        id_hash: String,
        id_version: i64,
        code_hash: String,
        code_version: i64,
        failures: i64,
        throttle_until: Option<i64>,
        recovery_failures: i64,
        recovery_throttle_until: Option<i64>,
        billing_status: String,
        created_at: String,
    }

    struct KeyRecord {
        key_id: Uuid,
        hash: String,
        version: i64,
        status: String,
    }

    struct RecoveryRecord {
        recovery_id: Uuid,
        hash: String,
        version: i64,
        status: String,
    }

    fn database_options() -> Result<PgConnectOptions, ApiError> {
        let database_url = Zeroizing::new(
            env::var("DATABASE_URL").map_err(|_| ApiError::internal("DATABASE_URL is required"))?,
        );
        let options = PgConnectOptions::from_str(&database_url)
            .map_err(|_| ApiError::internal("DATABASE_URL is invalid"))?
            .application_name("auth-security-core");
        if cfg!(debug_assertions)
            && env::var("AUTH_ALLOW_INSECURE_DATABASE").as_deref() == Ok("true")
        {
            return Ok(options.ssl_mode(PgSslMode::Disable));
        }
        let encoded_certificate = env::var("AUTH_DATABASE_CA_CERT_BASE64").map_err(|_| {
            ApiError::internal("AUTH_DATABASE_CA_CERT_BASE64 is required for verified database TLS")
        })?;
        let certificate = STANDARD
            .decode(encoded_certificate)
            .map_err(|_| ApiError::internal("AUTH_DATABASE_CA_CERT_BASE64 is not valid base64"))?;
        let valid_pem = std::str::from_utf8(&certificate).is_ok_and(|pem| {
            pem.starts_with("-----BEGIN CERTIFICATE-----")
                && pem.trim_end().ends_with("-----END CERTIFICATE-----")
        });
        if certificate.len() > 64 * 1024 || !valid_pem {
            return Err(ApiError::internal(
                "AUTH_DATABASE_CA_CERT_BASE64 must decode to a bounded PEM certificate",
            ));
        }
        Ok(options
            .ssl_mode(PgSslMode::VerifyFull)
            .ssl_root_cert_from_pem(certificate))
    }

    async fn verify_runtime_database_role(pool: &PgPool) -> Result<(), ApiError> {
        let allow_insecure_local_database = cfg!(debug_assertions)
            && env::var("AUTH_ALLOW_INSECURE_DATABASE").as_deref() == Ok("true");
        if cfg!(debug_assertions)
            && env::var("AUTH_ALLOW_PRIVILEGED_DATABASE_ROLE").as_deref() == Ok("true")
        {
            tracing::warn!("debug-only privileged database role override is enabled");
            return Ok(());
        }
        let row = sqlx::query(
            "select current_user as role_name,
                    r.rolsuper,r.rolcreatedb,r.rolcreaterole,r.rolreplication,r.rolbypassrls,
                    r.rolcanlogin,r.rolconnlimit,
                    pg_has_role(current_user,'auth_runtime','member') as runtime_member,
                    has_database_privilege(current_user,current_database(),'CREATE') as can_create_database_objects,
                    has_schema_privilege(current_user,'public','CREATE') as can_create_public_objects,
                    has_schema_privilege(current_user,'auth_private','CREATE') as can_create_private_objects,
                    (has_table_privilege(current_user,'auth_private.auth_audit_events','UPDATE')
                     or has_table_privilege(current_user,'auth_private.auth_audit_events','DELETE')
                     or has_table_privilege(current_user,'auth_private.auth_audit_events','TRUNCATE'))
                      as can_mutate_existing_audit,
                    (has_table_privilege(current_user,'auth_private.auth_sessions','DELETE')
                     or has_table_privilege(current_user,'auth_private.auth_rate_limits','DELETE')
                     or has_table_privilege(
                          current_user,'auth_private.auth_internal_request_nonces','DELETE'))
                      as can_directly_delete_maintenance_state,
                    exists (
                      select 1
                      from pg_catalog.pg_proc procedure
                      join pg_catalog.pg_namespace namespace
                        on namespace.oid=procedure.pronamespace
                      join pg_catalog.pg_roles owner on owner.oid=procedure.proowner
                      where namespace.nspname='auth_private'
                        and procedure.proname='auth_cleanup_expired_runtime_state'
                        and procedure.pronargs=0
                        and procedure.prosecdef
                        and owner.rolname not in (current_user,'auth_runtime')
                        and coalesce(procedure.proconfig,array[]::text[])
                              @> array['search_path=pg_catalog']
                        and pg_catalog.has_function_privilege(
                              current_user,procedure.oid,'EXECUTE')
                    ) as cleanup_function_hardened,
                    exists (
                      select 1 from information_schema.columns column_definition
                      where column_definition.table_schema='auth_private'
                        and column_definition.table_name in (
                          'auth_accounts','auth_security_keys','auth_recovery_credentials',
                          'auth_sessions','auth_rate_limits'
                        )
                        and has_column_privilege(
                              current_user,
                              format('%I.%I',column_definition.table_schema,column_definition.table_name),
                              column_definition.column_name,
                              'UPDATE'
                            ) is distinct from case column_definition.table_name
                              when 'auth_accounts' then column_definition.column_name=any(array[
                                'id_hash','id_fingerprint','id_key_version',
                                'security_code_hash','security_code_key_version',
                                'failed_auth_attempts','throttle_until',
                                'recovery_failed_attempts','recovery_throttle_until',
                                'billing_status','stripe_customer_id','stripe_subscription_id',
                                'stripe_event_created_at','stripe_event_id','checkout_generation',
                                'checkout_lease_expires_at','stripe_checkout_session_id'
                              ])
                              when 'auth_security_keys' then column_definition.column_name=any(array[
                                'security_key_hash','security_key_fingerprint',
                                'security_key_key_version','status','banned_at'
                              ])
                              when 'auth_recovery_credentials' then
                                column_definition.column_name=any(array['status','revoked_at'])
                              when 'auth_sessions' then column_definition.column_name='revoked_at'
                              when 'auth_rate_limits' then
                                column_definition.column_name=any(array['window_started_at','attempts'])
                              else false
                            end
                    ) as update_column_policy_mismatch,
                    exists (
                      select 1
                      from pg_catalog.pg_attribute column_definition
                      join pg_catalog.pg_class relation
                        on relation.oid=column_definition.attrelid
                      join pg_catalog.pg_namespace namespace
                        on namespace.oid=relation.relnamespace
                      where namespace.nspname='auth_private'
                        and relation.relname in (
                          'auth_accounts','auth_security_keys','auth_recovery_credentials',
                          'auth_sessions','auth_audit_events','auth_billing_events',
                          'auth_rate_limits','auth_internal_request_nonces'
                        )
                        and column_definition.attnum > 0
                        and not column_definition.attisdropped
                        and pg_catalog.has_column_privilege(
                              current_user,
                              relation.oid,
                              column_definition.attnum,
                              'INSERT'
                            ) is distinct from case relation.relname
                              when 'auth_accounts' then column_definition.attname=any(array[
                                'account_id','id_hash','id_fingerprint','id_key_version',
                                'security_code_hash','security_code_key_version'
                              ])
                              when 'auth_security_keys' then column_definition.attname=any(array[
                                'key_id','account_id','security_key_hash',
                                'security_key_fingerprint','security_key_key_version'
                              ])
                              when 'auth_recovery_credentials' then
                                column_definition.attname=any(array[
                                  'account_id','recovery_key_hash','recovery_key_fingerprint',
                                  'recovery_key_key_version'
                                ])
                              when 'auth_sessions' then column_definition.attname=any(array[
                                'account_id','authenticating_key_id','token_fingerprint','expires_at'
                              ])
                              when 'auth_audit_events' then column_definition.attname=any(array[
                                'event_id','account_id','event_type','occurred_at',
                                'previous_event_mac','event_mac','audit_key_version','metadata'
                              ])
                              when 'auth_billing_events' then column_definition.attname=any(array[
                                'stripe_event_id','account_id','stripe_created_at',
                                'stripe_subscription_id','checkout_generation'
                              ])
                              when 'auth_rate_limits' then
                                column_definition.attname=any(array['scope','client_fingerprint'])
                              when 'auth_internal_request_nonces' then
                                column_definition.attname=any(array['nonce_fingerprint','expires_at'])
                              else false
                            end
                    ) as insert_column_policy_mismatch,
                    exists (
                      select 1
                      from pg_catalog.pg_attribute column_definition
                      join pg_catalog.pg_class relation
                        on relation.oid=column_definition.attrelid
                      join pg_catalog.pg_namespace namespace
                        on namespace.oid=relation.relnamespace
                      where namespace.nspname='auth_private'
                        and relation.relname in (
                          'auth_schema_metadata','auth_accounts','auth_security_keys',
                          'auth_recovery_credentials','auth_sessions','auth_audit_events',
                          'auth_billing_events','auth_rate_limits','auth_internal_request_nonces'
                        )
                        and column_definition.attnum > 0
                        and not column_definition.attisdropped
                        and pg_catalog.has_column_privilege(
                              current_user,
                              relation.oid,
                              column_definition.attnum,
                              'SELECT'
                            ) is distinct from case relation.relname
                              when 'auth_schema_metadata' then
                                column_definition.attname=any(array['singleton','version'])
                              when 'auth_accounts' then column_definition.attname=any(array[
                                'account_id','id_hash','id_fingerprint','id_key_version',
                                'security_code_hash','security_code_key_version',
                                'failed_auth_attempts','throttle_until',
                                'recovery_failed_attempts','recovery_throttle_until',
                                'billing_status','stripe_customer_id','stripe_subscription_id',
                                'created_at','checkout_generation','checkout_lease_expires_at',
                                'stripe_checkout_session_id'
                              ])
                              when 'auth_security_keys' then column_definition.attname=any(array[
                                'key_id','account_id','security_key_hash',
                                'security_key_fingerprint','security_key_key_version',
                                'status','created_at'
                              ])
                              when 'auth_recovery_credentials' then
                                column_definition.attname=any(array[
                                  'recovery_id','account_id','recovery_key_hash',
                                  'recovery_key_fingerprint','recovery_key_key_version','status'
                                ])
                              when 'auth_sessions' then column_definition.attname=any(array[
                                'session_id','account_id','authenticating_key_id',
                                'token_fingerprint','expires_at','created_at','revoked_at'
                              ])
                              when 'auth_audit_events' then column_definition.attname=any(array[
                                'event_id','account_id','event_type','occurred_at',
                                'previous_event_mac','event_mac','audit_key_version','metadata'
                              ])
                              when 'auth_billing_events' then
                                column_definition.attname='stripe_event_id'
                              when 'auth_rate_limits' then column_definition.attname=any(array[
                                'scope','client_fingerprint','window_started_at','attempts'
                              ])
                              when 'auth_internal_request_nonces' then false
                              else false
                            end
                    ) as select_column_policy_mismatch,
                    (
                      (select count(*) from pg_catalog.pg_policies policy
                       where policy.schemaname='auth_private'
                         and policy.tablename in (
                           'auth_schema_metadata','auth_accounts','auth_security_keys',
                           'auth_recovery_credentials','auth_sessions','auth_audit_events',
                           'auth_billing_events','auth_rate_limits',
                           'auth_internal_request_nonces'
                         )) <> 21
                      or exists (
                        select 1
                        from (values
                          ('auth_schema_metadata','SELECT'),
                          ('auth_accounts','SELECT'),('auth_accounts','INSERT'),
                            ('auth_accounts','UPDATE'),
                          ('auth_security_keys','SELECT'),('auth_security_keys','INSERT'),
                            ('auth_security_keys','UPDATE'),
                          ('auth_recovery_credentials','SELECT'),
                            ('auth_recovery_credentials','INSERT'),
                            ('auth_recovery_credentials','UPDATE'),
                          ('auth_sessions','SELECT'),('auth_sessions','INSERT'),
                            ('auth_sessions','UPDATE'),
                          ('auth_audit_events','SELECT'),('auth_audit_events','INSERT'),
                          ('auth_billing_events','SELECT'),('auth_billing_events','INSERT'),
                          ('auth_rate_limits','SELECT'),('auth_rate_limits','INSERT'),
                            ('auth_rate_limits','UPDATE'),
                          ('auth_internal_request_nonces','INSERT')
                        ) expected(table_name,command_name)
                        where not exists (
                          select 1 from pg_catalog.pg_policies policy
                          where policy.schemaname='auth_private'
                            and policy.tablename=expected.table_name
                            and policy.cmd=expected.command_name
                            and policy.roles=array['auth_runtime']::name[]
                            and policy.qual is not distinct from
                              case when expected.command_name in ('SELECT','UPDATE')
                                   then 'true' else null end
                            and policy.with_check is not distinct from
                              case when expected.command_name in ('INSERT','UPDATE')
                                   then 'true' else null end
                        )
                      )
                    ) as rls_policy_mismatch,
                    (select count(*) from pg_roles candidate
                     where pg_has_role(current_user,candidate.oid,'member')
                       and candidate.rolname not in (current_user,'auth_runtime')) as extra_role_count,
                    current_setting('search_path') as effective_search_path,
                    current_setting('statement_timeout') as effective_statement_timeout,
                    current_setting('lock_timeout') as effective_lock_timeout,
                    current_setting('idle_in_transaction_session_timeout') as effective_idle_tx_timeout,
                    current_setting('synchronous_commit') as effective_synchronous_commit,
                    current_setting('row_security') as effective_row_security,
                    current_setting('default_transaction_read_only') as effective_read_only,
                    current_setting('client_encoding') as effective_client_encoding,
                    current_setting('TimeZone') as effective_timezone,
                    current_setting('DateStyle') as effective_datestyle,
                    current_setting('application_name') as effective_application_name,
                    coalesce((select ssl from pg_stat_ssl where pid=pg_backend_pid()),false) as tls_active
             from pg_roles r where r.rolname=current_user",
        )
        .fetch_one(pool)
        .await
        .map_err(|error| {
            let database_error_code = error
                .as_database_error()
                .and_then(|database_error| database_error.code())
                .map(|code| code.into_owned())
                .unwrap_or_else(|| "not_available".to_string());
            tracing::error!(
                %database_error_code,
                "database runtime role verification query failed"
            );
            ApiError::internal("database runtime role verification failed")
        })?;
        let role_name: String = row.get("role_name");
        let connection_limit = row.get::<i32, _>("rolconnlimit");
        tracing::info!(
            %role_name,
            connection_limit,
            role_superuser = row.get::<bool, _>("rolsuper"),
            role_createdb = row.get::<bool, _>("rolcreatedb"),
            role_createrole = row.get::<bool, _>("rolcreaterole"),
            role_replication = row.get::<bool, _>("rolreplication"),
            role_bypassrls = row.get::<bool, _>("rolbypassrls"),
            role_can_login = row.get::<bool, _>("rolcanlogin"),
            runtime_member = row.get::<bool, _>("runtime_member"),
            can_create_database_objects = row.get::<bool, _>("can_create_database_objects"),
            can_create_public_objects = row.get::<bool, _>("can_create_public_objects"),
            can_create_private_objects = row.get::<bool, _>("can_create_private_objects"),
            can_mutate_existing_audit = row.get::<bool, _>("can_mutate_existing_audit"),
            can_directly_delete_maintenance_state = row.get::<bool, _>("can_directly_delete_maintenance_state"),
            cleanup_function_hardened = row.get::<bool, _>("cleanup_function_hardened"),
            update_column_policy_mismatch = row.get::<bool, _>("update_column_policy_mismatch"),
            insert_column_policy_mismatch = row.get::<bool, _>("insert_column_policy_mismatch"),
            select_column_policy_mismatch = row.get::<bool, _>("select_column_policy_mismatch"),
            rls_policy_mismatch = row.get::<bool, _>("rls_policy_mismatch"),
            extra_role_count = row.get::<i64, _>("extra_role_count"),
            effective_search_path = %row.get::<String, _>("effective_search_path"),
            effective_statement_timeout = %row.get::<String, _>("effective_statement_timeout"),
            effective_lock_timeout = %row.get::<String, _>("effective_lock_timeout"),
            effective_idle_tx_timeout = %row.get::<String, _>("effective_idle_tx_timeout"),
            effective_synchronous_commit = %row.get::<String, _>("effective_synchronous_commit"),
            effective_row_security = %row.get::<String, _>("effective_row_security"),
            effective_read_only = %row.get::<String, _>("effective_read_only"),
            effective_client_encoding = %row.get::<String, _>("effective_client_encoding"),
            effective_timezone = %row.get::<String, _>("effective_timezone"),
            effective_datestyle = %row.get::<String, _>("effective_datestyle"),
            effective_application_name = %row.get::<String, _>("effective_application_name"),
            tls_active = row.get::<bool, _>("tls_active"),
            "database runtime security policy values"
        );
        let unsafe_role = role_name != "auth_app"
            || row.get::<bool, _>("rolsuper")
            || row.get::<bool, _>("rolcreatedb")
            || row.get::<bool, _>("rolcreaterole")
            || row.get::<bool, _>("rolreplication")
            || row.get::<bool, _>("rolbypassrls")
            || !row.get::<bool, _>("rolcanlogin")
            || !(1..=25).contains(&connection_limit)
            || !row.get::<bool, _>("runtime_member")
            || row.get::<bool, _>("can_create_database_objects")
            || row.get::<bool, _>("can_create_public_objects")
            || row.get::<bool, _>("can_create_private_objects")
            || row.get::<bool, _>("can_mutate_existing_audit")
            || row.get::<bool, _>("can_directly_delete_maintenance_state")
            || !row.get::<bool, _>("cleanup_function_hardened")
            || row.get::<bool, _>("update_column_policy_mismatch")
            || row.get::<bool, _>("insert_column_policy_mismatch")
            || row.get::<bool, _>("select_column_policy_mismatch")
            || row.get::<bool, _>("rls_policy_mismatch")
            || row.get::<i64, _>("extra_role_count") != 0
            || row.get::<String, _>("effective_search_path") != "pg_catalog"
            || row.get::<String, _>("effective_statement_timeout") != "15s"
            || row.get::<String, _>("effective_lock_timeout") != "5s"
            || row.get::<String, _>("effective_idle_tx_timeout") != "30s"
            || row.get::<String, _>("effective_synchronous_commit") != "on"
            || row.get::<String, _>("effective_row_security") != "on"
            || row.get::<String, _>("effective_read_only") != "off"
            || row.get::<String, _>("effective_client_encoding") != "UTF8"
            || row.get::<String, _>("effective_timezone") != "UTC"
            || row.get::<String, _>("effective_datestyle") != "ISO, MDY"
            || row.get::<String, _>("effective_application_name") != "auth-security-core"
            || (!row.get::<bool, _>("tls_active") && !allow_insecure_local_database);
        if unsafe_role {
            let mut failed = Vec::new();
            let checks = [
                (role_name != "auth_app", "role_name"),
                (row.get::<bool, _>("rolsuper"), "superuser"),
                (row.get::<bool, _>("rolcreatedb"), "createdb"),
                (row.get::<bool, _>("rolcreaterole"), "createrole"),
                (row.get::<bool, _>("rolreplication"), "replication"),
                (row.get::<bool, _>("rolbypassrls"), "bypassrls"),
                (!row.get::<bool, _>("rolcanlogin"), "login"),
                (!(1..=25).contains(&connection_limit), "connection_limit"),
                (!row.get::<bool, _>("runtime_member"), "runtime_membership"),
                (
                    row.get::<bool, _>("can_create_database_objects"),
                    "database_create",
                ),
                (
                    row.get::<bool, _>("can_create_public_objects"),
                    "public_create",
                ),
                (
                    row.get::<bool, _>("can_create_private_objects"),
                    "private_create",
                ),
                (
                    row.get::<bool, _>("can_mutate_existing_audit"),
                    "audit_mutation",
                ),
                (
                    row.get::<bool, _>("can_directly_delete_maintenance_state"),
                    "maintenance_delete",
                ),
                (
                    !row.get::<bool, _>("cleanup_function_hardened"),
                    "cleanup_function",
                ),
                (
                    row.get::<bool, _>("update_column_policy_mismatch"),
                    "update_columns",
                ),
                (
                    row.get::<bool, _>("insert_column_policy_mismatch"),
                    "insert_columns",
                ),
                (
                    row.get::<bool, _>("select_column_policy_mismatch"),
                    "select_columns",
                ),
                (row.get::<bool, _>("rls_policy_mismatch"), "rls_policies"),
                (row.get::<i64, _>("extra_role_count") != 0, "extra_roles"),
                (
                    row.get::<String, _>("effective_search_path") != "pg_catalog",
                    "search_path",
                ),
                (
                    row.get::<String, _>("effective_statement_timeout") != "15s",
                    "statement_timeout",
                ),
                (
                    row.get::<String, _>("effective_lock_timeout") != "5s",
                    "lock_timeout",
                ),
                (
                    row.get::<String, _>("effective_idle_tx_timeout") != "30s",
                    "idle_transaction_timeout",
                ),
                (
                    row.get::<String, _>("effective_synchronous_commit") != "on",
                    "synchronous_commit",
                ),
                (
                    row.get::<String, _>("effective_row_security") != "on",
                    "row_security",
                ),
                (
                    row.get::<String, _>("effective_read_only") != "off",
                    "read_only",
                ),
                (
                    row.get::<String, _>("effective_client_encoding") != "UTF8",
                    "client_encoding",
                ),
                (
                    row.get::<String, _>("effective_timezone") != "UTC",
                    "timezone",
                ),
                (
                    row.get::<String, _>("effective_datestyle") != "ISO, MDY",
                    "datestyle",
                ),
                (
                    row.get::<String, _>("effective_application_name") != "auth-security-core",
                    "application_name",
                ),
                (
                    !row.get::<bool, _>("tls_active") && !allow_insecure_local_database,
                    "tls",
                ),
            ];
            for (is_failed, name) in checks {
                if is_failed {
                    failed.push(name);
                }
            }
            tracing::error!(
                "database least-privilege policy failed checks: {}",
                failed.join(",")
            );
            return Err(ApiError::internal(
                "database connection must use the TLS-protected least-privilege AUTH runtime role",
            ));
        }
        tracing::info!(%role_name, "database least-privilege policy verified");
        Ok(())
    }

    fn bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .filter(|value| valid_session_token(value))
            .ok_or_else(ApiError::unauthorized)
    }

    fn valid_session_token(value: &str) -> bool {
        value.len() == SESSION_LENGTH
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    }

    fn generate_session_token() -> Zeroizing<String> {
        let mut entropy = Zeroizing::new([0_u8; SESSION_ENTROPY_BYTES]);
        OsRng.fill(&mut entropy[..]);
        let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(entropy.as_slice()));
        debug_assert!(valid_session_token(&token));
        token
    }

    async fn append_audit(
        tx: &mut Transaction<'_, Postgres>,
        keys: &KeySet,
        account_id: Option<Uuid>,
        event: &str,
        timestamp: i64,
        metadata: Value,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("select pg_advisory_xact_lock(6012483109478261)")
            .execute(&mut **tx)
            .await?;
        let previous = sqlx::query_scalar::<_, String>(
            "select event_mac from auth_private.auth_audit_events order by event_id desc limit 1",
        )
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or_else(|| "GENESIS".to_string());
        let metadata_text = metadata.to_string();
        let allocated = sqlx::query(
            "select nextval('auth_private.auth_audit_events_event_id_seq') as event_id,
                    $1::jsonb::text as metadata",
        )
        .bind(&metadata_text)
        .fetch_one(&mut **tx)
        .await?;
        let event_id: i64 = allocated.get("event_id");
        let metadata_text: String = allocated.get("metadata");
        let canonical = format!(
            "AUDIT/pg-v1|{}|{}|{}|{}|{}|{}|{}",
            keys.version,
            previous,
            event_id,
            account_id.map_or_else(|| "null".to_string(), |id| id.to_string()),
            timestamp,
            event,
            metadata_text
        );
        let mac = fingerprint(&keys.audit, &canonical);
        sqlx::query(
            "insert into auth_private.auth_audit_events
               (event_id,account_id,event_type,occurred_at,previous_event_mac,event_mac,audit_key_version,metadata)
             overriding system value
             values ($1,$2,$3,to_timestamp($4),$5,$6,$7,$8::jsonb)",
        )
        .bind(event_id)
        .bind(account_id)
        .bind(event)
        .bind(timestamp)
        .bind(previous)
        .bind(mac)
        .bind(keys.version)
        .bind(metadata_text)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn verify_audit_chain_from(
        pool: &PgPool,
        keys: &KeySet,
        mut last_event_id: i64,
        mut expected_previous: String,
    ) -> Result<Option<(i64, String)>, sqlx::Error> {
        loop {
            let rows = sqlx::query(
                "select event_id,account_id,event_type,
                        extract(epoch from occurred_at)::bigint as occurred_at,
                        previous_event_mac,event_mac,audit_key_version,metadata::text as metadata
                 from auth_private.auth_audit_events
                 where event_id > $1 order by event_id limit 1000",
            )
            .bind(last_event_id)
            .fetch_all(pool)
            .await?;
            if rows.is_empty() {
                return Ok(Some((last_event_id, expected_previous)));
            }
            for row in rows {
                let event_id: i64 = row.get("event_id");
                let account_id: Option<Uuid> = row.get("account_id");
                let event: String = row.get("event_type");
                let timestamp: i64 = row.get("occurred_at");
                let previous: String = row.get("previous_event_mac");
                let stored: String = row.get("event_mac");
                let version: i64 = row.get("audit_key_version");
                let metadata: String = row.get("metadata");
                let Some(event_keys) = keys.for_version(version) else {
                    return Ok(None);
                };
                if previous != expected_previous {
                    return Ok(None);
                }
                let canonical = format!(
                    "AUDIT/pg-v1|{}|{}|{}|{}|{}|{}|{}",
                    version,
                    previous,
                    event_id,
                    account_id.map_or_else(|| "null".to_string(), |id| id.to_string()),
                    timestamp,
                    event,
                    metadata
                );
                let expected = fingerprint(&event_keys.audit, &canonical);
                if !bool::from(expected.as_bytes().ct_eq(stored.as_bytes())) {
                    return Ok(None);
                }
                expected_previous = stored;
                last_event_id = event_id;
            }
        }
    }

    async fn verify_audit_chain(
        pool: &PgPool,
        keys: &KeySet,
    ) -> Result<Option<(i64, String)>, sqlx::Error> {
        verify_audit_chain_from(pool, keys, 0, "GENESIS".to_string()).await
    }

    async fn health(State(state): State<ApiState>) -> Result<Json<Value>, ApiError> {
        if !audit_security_is_healthy(&state) {
            return Err(ApiError::audit_unavailable());
        }
        sqlx::query_scalar::<_, i32>("select 1")
            .fetch_one(&state.pool)
            .await
            .map_err(ApiError::internal)?;
        Ok(Json(json!({ "status": "ok" })))
    }

    fn rate_limit_client(headers: &HeaderMap) -> Result<String, ApiError> {
        headers
            .get("x-auth-client-ip")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty() && value.len() <= 64)
            .and_then(|value| value.parse::<IpAddr>().ok())
            .map(rate_limit_network_identity)
            .ok_or_else(ApiError::unauthorized)
    }

    fn rate_limit_network_identity(address: IpAddr) -> String {
        match address {
            IpAddr::V4(address) => address.to_string(),
            IpAddr::V6(address) => {
                if let Some(mapped) = address.to_ipv4_mapped() {
                    return mapped.to_string();
                }
                let prefix = Ipv6Addr::from(u128::from(address) & (u128::MAX << 64));
                format!("{prefix}/64")
            }
        }
    }

    async fn enforce_rate_limit(
        state: &ApiState,
        headers: &HeaderMap,
        scope: &'static str,
        limit: i32,
    ) -> Result<(), ApiError> {
        // Canonicalization prevents equivalent IPv6 spellings from creating separate buckets.
        let client = rate_limit_client(headers)?;
        enforce_identity_rate_limit(state, scope, &client, limit).await
    }

    async fn enforce_identity_rate_limit(
        state: &ApiState,
        scope: &'static str,
        identity: &str,
        limit: i32,
    ) -> Result<(), ApiError> {
        let client_fingerprint = fingerprint(&state.keys.rate_limit_fingerprint, identity);
        let attempts = sqlx::query_scalar::<_, i32>(RATE_LIMIT_UPSERT_SQL)
            .bind(scope)
            .bind(client_fingerprint)
            .bind(limit.saturating_add(1))
            .fetch_one(&state.pool)
            .await
            .map_err(ApiError::internal)?;
        if attempts > limit {
            Err(ApiError::too_many_requests())
        } else {
            Ok(())
        }
    }

    fn require_customer_api_source(headers: &HeaderMap) -> Result<(), ApiError> {
        rate_limit_client(headers).map(|_| ())
    }

    async fn enforce_account_rate_limit(
        state: &ApiState,
        scope: &'static str,
        account_id: Uuid,
        limit: i32,
    ) -> Result<(), ApiError> {
        enforce_identity_rate_limit(state, scope, &format!("account:{account_id}"), limit).await
    }

    async fn database_maintenance(
        pool: PgPool,
        keys: Arc<KeySet>,
        mut checkpoint: (i64, String),
        audit_healthy: Arc<AtomicBool>,
        audit_monitor_heartbeat: Arc<AtomicI64>,
    ) {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut integrity_latched = false;
        loop {
            interval.tick().await;
            let checkpoint_intact = if checkpoint.0 == 0 {
                Ok(true)
            } else {
                match sqlx::query_scalar::<_, String>(
                    "select event_mac from auth_private.auth_audit_events where event_id=$1",
                )
                .bind(checkpoint.0)
                .fetch_optional(&pool)
                .await
                {
                    Ok(Some(mac)) => Ok(bool::from(mac.as_bytes().ct_eq(checkpoint.1.as_bytes()))),
                    Ok(None) => Ok(false),
                    Err(error) => {
                        tracing::warn!(%error, "audit checkpoint verification query failed");
                        Err(())
                    }
                }
            };
            if checkpoint_intact == Ok(false) {
                let healthy = audit_health_after_check(
                    &mut integrity_latched,
                    AuditCheckOutcome::IntegrityViolation,
                );
                audit_healthy.store(healthy, Ordering::Release);
                tracing::error!(
                    audit_event_id = checkpoint.0,
                    "AUDIT INTEGRITY ALERT: committed checkpoint changed or disappeared; restart is required after remediation"
                );
            } else if checkpoint_intact.is_err() {
                let healthy = audit_health_after_check(
                    &mut integrity_latched,
                    AuditCheckOutcome::Unavailable,
                );
                audit_healthy.store(healthy, Ordering::Release);
            } else {
                match verify_audit_chain_from(&pool, &keys, checkpoint.0, checkpoint.1.clone())
                    .await
                {
                    Ok(Some(head)) => {
                        checkpoint = head;
                        let healthy = audit_health_after_check(
                            &mut integrity_latched,
                            AuditCheckOutcome::Verified,
                        );
                        audit_healthy.store(healthy, Ordering::Release);
                        if healthy {
                            tracing::info!(
                                audit_event_id = checkpoint.0,
                                audit_event_mac = %checkpoint.1,
                                "verified committed audit checkpoint"
                            );
                        }
                    }
                    Ok(None) => {
                        let healthy = audit_health_after_check(
                            &mut integrity_latched,
                            AuditCheckOutcome::IntegrityViolation,
                        );
                        audit_healthy.store(healthy, Ordering::Release);
                        tracing::error!(
                            "AUDIT INTEGRITY ALERT: new audit-chain records failed verification; restart is required after remediation"
                        );
                    }
                    Err(error) => {
                        let healthy = audit_health_after_check(
                            &mut integrity_latched,
                            AuditCheckOutcome::Unavailable,
                        );
                        audit_healthy.store(healthy, Ordering::Release);
                        tracing::warn!(%error, "audit checkpoint verification failed");
                    }
                }
            }
            if let Err(error) =
                sqlx::query("select auth_private.auth_cleanup_expired_runtime_state()")
                    .execute(&pool)
                    .await
            {
                tracing::warn!(%error, "constrained database maintenance failed");
            }
            audit_monitor_heartbeat.store(now(), Ordering::Release);
        }
    }

    async fn shutdown_signal() {
        #[cfg(unix)]
        {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut terminate) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {},
                        _ = terminate.recv() => {},
                    }
                }
                Err(error) => {
                    tracing::error!(%error, "failed to install SIGTERM handler");
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        tracing::info!("shutdown signal received; draining in-flight requests");
    }

    async fn register(
        State(state): State<ApiState>,
        headers: HeaderMap,
        Json(request): Json<RegisterRequest>,
    ) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
        authorize_internal(&state, &headers)?;
        enforce_rate_limit(&state, &headers, "register", 5).await?;
        if !validate_code(&request.security_code) {
            return Err(ApiError::bad_request("security_code_must_be_nine_digits"));
        }
        let argon_admission = acquire_argon_admission(&state)?;
        for _ in 0..3 {
            let keys = Arc::clone(&state.keys);
            let code = Zeroizing::new(request.security_code.clone());
            let task_admission = Arc::clone(&argon_admission);
            let generated = tokio::task::spawn_blocking(move || -> Result<_, String> {
                let _task_admission = task_admission;
                let id = generate_auth_id();
                let security_key = generate_security_key();
                let recovery_key = generate_recovery_key();
                Ok((
                    hash_secret(&id, &keys.id_pepper)?,
                    fingerprint(&keys.id_fingerprint, &id),
                    hash_secret(&code, &keys.code_pepper)?,
                    hash_secret(&security_key, &keys.key_pepper)?,
                    fingerprint(&keys.key_fingerprint, &security_key),
                    hash_secret(&recovery_key, &keys.recovery_pepper)?,
                    fingerprint(&keys.recovery_fingerprint, &recovery_key),
                    id,
                    security_key,
                    recovery_key,
                ))
            })
            .await
            .map_err(ApiError::internal)?
            .map_err(ApiError::internal)?;
            let (
                id_hash,
                id_fp,
                code_hash,
                key_hash,
                key_fp,
                recovery_hash,
                recovery_fp,
                id,
                security_key,
                recovery_key,
            ) = generated;
            let account_id = Uuid::new_v4();
            let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
            let inserted = sqlx::query(
                "insert into auth_private.auth_accounts
                   (account_id,id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version)
                 values ($1,$2,$3,$4,$5,$6)",
            )
            .bind(account_id)
            .bind(id_hash)
            .bind(id_fp)
            .bind(state.keys.version)
            .bind(code_hash)
            .bind(state.keys.version)
            .execute(&mut *tx)
            .await;
            if let Err(error) = inserted {
                if error
                    .as_database_error()
                    .is_some_and(|db| db.is_unique_violation())
                {
                    continue;
                }
                return Err(ApiError::internal(error));
            }
            let account_rows = sqlx::query(
                "insert into auth_private.auth_security_keys
                   (account_id,security_key_hash,security_key_fingerprint,security_key_key_version)
                 values ($1,$2,$3,$4)",
            )
            .bind(account_id)
            .bind(key_hash)
            .bind(key_fp)
            .bind(state.keys.version)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .rows_affected();
            require_exactly_one(account_rows, "credential-version account upgrade")?;
            let key_rows = sqlx::query(
                "insert into auth_private.auth_recovery_credentials
                   (account_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version)
                 values ($1,$2,$3,$4)",
            )
            .bind(account_id)
            .bind(recovery_hash)
            .bind(recovery_fp)
            .bind(state.keys.version)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .rows_affected();
            require_exactly_one(key_rows, "credential-version Security Key upgrade")?;
            append_audit(
                &mut tx,
                &state.keys,
                Some(account_id),
                "account_registered",
                now(),
                json!({}),
            )
            .await
            .map_err(ApiError::internal)?;
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok((
                StatusCode::CREATED,
                Json(RegisterResponse {
                    account_id,
                    id: id.to_string(),
                    security_key: security_key.to_string(),
                    recovery_key: recovery_key.to_string(),
                    billing_status: "unpaid",
                }),
            ));
        }
        Err(ApiError::internal(
            "credential collision retry limit reached",
        ))
    }

    async fn find_account(
        tx: &mut Transaction<'_, Postgres>,
        keys: &KeySet,
        id: &str,
    ) -> Result<Option<AccountRecord>, sqlx::Error> {
        sqlx::query("select pg_advisory_xact_lock($1)")
            .bind(account_attempt_lock_key(keys, id))
            .execute(&mut **tx)
            .await?;
        let fingerprints: Vec<String> = keys
            .accepted()
            .map(|candidate| fingerprint(&candidate.id_fingerprint, id))
            .collect();
        let row = sqlx::query(
            "select account_id,id_hash,id_key_version,security_code_hash,
                    security_code_key_version,failed_auth_attempts,
                    extract(epoch from throttle_until)::bigint as throttle_until,
                    recovery_failed_attempts,
                    extract(epoch from recovery_throttle_until)::bigint as recovery_throttle_until,
                    billing_status,created_at::text
             from auth_private.auth_accounts where id_fingerprint=any($1::text[]) for update",
        )
        .bind(fingerprints)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(row.map(|row| AccountRecord {
            account_id: row.get("account_id"),
            id_hash: row.get("id_hash"),
            id_version: row.get("id_key_version"),
            code_hash: row.get("security_code_hash"),
            code_version: row.get("security_code_key_version"),
            failures: row.get("failed_auth_attempts"),
            throttle_until: row.get("throttle_until"),
            recovery_failures: row.get("recovery_failed_attempts"),
            recovery_throttle_until: row.get("recovery_throttle_until"),
            billing_status: row.get("billing_status"),
            created_at: row.get("created_at"),
        }))
    }

    async fn find_security_key(
        tx: &mut Transaction<'_, Postgres>,
        keys: &KeySet,
        account_id: Uuid,
        security_key: &str,
    ) -> Result<Option<KeyRecord>, sqlx::Error> {
        let fingerprints: Vec<String> = keys
            .accepted()
            .map(|candidate| fingerprint(&candidate.key_fingerprint, security_key))
            .collect();
        let row = sqlx::query(
            "select key_id,security_key_hash,security_key_key_version,status
             from auth_private.auth_security_keys
             where account_id=$1 and security_key_fingerprint=any($2::text[]) for update",
        )
        .bind(account_id)
        .bind(fingerprints)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(row.map(|row| KeyRecord {
            key_id: row.get("key_id"),
            hash: row.get("security_key_hash"),
            version: row.get("security_key_key_version"),
            status: row.get("status"),
        }))
    }

    async fn login(
        State(state): State<ApiState>,
        headers: HeaderMap,
        Json(request): Json<LoginRequest>,
    ) -> Result<Json<SessionResponse>, ApiError> {
        authorize_internal(&state, &headers)?;
        enforce_rate_limit(&state, &headers, "login", 10).await?;
        let id_input = Zeroizing::new(if request.id.len() <= AUTH_ID_LENGTH {
            request.id.clone()
        } else {
            DUMMY_ID.to_string()
        });
        let code_input = Zeroizing::new(if request.security_code.len() <= CODE_LENGTH {
            request.security_code.clone()
        } else {
            DUMMY_CODE.to_string()
        });
        let key_input = Zeroizing::new(if request.security_key.len() <= SECURITY_KEY_LENGTH {
            request.security_key.clone()
        } else {
            DUMMY_SECURITY_KEY.to_string()
        });
        let timestamp = now();
        let mut tx = state.pool.begin().await.map_err(ApiError::database)?;
        let account = find_account(&mut tx, &state.keys, &id_input)
            .await
            .map_err(ApiError::database)?;
        // Keep the indexed lookup count identical for known and unknown IDs.
        let lookup_account_id = account
            .as_ref()
            .map_or_else(Uuid::nil, |value| value.account_id);
        let key = find_security_key(&mut tx, &state.keys, lookup_account_id, &key_input)
            .await
            .map_err(ApiError::internal)?;
        let id_hash = account.as_ref().map_or_else(
            || state.dummy.id_hash.clone(),
            |value| value.id_hash.clone(),
        );
        let code_hash = account.as_ref().map_or_else(
            || state.dummy.code_hash.clone(),
            |value| value.code_hash.clone(),
        );
        let key_hash = key
            .as_ref()
            .map_or_else(|| state.dummy.key_hash.clone(), |value| value.hash.clone());
        let id_version = account.as_ref().map_or(0, |value| value.id_version);
        let code_version = account.as_ref().map_or(0, |value| value.code_version);
        let key_version = key.as_ref().map_or(0, |value| value.version);
        let keys = Arc::clone(&state.keys);
        let valid_shapes = (
            validate_generated_credential(&request.id, AUTH_ID_LENGTH),
            validate_code(&request.security_code),
            validate_generated_credential(&request.security_key, SECURITY_KEY_LENGTH),
        );
        let argon_admission = acquire_argon_admission(&state)?;
        let task_admission = Arc::clone(&argon_admission);
        let verified = tokio::task::spawn_blocking(move || {
            let _task_admission = task_admission;
            let id_keys = keys.for_version(id_version).unwrap_or(&keys);
            let code_keys = keys.for_version(code_version).unwrap_or(&keys);
            let security_keys = keys.for_version(key_version).unwrap_or(&keys);
            (
                verify_secret(&id_input, &id_keys.id_pepper, &id_hash)
                    && keys.for_version(id_version).is_some()
                    && valid_shapes.0,
                verify_secret(&code_input, &code_keys.code_pepper, &code_hash)
                    && keys.for_version(code_version).is_some()
                    && valid_shapes.1,
                verify_secret(&key_input, &security_keys.key_pepper, &key_hash)
                    && keys.for_version(key_version).is_some()
                    && valid_shapes.2,
            )
        })
        .await
        .map_err(ApiError::internal)?;
        let throttled = account
            .as_ref()
            .and_then(|value| value.throttle_until)
            .is_some_and(|until| until > timestamp);
        let authenticated = account.is_some()
            && key.as_ref().is_some_and(|value| value.status == "active")
            && verified.0
            && verified.1
            && verified.2
            && !throttled;
        if !authenticated {
            if let Some(account) = &account
                && !throttled
            {
                let (failures, _, throttle_until) =
                    next_throttle_state(account.failures, timestamp);
                sqlx::query(
                    "update auth_private.auth_accounts
                         set failed_auth_attempts=$1,throttle_until=to_timestamp($2)
                         where account_id=$3",
                )
                .bind(failures)
                .bind(throttle_until)
                .bind(account.account_id)
                .execute(&mut *tx)
                .await
                .map_err(ApiError::internal)?;
            }
            append_audit(
                &mut tx,
                &state.keys,
                account.as_ref().map(|value| value.account_id),
                "authentication_failed",
                timestamp,
                json!({}),
            )
            .await
            .map_err(ApiError::internal)?;
            tx.commit().await.map_err(ApiError::internal)?;
            return Err(ApiError::unauthorized());
        }
        let account = account.ok_or_else(|| ApiError::internal("missing authenticated account"))?;
        let key = key.ok_or_else(|| ApiError::internal("missing authenticating Security Key"))?;
        if id_version != state.keys.version
            || code_version != state.keys.version
            || key_version != state.keys.version
        {
            let keys = Arc::clone(&state.keys);
            let id = Zeroizing::new(request.id.clone());
            let code = Zeroizing::new(request.security_code.clone());
            let security_key = Zeroizing::new(request.security_key.clone());
            let task_admission = Arc::clone(&argon_admission);
            let upgraded = tokio::task::spawn_blocking(move || -> Result<_, String> {
                let _task_admission = task_admission;
                Ok((
                    hash_secret(&id, &keys.id_pepper)?,
                    fingerprint(&keys.id_fingerprint, &id),
                    hash_secret(&code, &keys.code_pepper)?,
                    hash_secret(&security_key, &keys.key_pepper)?,
                    fingerprint(&keys.key_fingerprint, &security_key),
                ))
            })
            .await
            .map_err(ApiError::internal)?
            .map_err(ApiError::internal)?;
            let (id_hash, id_fingerprint, code_hash, key_hash, key_fingerprint) = upgraded;
            let account_rows = sqlx::query(
                "update auth_private.auth_accounts
                 set id_hash=$1,id_fingerprint=$2,id_key_version=$3,
                     security_code_hash=$4,security_code_key_version=$3
                 where account_id=$5",
            )
            .bind(id_hash)
            .bind(id_fingerprint)
            .bind(state.keys.version)
            .bind(code_hash)
            .bind(account.account_id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .rows_affected();
            require_exactly_one(account_rows, "credential-version account upgrade")?;
            let key_rows = sqlx::query(
                "update auth_private.auth_security_keys
                 set security_key_hash=$1,security_key_fingerprint=$2,security_key_key_version=$3
                 where key_id=$4 and account_id=$5",
            )
            .bind(key_hash)
            .bind(key_fingerprint)
            .bind(state.keys.version)
            .bind(key.key_id)
            .bind(account.account_id)
            .execute(&mut *tx)
            .await
            .map_err(ApiError::internal)?
            .rows_affected();
            require_exactly_one(key_rows, "credential-version Security Key upgrade")?;
            append_audit(
                &mut tx,
                &state.keys,
                Some(account.account_id),
                "credential_key_version_upgraded",
                timestamp,
                json!({
                    "id_from": id_version,
                    "code_from": code_version,
                    "security_key_from": key_version
                }),
            )
            .await
            .map_err(ApiError::internal)?;
        }
        let reset_rows = sqlx::query(
            "update auth_private.auth_accounts
             set failed_auth_attempts=0,throttle_until=null where account_id=$1",
        )
        .bind(account.account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        require_exactly_one(reset_rows, "successful-login account reset")?;
        let token = generate_session_token();
        let token_fp = fingerprint(&state.keys.session_fingerprint, &token);
        let expires_at = timestamp + SESSION_TTL_SECONDS;
        let evicted_sessions = sqlx::query(
            "update auth_private.auth_sessions set revoked_at=now()
             where session_id in (
               select session_id from auth_private.auth_sessions
               where account_id=$1 and revoked_at is null and expires_at > now()
               order by created_at desc,session_id desc offset $2
             )",
        )
        .bind(account.account_id)
        .bind(MAX_ACTIVE_SESSIONS - 1)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        let session_rows = sqlx::query(
            "insert into auth_private.auth_sessions
               (account_id,authenticating_key_id,token_fingerprint,expires_at)
             values ($1,$2,$3,to_timestamp($4))",
        )
        .bind(account.account_id)
        .bind(key.key_id)
        .bind(&token_fp)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        require_exactly_one(session_rows, "session insertion")?;
        append_audit(
            &mut tx,
            &state.keys,
            Some(account.account_id),
            "authentication_succeeded",
            timestamp,
            json!({ "key_id": key.key_id, "evicted_sessions": evicted_sessions }),
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(Json(SessionResponse {
            session_token: token.to_string(),
            expires_at,
            account: AccountResponse {
                account_id: account.account_id,
                billing_status: account.billing_status,
                created_at: account.created_at,
            },
        }))
    }

    async fn session_account(
        state: &ApiState,
        headers: &HeaderMap,
    ) -> Result<(Uuid, Uuid, AccountResponse), ApiError> {
        let token = bearer(headers)?;
        let token_fp = fingerprint(&state.keys.session_fingerprint, token);
        let row = sqlx::query(
            "select a.account_id,s.authenticating_key_id,a.billing_status,a.created_at::text
             from auth_private.auth_sessions s
             join auth_private.auth_accounts a on a.account_id=s.account_id
             join auth_private.auth_security_keys k
               on k.key_id=s.authenticating_key_id and k.account_id=s.account_id
             where s.token_fingerprint=$1 and s.revoked_at is null and s.expires_at > now()
               and k.status='active'",
        )
        .bind(token_fp)
        .fetch_optional(&state.pool)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::unauthorized)?;
        let account_id = row.get("account_id");
        let authenticating_key_id = row.get("authenticating_key_id");
        Ok((
            account_id,
            authenticating_key_id,
            AccountResponse {
                account_id,
                billing_status: row.get("billing_status"),
                created_at: row.get("created_at"),
            },
        ))
    }

    async fn revalidate_session_in_transaction(
        tx: &mut Transaction<'_, Postgres>,
        state: &ApiState,
        headers: &HeaderMap,
        expected_account_id: Uuid,
        expected_key_id: Uuid,
    ) -> Result<(), ApiError> {
        let token = bearer(headers)?;
        let token_fingerprint = fingerprint(&state.keys.session_fingerprint, token);
        let valid = sqlx::query_scalar::<_, Uuid>(
            "select s.session_id from auth_private.auth_sessions s
             join auth_private.auth_security_keys k
               on k.key_id=s.authenticating_key_id and k.account_id=s.account_id
             where s.token_fingerprint=$1 and s.account_id=$2 and s.authenticating_key_id=$3
               and s.revoked_at is null and s.expires_at > now() and k.status='active'
             for update of s",
        )
        .bind(token_fingerprint)
        .bind(expected_account_id)
        .bind(expected_key_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(ApiError::internal)?;
        if valid.is_some() {
            Ok(())
        } else {
            Err(ApiError::unauthorized())
        }
    }

    async fn me(
        State(state): State<ApiState>,
        headers: HeaderMap,
    ) -> Result<Json<AccountResponse>, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        let (account_id, _, account) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(
            &state,
            "account_read",
            account_id,
            ACCOUNT_READ_REQUESTS_PER_MINUTE,
        )
        .await?;
        Ok(Json(account))
    }

    async fn list_security_keys(
        State(state): State<ApiState>,
        headers: HeaderMap,
    ) -> Result<Json<Vec<SecurityKeyResponse>>, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        let (account_id, current_key_id, _) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(
            &state,
            "account_read",
            account_id,
            ACCOUNT_READ_REQUESTS_PER_MINUTE,
        )
        .await?;
        let rows = sqlx::query(
            "select key_id,status,created_at::text from auth_private.auth_security_keys
             where account_id=$1 order by created_at,key_id",
        )
        .bind(account_id)
        .fetch_all(&state.pool)
        .await
        .map_err(ApiError::internal)?;
        Ok(Json(
            rows.into_iter()
                .map(|row| {
                    let key_id: Uuid = row.get("key_id");
                    SecurityKeyResponse {
                        key_id,
                        status: row.get("status"),
                        created_at: row.get("created_at"),
                        current: key_id == current_key_id,
                    }
                })
                .collect(),
        ))
    }

    async fn create_security_key_api(
        State(state): State<ApiState>,
        headers: HeaderMap,
    ) -> Result<(StatusCode, Json<CreatedSecurityKeyResponse>), ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        let (account_id, current_key_id, _) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(
            &state,
            "security_key_mutation",
            account_id,
            SECURITY_KEY_MUTATIONS_PER_MINUTE,
        )
        .await?;
        let active = sqlx::query_scalar::<_, i64>(
            "select count(*) from auth_private.auth_security_keys
             where account_id=$1 and status='active'",
        )
        .bind(account_id)
        .fetch_one(&state.pool)
        .await
        .map_err(ApiError::internal)?;
        if active >= MAX_ACTIVE_SECURITY_KEYS {
            return Err(ApiError::bad_request("active_security_key_limit_reached"));
        }
        let argon_admission = acquire_argon_admission(&state)?;
        for _ in 0..3 {
            let keys = Arc::clone(&state.keys);
            let task_admission = Arc::clone(&argon_admission);
            let generated = tokio::task::spawn_blocking(move || -> Result<_, String> {
                let _task_admission = task_admission;
                let security_key = generate_security_key();
                Ok((
                    hash_secret(&security_key, &keys.key_pepper)?,
                    fingerprint(&keys.key_fingerprint, &security_key),
                    security_key,
                ))
            })
            .await
            .map_err(ApiError::internal)?
            .map_err(ApiError::internal)?;
            let (key_hash, key_fingerprint, security_key) = generated;
            let key_id = Uuid::new_v4();
            let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
            sqlx::query(
                "select account_id from auth_private.auth_accounts where account_id=$1 for update",
            )
            .bind(account_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
            revalidate_session_in_transaction(
                &mut tx,
                &state,
                &headers,
                account_id,
                current_key_id,
            )
            .await?;
            let active = sqlx::query_scalar::<_, i64>(
                "select count(*) from auth_private.auth_security_keys
                 where account_id=$1 and status='active'",
            )
            .bind(account_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
            if active >= MAX_ACTIVE_SECURITY_KEYS {
                return Err(ApiError::bad_request("active_security_key_limit_reached"));
            }
            let inserted = sqlx::query(
                "insert into auth_private.auth_security_keys
                   (key_id,account_id,security_key_hash,security_key_fingerprint,security_key_key_version)
                 values ($1,$2,$3,$4,$5)",
            )
            .bind(key_id)
            .bind(account_id)
            .bind(key_hash)
            .bind(key_fingerprint)
            .bind(state.keys.version)
            .execute(&mut *tx)
            .await;
            if let Err(error) = inserted {
                if error
                    .as_database_error()
                    .is_some_and(|database| database.is_unique_violation())
                {
                    continue;
                }
                return Err(ApiError::internal(error));
            }
            append_audit(
                &mut tx,
                &state.keys,
                Some(account_id),
                "security_key_created",
                now(),
                json!({ "key_id": key_id }),
            )
            .await
            .map_err(ApiError::internal)?;
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok((
                StatusCode::CREATED,
                Json(CreatedSecurityKeyResponse {
                    key_id,
                    security_key: security_key.to_string(),
                }),
            ));
        }
        Err(ApiError::internal(
            "credential collision retry limit reached",
        ))
    }

    async fn ban_security_key_api(
        State(state): State<ApiState>,
        Path(key_id): Path<Uuid>,
        headers: HeaderMap,
    ) -> Result<StatusCode, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        let (account_id, current_key_id, _) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(
            &state,
            "security_key_mutation",
            account_id,
            SECURITY_KEY_MUTATIONS_PER_MINUTE,
        )
        .await?;
        if key_id == current_key_id {
            return Err(ApiError::bad_request("cannot_ban_current_security_key"));
        }
        let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
        sqlx::query(
            "select account_id from auth_private.auth_accounts where account_id=$1 for update",
        )
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        revalidate_session_in_transaction(&mut tx, &state, &headers, account_id, current_key_id)
            .await?;
        let active = sqlx::query_scalar::<_, i64>(
            "select count(*) from auth_private.auth_security_keys
             where account_id=$1 and status='active'",
        )
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        if active <= 1 {
            return Err(ApiError::bad_request("cannot_ban_last_security_key"));
        }
        let changed = sqlx::query(
            "update auth_private.auth_security_keys set status='banned',banned_at=now()
             where key_id=$1 and account_id=$2 and status='active'",
        )
        .bind(key_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        if changed != 1 {
            return Err(ApiError {
                status: StatusCode::NOT_FOUND,
                code: "security_key_not_found",
            });
        }
        sqlx::query(
            "update auth_private.auth_sessions set revoked_at=now()
             where authenticating_key_id=$1 and revoked_at is null",
        )
        .bind(key_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        append_audit(
            &mut tx,
            &state.keys,
            Some(account_id),
            "security_key_banned",
            now(),
            json!({ "key_id": key_id }),
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn change_security_code_api(
        State(state): State<ApiState>,
        headers: HeaderMap,
        Json(request): Json<ChangeCodeRequest>,
    ) -> Result<StatusCode, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        if !validate_code(&request.new_security_code) {
            return Err(ApiError::bad_request("security_code_must_be_nine_digits"));
        }
        let (account_id, current_key_id, _) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(
            &state,
            "security_code_mutation",
            account_id,
            SECURITY_CODE_MUTATIONS_PER_MINUTE,
        )
        .await?;
        let (current_code_hash, current_code_version) = sqlx::query_as::<_, (String, i64)>(
            "select security_code_hash,security_code_key_version
             from auth_private.auth_accounts where account_id=$1",
        )
        .bind(account_id)
        .fetch_one(&state.pool)
        .await
        .map_err(ApiError::internal)?;
        let argon_admission = acquire_argon_admission(&state)?;
        let keys = Arc::clone(&state.keys);
        let code = Zeroizing::new(request.new_security_code.clone());
        let hash_for_verification = current_code_hash.clone();
        let task_admission = Arc::clone(&argon_admission);
        let code_hash = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
            let _task_admission = task_admission;
            let code_keys = keys.for_version(current_code_version).unwrap_or(&keys);
            if keys.for_version(current_code_version).is_some()
                && verify_secret(&code, &code_keys.code_pepper, &hash_for_verification)
            {
                Ok(None)
            } else {
                hash_secret(&code, &keys.code_pepper).map(Some)
            }
        })
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?
        .ok_or_else(|| ApiError::bad_request("security_code_must_change"))?;
        let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
        sqlx::query(
            "select account_id from auth_private.auth_accounts where account_id=$1 for update",
        )
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        revalidate_session_in_transaction(&mut tx, &state, &headers, account_id, current_key_id)
            .await?;
        let changed = sqlx::query(
            "update auth_private.auth_accounts set security_code_hash=$1,
             security_code_key_version=$2,failed_auth_attempts=0,throttle_until=null
             where account_id=$3 and security_code_hash=$4",
        )
        .bind(code_hash)
        .bind(state.keys.version)
        .bind(account_id)
        .bind(current_code_hash)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        if changed != 1 {
            return Err(ApiError::unauthorized());
        }
        sqlx::query(
            "update auth_private.auth_sessions set revoked_at=now()
             where account_id=$1 and revoked_at is null",
        )
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        append_audit(
            &mut tx,
            &state.keys,
            Some(account_id),
            "security_code_changed",
            now(),
            json!({}),
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn logout(
        State(state): State<ApiState>,
        headers: HeaderMap,
    ) -> Result<StatusCode, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        let token = bearer(&headers)?;
        let token_fp = fingerprint(&state.keys.session_fingerprint, token);
        let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
        let account_id = sqlx::query_scalar::<_, Uuid>(
            "update auth_private.auth_sessions set revoked_at=now()
             where token_fingerprint=$1 and revoked_at is null
             returning account_id",
        )
        .bind(&token_fp)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        if let Some(account_id) = account_id {
            append_audit(
                &mut tx,
                &state.keys,
                Some(account_id),
                "session_revoked",
                now(),
                json!({ "reason": "logout" }),
            )
            .await
            .map_err(ApiError::internal)?;
        } else {
            let known = sqlx::query_scalar::<_, bool>(
                "select exists(
                   select 1 from auth_private.auth_sessions where token_fingerprint=$1
                 )",
            )
            .bind(&token_fp)
            .fetch_one(&mut *tx)
            .await
            .map_err(ApiError::internal)?;
            if !known {
                return Err(ApiError::unauthorized());
            }
        }
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn find_recovery(
        tx: &mut Transaction<'_, Postgres>,
        keys: &KeySet,
        account_id: Uuid,
        recovery_key: &str,
    ) -> Result<Option<RecoveryRecord>, sqlx::Error> {
        let fingerprints: Vec<String> = keys
            .accepted()
            .map(|candidate| fingerprint(&candidate.recovery_fingerprint, recovery_key))
            .collect();
        let row = sqlx::query(
            "select recovery_id,recovery_key_hash,recovery_key_key_version,status
             from auth_private.auth_recovery_credentials
             where account_id=$1 and recovery_key_fingerprint=any($2::text[]) for update",
        )
        .bind(account_id)
        .bind(fingerprints)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(row.map(|row| RecoveryRecord {
            recovery_id: row.get("recovery_id"),
            hash: row.get("recovery_key_hash"),
            version: row.get("recovery_key_key_version"),
            status: row.get("status"),
        }))
    }

    async fn recover(
        State(state): State<ApiState>,
        headers: HeaderMap,
        Json(request): Json<RecoveryRequestBody>,
    ) -> Result<Json<RecoveryResponse>, ApiError> {
        authorize_internal(&state, &headers)?;
        enforce_rate_limit(&state, &headers, "recovery", 5).await?;
        if !validate_code(&request.new_security_code) {
            return Err(ApiError::bad_request("security_code_must_be_nine_digits"));
        }
        let id_input = Zeroizing::new(if request.id.len() <= AUTH_ID_LENGTH {
            request.id.clone()
        } else {
            DUMMY_ID.to_string()
        });
        let recovery_input = Zeroizing::new(if request.recovery_key.len() <= RECOVERY_KEY_LENGTH {
            request.recovery_key.clone()
        } else {
            "0".repeat(RECOVERY_KEY_LENGTH)
        });
        let timestamp = now();
        let mut tx = state.pool.begin().await.map_err(ApiError::database)?;
        let account = find_account(&mut tx, &state.keys, &id_input)
            .await
            .map_err(ApiError::database)?;
        // Match login's fixed query shape so recovery cannot enumerate registered IDs.
        let lookup_account_id = account
            .as_ref()
            .map_or_else(Uuid::nil, |value| value.account_id);
        let recovery = find_recovery(&mut tx, &state.keys, lookup_account_id, &recovery_input)
            .await
            .map_err(ApiError::database)?;
        let id_hash = account.as_ref().map_or_else(
            || state.dummy.id_hash.clone(),
            |value| value.id_hash.clone(),
        );
        let recovery_hash = recovery.as_ref().map_or_else(
            || state.dummy.recovery_hash.clone(),
            |value| value.hash.clone(),
        );
        let id_version = account.as_ref().map_or(0, |value| value.id_version);
        let current_code_hash = account.as_ref().map_or_else(
            || state.dummy.code_hash.clone(),
            |value| value.code_hash.clone(),
        );
        let current_code_version = account.as_ref().map_or(0, |value| value.code_version);
        let recovery_version = recovery.as_ref().map_or(0, |value| value.version);
        let new_code_input = Zeroizing::new(request.new_security_code.clone());
        let keys = Arc::clone(&state.keys);
        let valid_shapes = (
            validate_generated_credential(&request.id, AUTH_ID_LENGTH),
            validate_generated_credential(&request.recovery_key, RECOVERY_KEY_LENGTH),
        );
        let argon_admission = acquire_argon_admission(&state)?;
        let task_admission = Arc::clone(&argon_admission);
        let verified = tokio::task::spawn_blocking(move || {
            let _task_admission = task_admission;
            let id_keys = keys.for_version(id_version).unwrap_or(&keys);
            let code_keys = keys.for_version(current_code_version).unwrap_or(&keys);
            let recovery_keys = keys.for_version(recovery_version).unwrap_or(&keys);
            (
                verify_secret(&id_input, &id_keys.id_pepper, &id_hash)
                    && keys.for_version(id_version).is_some()
                    && valid_shapes.0,
                verify_secret(
                    &recovery_input,
                    &recovery_keys.recovery_pepper,
                    &recovery_hash,
                ) && keys.for_version(recovery_version).is_some()
                    && valid_shapes.1,
                verify_secret(&new_code_input, &code_keys.code_pepper, &current_code_hash)
                    && keys.for_version(current_code_version).is_some(),
            )
        })
        .await
        .map_err(ApiError::internal)?;
        let throttled = account
            .as_ref()
            .and_then(|value| value.recovery_throttle_until)
            .is_some_and(|until| until > timestamp);
        let authorized = account.is_some()
            && recovery
                .as_ref()
                .is_some_and(|value| value.status == "active")
            && verified.0
            && verified.1
            && !throttled;
        if !authorized {
            if let Some(account) = &account
                && !throttled
            {
                let (failures, _, throttle_until) =
                    next_throttle_state(account.recovery_failures, timestamp);
                sqlx::query(
                    "update auth_private.auth_accounts
                     set recovery_failed_attempts=$1,recovery_throttle_until=to_timestamp($2)
                     where account_id=$3",
                )
                .bind(failures)
                .bind(throttle_until)
                .bind(account.account_id)
                .execute(&mut *tx)
                .await
                .map_err(ApiError::database)?;
            }
            append_audit(
                &mut tx,
                &state.keys,
                account.as_ref().map(|value| value.account_id),
                "recovery_failed",
                timestamp,
                json!({}),
            )
            .await
            .map_err(ApiError::database)?;
            tx.commit().await.map_err(ApiError::database)?;
            return Err(ApiError::unauthorized());
        }
        let account = account.ok_or_else(|| ApiError::internal("missing recovered account"))?;
        let recovery =
            recovery.ok_or_else(|| ApiError::internal("missing authorized recovery credential"))?;
        if verified.2 {
            append_audit(
                &mut tx,
                &state.keys,
                Some(account.account_id),
                "recovery_rejected_unchanged_security_code",
                timestamp,
                json!({}),
            )
            .await
            .map_err(ApiError::database)?;
            tx.commit().await.map_err(ApiError::database)?;
            return Err(ApiError::bad_request("security_code_must_change"));
        }
        let keys = Arc::clone(&state.keys);
        let new_code = Zeroizing::new(request.new_security_code.clone());
        let task_admission = Arc::clone(&argon_admission);
        let generated = tokio::task::spawn_blocking(move || -> Result<_, String> {
            let _task_admission = task_admission;
            let security_key = generate_security_key();
            let recovery_key = generate_recovery_key();
            Ok((
                hash_secret(&new_code, &keys.code_pepper)?,
                hash_secret(&security_key, &keys.key_pepper)?,
                fingerprint(&keys.key_fingerprint, &security_key),
                hash_secret(&recovery_key, &keys.recovery_pepper)?,
                fingerprint(&keys.recovery_fingerprint, &recovery_key),
                security_key,
                recovery_key,
            ))
        })
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
        let (code_hash, key_hash, key_fp, recovery_hash, recovery_fp, security_key, recovery_key) =
            generated;
        let banned_keys = sqlx::query(
            "update auth_private.auth_security_keys set status='banned',banned_at=now()
             where account_id=$1 and status='active'",
        )
        .bind(account.account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::database)?
        .rows_affected();
        require_at_least_one(banned_keys, "recovery Security Key revocation")?;
        sqlx::query(
            "update auth_private.auth_sessions set revoked_at=now()
             where account_id=$1 and revoked_at is null",
        )
        .bind(account.account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::database)?;
        let account_rows = sqlx::query(
            "update auth_private.auth_accounts set security_code_hash=$1,
             security_code_key_version=$2,failed_auth_attempts=0,throttle_until=null,
             recovery_failed_attempts=0,recovery_throttle_until=null where account_id=$3",
        )
        .bind(code_hash)
        .bind(state.keys.version)
        .bind(account.account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::database)?
        .rows_affected();
        require_exactly_one(account_rows, "recovery account update")?;
        let inserted_key_rows = sqlx::query(
            "insert into auth_private.auth_security_keys
               (account_id,security_key_hash,security_key_fingerprint,security_key_key_version)
             values ($1,$2,$3,$4)",
        )
        .bind(account.account_id)
        .bind(key_hash)
        .bind(key_fp)
        .bind(state.keys.version)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::database)?
        .rows_affected();
        require_exactly_one(inserted_key_rows, "recovery Security Key insertion")?;
        let revoked_recovery_rows = sqlx::query(
            "update auth_private.auth_recovery_credentials set status='revoked',revoked_at=now()
             where recovery_id=$1 and status='active'",
        )
        .bind(recovery.recovery_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::database)?
        .rows_affected();
        require_exactly_one(revoked_recovery_rows, "recovery credential revocation")?;
        let inserted_recovery_rows = sqlx::query(
            "insert into auth_private.auth_recovery_credentials
               (account_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version)
             values ($1,$2,$3,$4)",
        )
        .bind(account.account_id)
        .bind(recovery_hash)
        .bind(recovery_fp)
        .bind(state.keys.version)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::database)?
        .rows_affected();
        require_exactly_one(
            inserted_recovery_rows,
            "replacement recovery credential insertion",
        )?;
        append_audit(
            &mut tx,
            &state.keys,
            Some(account.account_id),
            "account_recovered",
            timestamp,
            json!({}),
        )
        .await
        .map_err(ApiError::database)?;
        tx.commit().await.map_err(ApiError::database)?;
        Ok(Json(RecoveryResponse {
            security_key: security_key.to_string(),
            recovery_key: recovery_key.to_string(),
        }))
    }

    async fn update_billing(
        State(state): State<ApiState>,
        headers: HeaderMap,
        Json(request): Json<BillingUpdate>,
    ) -> Result<StatusCode, ApiError> {
        authorize_internal(&state, &headers)?;
        if !valid_billing_status(&request.billing_status) {
            return Err(ApiError::bad_request("invalid_billing_status"));
        }
        if !valid_stripe_identifier(&request.stripe_event_id, "evt_")
            || request.stripe_event_created_at <= 0
            || !valid_stripe_identifier(&request.stripe_customer_id, "cus_")
            || !valid_stripe_identifier(&request.stripe_subscription_id, "sub_")
        {
            return Err(ApiError::bad_request("invalid_billing_event"));
        }
        let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
        let account = sqlx::query(
            "select stripe_customer_id,stripe_subscription_id,checkout_generation
             from auth_private.auth_accounts where account_id=$1 for update",
        )
        .bind(request.account_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .ok_or(ApiError {
            status: StatusCode::NOT_FOUND,
            code: "account_not_found",
        })?;
        let accepted = sqlx::query(
            "insert into auth_private.auth_billing_events
               (stripe_event_id,account_id,stripe_created_at,stripe_subscription_id,
                checkout_generation) values ($1,$2,$3,$4,$5)
             on conflict (stripe_event_id) do nothing",
        )
        .bind(&request.stripe_event_id)
        .bind(request.account_id)
        .bind(request.stripe_event_created_at)
        .bind(&request.stripe_subscription_id)
        .bind(request.checkout_generation)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        if accepted == 0 {
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(StatusCode::NO_CONTENT);
        }
        let current_customer: Option<String> = account.get("stripe_customer_id");
        let current_subscription: Option<String> = account.get("stripe_subscription_id");
        let current_generation: Option<Uuid> = account.get("checkout_generation");
        if !billing_event_matches_account_state(
            current_subscription.as_deref(),
            current_generation,
            &request.stripe_subscription_id,
            request.checkout_generation,
        ) {
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(StatusCode::NO_CONTENT);
        }
        if current_customer
            .as_deref()
            .is_some_and(|value| value != request.stripe_customer_id)
        {
            return Err(ApiError {
                status: StatusCode::CONFLICT,
                code: "stripe_customer_ownership_conflict",
            });
        }
        let terminal = billing_status_is_terminal(&request.billing_status);
        let retained_subscription = (!terminal).then_some(request.stripe_subscription_id.as_str());
        let changed = sqlx::query(
            "update auth_private.auth_accounts
             set billing_status=$1,stripe_customer_id=$2,stripe_subscription_id=$3,
                 stripe_event_created_at=$4,stripe_event_id=$5,checkout_generation=null,
                 checkout_lease_expires_at=null,stripe_checkout_session_id=null
             where account_id=$6",
        )
        .bind(&request.billing_status)
        .bind(&request.stripe_customer_id)
        .bind(retained_subscription)
        .bind(request.stripe_event_created_at)
        .bind(&request.stripe_event_id)
        .bind(request.account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        require_exactly_one(changed, "billing state update")?;
        append_audit(
            &mut tx,
            &state.keys,
            Some(request.account_id),
            "billing_status_updated",
            now(),
            json!({
                "status": request.billing_status,
                "stripe_event_id": request.stripe_event_id,
                "stripe_subscription_id": request.stripe_subscription_id,
                "terminal": terminal
            }),
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn verify_internal_request(
        State(state): State<ApiState>,
        mut request: Request<Body>,
        next: Next,
    ) -> Response {
        remove_untrusted_service_headers(request.headers_mut());
        let Some(request_kind) = internal_request_kind(request.method(), request.uri()) else {
            return ApiError::unauthorized().into_response();
        };
        if request_kind == InternalRequestKind::Health {
            return next.run(request).await;
        }
        if !has_canonical_json_content_type(request.headers()) {
            return ApiError::unauthorized().into_response();
        }
        let timestamp_text = match unique_header_value(request.headers(), "x-auth-timestamp") {
            Ok(Some(value)) => value.to_string(),
            _ => return ApiError::unauthorized().into_response(),
        };
        let timestamp = match timestamp_text.parse::<i64>() {
            Ok(value)
                if value.to_string() == timestamp_text
                    && value.abs_diff(now()) <= INTERNAL_REQUEST_MAX_SKEW_SECONDS as u64 =>
            {
                value
            }
            _ => return ApiError::unauthorized().into_response(),
        };
        let nonce = match unique_header_value(request.headers(), "x-auth-nonce") {
            Ok(Some(value)) if valid_internal_nonce(value) => value.to_string(),
            _ => return ApiError::unauthorized().into_response(),
        };
        let claimed_body_digest =
            match unique_header_value(request.headers(), "x-auth-content-sha256") {
                Ok(Some(value)) if valid_lower_hex(value, 32) => value.to_string(),
                _ => return ApiError::unauthorized().into_response(),
            };
        let signature = match unique_header_value(request.headers(), "x-auth-signature") {
            Ok(Some(value)) if valid_lower_hex(value, 32) => hex::decode(value).ok(),
            _ => None,
        };
        let signature = match signature {
            Some(value) => Zeroizing::new(value),
            None => return ApiError::unauthorized().into_response(),
        };
        let authorization = match unique_header_value(request.headers(), "authorization") {
            Ok(value) => value.unwrap_or_default(),
            Err(()) => return ApiError::unauthorized().into_response(),
        };
        let client_address = match unique_header_value(request.headers(), "x-auth-client-ip") {
            Ok(value) => value.unwrap_or_default().to_string(),
            Err(()) => return ApiError::unauthorized().into_response(),
        };
        let authorization_digest = hex::encode(Sha256::digest(authorization.as_bytes()));
        let client_address_digest = hex::encode(Sha256::digest(client_address.as_bytes()));
        let method = request.method().as_str().to_string();
        let path = request
            .uri()
            .path_and_query()
            .map_or_else(|| request.uri().path(), |value| value.as_str())
            .to_string();
        let (parts, body) = request.into_parts();
        let body = match to_bytes(body, MAX_JSON_BYTES).await {
            Ok(value) => value,
            Err(_) => {
                return ApiError {
                    status: StatusCode::PAYLOAD_TOO_LARGE,
                    code: "request_too_large",
                }
                .into_response();
            }
        };
        let body_shape_is_valid = match request_kind {
            InternalRequestKind::Health => false,
            InternalRequestKind::EmptyBody => body.is_empty(),
            InternalRequestKind::JsonBody => !body.is_empty(),
        };
        if !body_shape_is_valid {
            return ApiError::unauthorized().into_response();
        }
        let computed_body_digest = hex::encode(Sha256::digest(&body));
        if !bool::from(
            computed_body_digest
                .as_bytes()
                .ct_eq(claimed_body_digest.as_bytes()),
        ) {
            return ApiError::unauthorized().into_response();
        }
        let canonical = Zeroizing::new(format!(
            "AUTH-INTERNAL/v2\n{timestamp}\n{nonce}\n{method}\n{path}\n{computed_body_digest}\n{authorization_digest}\n{client_address_digest}"
        ));
        let authorized = valid_internal_signature(
            &state.internal_signing_keys,
            canonical.as_bytes(),
            &signature,
        );
        if !authorized {
            return ApiError::unauthorized().into_response();
        }
        if !audit_security_is_healthy(&state) {
            return ApiError::audit_unavailable().into_response();
        }
        let source_identity = if client_address.is_empty() {
            None
        } else {
            match client_address.parse::<IpAddr>() {
                Ok(address) => Some(rate_limit_network_identity(address)),
                Err(_) => return ApiError::unauthorized().into_response(),
            }
        };
        let mut tx = match state.pool.begin().await {
            Ok(tx) => tx,
            Err(error) => return ApiError::internal(error).into_response(),
        };
        if let Some(source_identity) = source_identity {
            let source_fingerprint =
                fingerprint(&state.keys.rate_limit_fingerprint, &source_identity);
            let attempts = match sqlx::query_scalar::<_, i32>(RATE_LIMIT_UPSERT_SQL)
                .bind("signed_source")
                .bind(source_fingerprint)
                .bind(CUSTOMER_API_SOURCE_REQUESTS_PER_MINUTE.saturating_add(1))
                .fetch_one(&mut *tx)
                .await
            {
                Ok(attempts) => attempts,
                Err(error) => return ApiError::internal(error).into_response(),
            };
            if attempts > CUSTOMER_API_SOURCE_REQUESTS_PER_MINUTE {
                if let Err(error) = tx.commit().await {
                    return ApiError::internal(error).into_response();
                }
                return ApiError::too_many_requests().into_response();
            }
        }
        let nonce_fingerprint = hex::encode(Sha256::digest(nonce.as_bytes()));
        let inserted = match sqlx::query(
            "insert into auth_private.auth_internal_request_nonces(nonce_fingerprint,expires_at)
             values ($1,now()+interval '2 minutes')",
        )
        .bind(nonce_fingerprint)
        .execute(&mut *tx)
        .await
        {
            Ok(result) => result.rows_affected(),
            Err(error)
                if error
                    .as_database_error()
                    .is_some_and(|database| database.is_unique_violation()) =>
            {
                return ApiError::unauthorized().into_response();
            }
            Err(error) => return ApiError::internal(error).into_response(),
        };
        if inserted != 1 {
            return ApiError::unauthorized().into_response();
        }
        if let Err(error) = tx.commit().await {
            return ApiError::internal(error).into_response();
        }
        request = Request::from_parts(parts, Body::from(body));
        scrub_verified_service_headers(request.headers_mut());
        request.headers_mut().insert(
            "x-auth-internal-authenticated",
            HeaderValue::from_static(INTERNAL_AUTH_MARKER),
        );
        next.run(request).await
    }

    fn authorize_internal(state: &ApiState, headers: &HeaderMap) -> Result<(), ApiError> {
        let authorized = headers
            .get("x-auth-internal-authenticated")
            .is_some_and(|value| value == INTERNAL_AUTH_MARKER);
        if !authorized {
            Err(ApiError::unauthorized())
        } else if audit_security_is_healthy(state) {
            Ok(())
        } else {
            Err(ApiError::audit_unavailable())
        }
    }

    async fn reserve_billing_checkout(
        State(state): State<ApiState>,
        headers: HeaderMap,
    ) -> Result<Json<BillingCheckoutResponse>, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        let (account_id, key_id, _) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(&state, "billing_checkout", account_id, 10).await?;
        let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
        revalidate_session_in_transaction(&mut tx, &state, &headers, account_id, key_id).await?;
        let row = sqlx::query(
            "select stripe_customer_id,stripe_subscription_id,checkout_generation,
                    stripe_checkout_session_id,
                    extract(epoch from checkout_lease_expires_at)::bigint as checkout_lease_expires_at
             from auth_private.auth_accounts where account_id=$1 for update",
        )
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(ApiError::internal)?;
        let customer: Option<String> = row.get("stripe_customer_id");
        let subscription: Option<String> = row.get("stripe_subscription_id");
        if subscription.is_some() {
            if customer.is_none() {
                return Err(ApiError::internal(
                    "subscription exists without its Stripe Customer",
                ));
            }
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(Json(BillingCheckoutResponse {
                account_id,
                action: "portal",
                stripe_customer_id: customer,
                checkout_generation: None,
                stripe_checkout_session_id: None,
            }));
        }
        let generation: Option<Uuid> = row.get("checkout_generation");
        let session_id: Option<String> = row.get("stripe_checkout_session_id");
        let lease_expires_at: Option<i64> = row.get("checkout_lease_expires_at");
        if generation.is_some() && lease_expires_at.is_some_and(|value| value > now()) {
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(Json(BillingCheckoutResponse {
                account_id,
                action: if session_id.is_some() {
                    "checkout"
                } else {
                    "pending"
                },
                stripe_customer_id: customer,
                checkout_generation: generation,
                stripe_checkout_session_id: session_id,
            }));
        }
        let generation = Uuid::new_v4();
        let changed = sqlx::query(
            "update auth_private.auth_accounts
             set checkout_generation=$1,checkout_lease_expires_at=now()+interval '35 minutes',
                 stripe_checkout_session_id=null
             where account_id=$2",
        )
        .bind(generation)
        .bind(account_id)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        require_exactly_one(changed, "billing checkout reservation")?;
        append_audit(
            &mut tx,
            &state.keys,
            Some(account_id),
            "billing_checkout_reserved",
            now(),
            json!({ "checkout_generation": generation }),
        )
        .await
        .map_err(ApiError::internal)?;
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(Json(BillingCheckoutResponse {
            account_id,
            action: "create",
            stripe_customer_id: customer,
            checkout_generation: Some(generation),
            stripe_checkout_session_id: None,
        }))
    }

    async fn finalize_billing_checkout(
        State(state): State<ApiState>,
        headers: HeaderMap,
        Json(request): Json<BillingCheckoutFinalize>,
    ) -> Result<StatusCode, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        if !valid_stripe_checkout_session_id(&request.stripe_checkout_session_id) {
            return Err(ApiError::bad_request("invalid_checkout_session"));
        }
        let (account_id, key_id, _) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(&state, "billing_checkout_finalize", account_id, 10).await?;
        let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
        revalidate_session_in_transaction(&mut tx, &state, &headers, account_id, key_id).await?;
        let changed = sqlx::query(
            "update auth_private.auth_accounts set stripe_checkout_session_id=$1
             where account_id=$2 and stripe_subscription_id is null
               and checkout_generation=$3 and checkout_lease_expires_at > now()
               and (stripe_checkout_session_id is null or stripe_checkout_session_id=$1)",
        )
        .bind(&request.stripe_checkout_session_id)
        .bind(account_id)
        .bind(request.checkout_generation)
        .execute(&mut *tx)
        .await
        .map_err(ApiError::internal)?
        .rows_affected();
        if changed != 1 {
            return Err(ApiError {
                status: StatusCode::CONFLICT,
                code: "checkout_reservation_expired",
            });
        }
        tx.commit().await.map_err(ApiError::internal)?;
        Ok(StatusCode::NO_CONTENT)
    }

    async fn billing_portal(
        State(state): State<ApiState>,
        headers: HeaderMap,
    ) -> Result<Json<BillingPortalResponse>, ApiError> {
        authorize_internal(&state, &headers)?;
        require_customer_api_source(&headers)?;
        let (account_id, _, _) = session_account(&state, &headers).await?;
        enforce_account_rate_limit(&state, "billing_portal", account_id, 10).await?;
        let customer = sqlx::query_scalar::<_, Option<String>>(
            "select stripe_customer_id from auth_private.auth_accounts
             where account_id=$1 and stripe_subscription_id is not null",
        )
        .bind(account_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(ApiError::internal)?
        .flatten()
        .ok_or(ApiError {
            status: StatusCode::CONFLICT,
            code: "billing_profile_unavailable",
        })?;
        Ok(Json(BillingPortalResponse {
            stripe_customer_id: customer,
        }))
    }

    pub async fn serve() -> AppResult<()> {
        tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .with_span_list(false)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "auth=info,tower_http=info".into()),
            )
            .with_target(false)
            .init();
        if now() < MINIMUM_TRUSTED_UNIX_TIMESTAMP {
            return Err(io::Error::other(
                "system clock predates 2024-01-01; refusing time-based authentication",
            )
            .into());
        }
        let keys = Arc::new(load_keys()?);
        let dummy = Arc::new(create_dummy_hashes(&keys).map_err(io::Error::other)?);
        tracing::info!("cryptographic configuration loaded; validating database configuration");
        let connect_options = database_options().map_err(|error| {
            tracing::error!("database configuration validation failed");
            io::Error::other(error.code)
        })?;
        tracing::info!("database configuration validated; establishing connection");
        let pool = PgPoolOptions::new()
            .min_connections(1)
            .max_connections(20)
            .acquire_timeout(std::time::Duration::from_secs(10))
            .idle_timeout(std::time::Duration::from_secs(300))
            .max_lifetime(std::time::Duration::from_secs(1_800))
            .connect_with(connect_options)
            .await
            .map_err(|error| {
                let database_error_code = error
                    .as_database_error()
                    .and_then(|database_error| database_error.code())
                    .map(|code| code.into_owned())
                    .unwrap_or_else(|| "not_available".to_string());
                tracing::error!(%database_error_code, "database connection failed");
                io::Error::other("database connection failed")
            })?;
        tracing::info!("database connection established; verifying runtime security policy");
        verify_runtime_database_role(&pool)
            .await
            .map_err(|error| io::Error::other(error.code))?;
        let schema_version = sqlx::query_scalar::<_, i32>(
            "select version from auth_private.auth_schema_metadata where singleton=true",
        )
        .fetch_one(&pool)
        .await
        .map_err(|error| io::Error::other(format!("Supabase schema is not ready: {error}")))?;
        if schema_version != POSTGRES_SCHEMA_VERSION {
            return Err(io::Error::other(format!(
                "Supabase schema version {schema_version} does not match required version {POSTGRES_SCHEMA_VERSION}"
            ))
            .into());
        }
        let audit_checkpoint = verify_audit_chain(&pool, &keys)
            .await?
            .ok_or_else(|| io::Error::other("Supabase audit chain verification failed"))?;
        let internal_secret =
            Zeroizing::new(env::var("AUTH_INTERNAL_API_SECRET").map_err(|_| {
                io::Error::other("AUTH_INTERNAL_API_SECRET is required in server mode")
            })?);
        validate_internal_service_secret(&internal_secret, "AUTH_INTERNAL_API_SECRET")?;
        let mut internal_signing_keys = vec![internal_service_signing_key(&internal_secret)];
        if let Ok(previous) = env::var("AUTH_PREVIOUS_INTERNAL_API_SECRET") {
            let previous = Zeroizing::new(previous);
            validate_internal_service_secret(&previous, "AUTH_PREVIOUS_INTERNAL_API_SECRET")?;
            if bool::from(previous.as_bytes().ct_eq(internal_secret.as_bytes())) {
                return Err(io::Error::other(
                    "current and previous internal API secrets must differ",
                )
                .into());
            }
            internal_signing_keys.push(internal_service_signing_key(&previous));
        }
        // Retain only fixed-length verifiers in application state; erase loaded plaintext copies.
        drop(internal_secret);
        let argon_concurrency = match env::var("AUTH_ARGON2_CONCURRENCY") {
            Ok(value) => value
                .parse::<usize>()
                .ok()
                .filter(|value| (1..=8).contains(value))
                .ok_or_else(|| {
                    io::Error::other("AUTH_ARGON2_CONCURRENCY must be an integer from 1 through 8")
                })?,
            Err(env::VarError::NotPresent) => 2,
            Err(error) => return Err(error.into()),
        };
        let state = ApiState {
            pool,
            keys,
            dummy,
            argon_slots: Arc::new(Semaphore::new(argon_concurrency)),
            internal_signing_keys: Arc::new(Zeroizing::new(internal_signing_keys)),
            audit_healthy: Arc::new(AtomicBool::new(true)),
            audit_monitor_heartbeat: Arc::new(AtomicI64::new(now())),
        };
        tokio::spawn(database_maintenance(
            state.pool.clone(),
            Arc::clone(&state.keys),
            audit_checkpoint,
            Arc::clone(&state.audit_healthy),
            Arc::clone(&state.audit_monitor_heartbeat),
        ));
        let allowed_origin = match env::var("AUTH_ALLOWED_ORIGIN") {
            Ok(value) => value,
            Err(env::VarError::NotPresent) if cfg!(debug_assertions) => {
                "http://localhost:3000".to_string()
            }
            Err(env::VarError::NotPresent) => {
                return Err(
                    io::Error::other("AUTH_ALLOWED_ORIGIN is required in release builds").into(),
                );
            }
            Err(error) => return Err(error.into()),
        };
        if !valid_allowed_origin(&allowed_origin, !cfg!(debug_assertions)) {
            return Err(io::Error::other(
                "AUTH_ALLOWED_ORIGIN must be a bare HTTPS origin in release builds",
            )
            .into());
        }
        let allowed_origin = allowed_origin.parse::<HeaderValue>()?;
        let cors = CorsLayer::new()
            .allow_origin(AllowOrigin::exact(allowed_origin))
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
        let app = Router::new()
            .route("/healthz", get(health))
            .route("/v1/accounts", post(register))
            .route("/v1/sessions", post(login))
            .route("/v1/sessions/current", delete(logout))
            .route("/v1/account", get(me))
            .route(
                "/v1/security-keys",
                get(list_security_keys).post(create_security_key_api),
            )
            .route("/v1/security-keys/{key_id}", delete(ban_security_key_api))
            .route("/v1/security-code", put(change_security_code_api))
            .route("/v1/recovery", post(recover))
            .route(
                "/v1/billing/checkout",
                post(reserve_billing_checkout).put(finalize_billing_checkout),
            )
            .route("/v1/billing/portal", get(billing_portal))
            .route("/v1/internal/billing", put(update_billing))
            .layer(DefaultBodyLimit::max(MAX_JSON_BYTES))
            .layer(SetResponseHeaderLayer::overriding(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::PRAGMA,
                HeaderValue::from_static("no-cache"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ))
            .layer(cors)
            .layer(PropagateRequestIdLayer::x_request_id())
            .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
            .layer(TraceLayer::new_for_http())
            .layer(middleware::from_fn_with_state(
                state.clone(),
                verify_internal_request,
            ))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                std::time::Duration::from_secs(REQUEST_TIMEOUT_SECONDS),
            ))
            .with_state(state);
        let address: SocketAddr = env::var("AUTH_BIND_ADDRESS")
            .unwrap_or_else(|_| "0.0.0.0:8080".to_string())
            .parse()?;
        let listener = tokio::net::TcpListener::bind(address).await?;
        tracing::info!(%address, "AUTH security core listening");
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn registration_accepts_only_the_security_code() {
            assert!(
                serde_json::from_str::<RegisterRequest>(r#"{"security_code":"123456789"}"#).is_ok()
            );
            for alternate in ["email", "password", "username", "phone", "recovery_key"] {
                let body =
                    format!(r#"{{"security_code":"123456789","{alternate}":"not-allowed"}}"#);
                assert!(serde_json::from_str::<RegisterRequest>(&body).is_err());
            }
        }

        #[test]
        fn login_requires_exactly_the_three_login_credentials() {
            let valid = r#"{"id":"id","security_code":"123456789","security_key":"key"}"#;
            assert!(serde_json::from_str::<LoginRequest>(valid).is_ok());
            let with_recovery = r#"{"id":"id","security_code":"123456789","security_key":"key","recovery_key":"recovery"}"#;
            assert!(serde_json::from_str::<LoginRequest>(with_recovery).is_err());
            let without_key = r#"{"id":"id","security_code":"123456789"}"#;
            assert!(serde_json::from_str::<LoginRequest>(without_key).is_err());
        }

        #[test]
        fn recovery_has_no_alternate_authentication_fields() {
            let valid = r#"{"id":"id","recovery_key":"recovery","new_security_code":"123456789"}"#;
            assert!(serde_json::from_str::<RecoveryRequestBody>(valid).is_ok());
            for alternate in [
                "password",
                "email",
                "officer_token",
                "admin_key",
                "identity_verification",
            ] {
                let body = format!(
                    r#"{{"id":"id","recovery_key":"recovery","new_security_code":"123456789","{alternate}":"not-allowed"}}"#
                );
                assert!(serde_json::from_str::<RecoveryRequestBody>(&body).is_err());
            }
        }

        #[tokio::test]
        async fn verified_internal_request_marker_is_mandatory_and_audit_gated() {
            let current = "current-service-secret-0000000001";
            let previous = "previous-service-secret-00000001";
            let keys = Arc::new(KeySet::derive(&[5; 32], 1).unwrap());
            let dummy = Arc::new(create_dummy_hashes(&keys).unwrap());
            let state = ApiState {
                pool: PgPoolOptions::new()
                    .connect_lazy("postgres://unused:unused@localhost/unused")
                    .unwrap(),
                keys,
                dummy,
                argon_slots: Arc::new(Semaphore::new(1)),
                internal_signing_keys: Arc::new(Zeroizing::new(vec![
                    internal_service_signing_key(current),
                    internal_service_signing_key(previous),
                ])),
                audit_healthy: Arc::new(AtomicBool::new(true)),
                audit_monitor_heartbeat: Arc::new(AtomicI64::new(now())),
            };
            let mut headers = HeaderMap::new();
            assert!(authorize_internal(&state, &headers).is_err());
            headers.insert(
                "x-auth-internal-authenticated",
                HeaderValue::from_static("attacker-supplied"),
            );
            assert!(authorize_internal(&state, &headers).is_err());
            headers.insert(
                "x-auth-internal-authenticated",
                HeaderValue::from_static(INTERNAL_AUTH_MARKER),
            );
            assert!(authorize_internal(&state, &headers).is_ok());
            state.audit_healthy.store(false, Ordering::Release);
            let error = authorize_internal(&state, &headers).unwrap_err();
            assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error.code, "audit_integrity_unhealthy");
            state.audit_healthy.store(true, Ordering::Release);
            state.audit_monitor_heartbeat.store(
                now() - AUDIT_MONITOR_MAX_STALENESS_SECONDS - 1,
                Ordering::Release,
            );
            let error = authorize_internal(&state, &headers).unwrap_err();
            assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
            headers.insert(
                "x-auth-internal-authenticated",
                HeaderValue::from_static("attacker-supplied"),
            );
            let error = authorize_internal(&state, &headers).unwrap_err();
            assert_eq!(error.status, StatusCode::UNAUTHORIZED);
        }

        #[test]
        fn audit_monitor_heartbeat_fails_closed_when_stale_or_from_the_future() {
            assert!(audit_monitor_is_fresh(1_000, 1_000));
            assert!(audit_monitor_is_fresh(
                1_000,
                1_000 + AUDIT_MONITOR_MAX_STALENESS_SECONDS
            ));
            assert!(!audit_monitor_is_fresh(
                1_000,
                1_001 + AUDIT_MONITOR_MAX_STALENESS_SECONDS
            ));
            assert!(!audit_monitor_is_fresh(1_001, 1_000));
        }

        #[test]
        fn cryptographic_audit_failure_is_permanently_latched_for_the_process() {
            let mut integrity_latched = false;
            assert!(audit_health_after_check(
                &mut integrity_latched,
                AuditCheckOutcome::Verified
            ));
            assert!(!audit_health_after_check(
                &mut integrity_latched,
                AuditCheckOutcome::Unavailable
            ));
            assert!(audit_health_after_check(
                &mut integrity_latched,
                AuditCheckOutcome::Verified
            ));
            assert!(!audit_health_after_check(
                &mut integrity_latched,
                AuditCheckOutcome::IntegrityViolation
            ));
            assert!(integrity_latched);
            assert!(!audit_health_after_check(
                &mut integrity_latched,
                AuditCheckOutcome::Verified
            ));
            assert!(!audit_health_after_check(
                &mut integrity_latched,
                AuditCheckOutcome::Unavailable
            ));
        }

        #[test]
        fn blocking_argon_task_retains_owned_admission_after_handler_drop() {
            let semaphore = Arc::new(Semaphore::new(1));
            let handler_admission = Arc::new(
                Arc::clone(&semaphore)
                    .try_acquire_owned()
                    .expect("first admission is available"),
            );
            let blocking_task_admission = Arc::clone(&handler_admission);
            drop(handler_admission);
            assert!(Arc::clone(&semaphore).try_acquire_owned().is_err());
            drop(blocking_task_admission);
            assert!(Arc::clone(&semaphore).try_acquire_owned().is_ok());
        }

        #[test]
        fn internal_service_secret_configuration_rejects_weak_or_unusable_values() {
            assert!(validate_internal_service_secret(&"a".repeat(32), "test").is_err());
            assert!(validate_internal_service_secret(&"ab".repeat(15), "test").is_err());
            assert!(validate_internal_service_secret(&"ab".repeat(22), "test").is_err());
            assert!(
                validate_internal_service_secret(&format!("{} ", "ab".repeat(16)), "test").is_err()
            );
            assert!(
                validate_internal_service_secret(&format!("{}é", "ab".repeat(16)), "test").is_err()
            );
            assert!(validate_internal_service_secret(&"ab".repeat(129), "test").is_err());
            assert!(
                validate_internal_service_secret(
                    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg",
                    "test"
                )
                .is_ok()
            );
            assert_eq!(
                internal_service_signing_key("signed-service-secret-0000000001"),
                internal_service_signing_key("signed-service-secret-0000000001")
            );
            assert_ne!(
                internal_service_signing_key("signed-service-secret-0000000001"),
                internal_service_signing_key("signed-service-secret-0000000002")
            );
        }

        #[test]
        fn allowed_origin_rejects_credentials_paths_queries_and_insecure_release_values() {
            assert!(valid_allowed_origin("https://app.example.com", true));
            assert!(valid_allowed_origin("http://localhost:3000", false));
            assert!(!valid_allowed_origin("http://app.example.com", true));
            assert!(!valid_allowed_origin("https://user@app.example.com", true));
            assert!(!valid_allowed_origin(
                "https://app.example.com/access",
                true
            ));
            assert!(!valid_allowed_origin(
                "https://app.example.com?mode=test",
                true
            ));
            assert!(!valid_allowed_origin("ftp://app.example.com", false));
            assert!(!valid_allowed_origin(&"a".repeat(513), false));
        }

        #[test]
        fn internal_request_matrix_is_exact_canonical_and_query_free() {
            let valid: Uri = "/v1/security-keys/00000000-0000-4000-8000-000000000000"
                .parse()
                .expect("valid URI");
            assert_eq!(
                internal_request_kind(&Method::DELETE, &valid),
                Some(InternalRequestKind::EmptyBody)
            );
            let health: Uri = "/healthz".parse().expect("valid URI");
            assert_eq!(
                internal_request_kind(&Method::GET, &health),
                Some(InternalRequestKind::Health)
            );
            assert_eq!(internal_request_kind(&Method::HEAD, &health), None);

            for (method, target, expected) in [
                (Method::POST, "/v1/accounts", InternalRequestKind::JsonBody),
                (Method::POST, "/v1/sessions", InternalRequestKind::JsonBody),
                (Method::GET, "/v1/account", InternalRequestKind::EmptyBody),
                (
                    Method::PUT,
                    "/v1/security-code",
                    InternalRequestKind::JsonBody,
                ),
                (
                    Method::POST,
                    "/v1/security-keys",
                    InternalRequestKind::EmptyBody,
                ),
                (
                    Method::PUT,
                    "/v1/internal/billing",
                    InternalRequestKind::JsonBody,
                ),
            ] {
                let uri: Uri = target.parse().expect("valid URI syntax");
                assert_eq!(internal_request_kind(&method, &uri), Some(expected));
            }

            for target in [
                "/healthz?probe=1",
                "/v1/account?expanded=true",
                "/v1/account/",
                "/v1//account",
                "/v1/%61ccount",
                "https://core.example/v1/account",
            ] {
                let uri: Uri = target.parse().expect("valid URI syntax");
                assert!(
                    internal_request_kind(&Method::GET, &uri).is_none(),
                    "target should be rejected: {target}"
                );
            }
            let unsupported: Uri = "/v1/account".parse().expect("valid URI");
            assert_eq!(internal_request_kind(&Method::PATCH, &unsupported), None);
            let unknown: Uri = "/v1/not-implemented".parse().expect("valid URI");
            assert_eq!(internal_request_kind(&Method::GET, &unknown), None);
            let uppercase_key: Uri = "/v1/security-keys/00000000-0000-4000-8000-00000000000A"
                .parse()
                .expect("valid URI");
            assert_eq!(internal_request_kind(&Method::DELETE, &uppercase_key), None);
        }

        #[test]
        fn service_boundary_headers_are_replaced_and_scrubbed() {
            let mut headers = HeaderMap::new();
            for (name, value) in [
                ("x-auth-internal-authenticated", "attacker"),
                ("x-request-id", "attacker-controlled"),
                ("x-auth-timestamp", "1"),
                ("x-auth-nonce", "nonce"),
                ("x-auth-content-sha256", "digest"),
                ("x-auth-signature", "signature"),
                ("authorization", "Bearer retained"),
                ("x-auth-client-ip", "192.0.2.1"),
            ] {
                headers.insert(
                    axum::http::HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                );
            }
            remove_untrusted_service_headers(&mut headers);
            assert!(!headers.contains_key("x-auth-internal-authenticated"));
            assert!(!headers.contains_key("x-request-id"));
            scrub_verified_service_headers(&mut headers);
            for name in [
                "x-auth-timestamp",
                "x-auth-nonce",
                "x-auth-content-sha256",
                "x-auth-signature",
            ] {
                assert!(!headers.contains_key(name));
            }
            assert!(headers.contains_key("authorization"));
            assert!(headers.contains_key("x-auth-client-ip"));
        }

        #[test]
        fn signed_service_requests_require_one_canonical_json_content_type() {
            let mut headers = HeaderMap::new();
            assert!(!has_canonical_json_content_type(&headers));
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            assert!(has_canonical_json_content_type(&headers));
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json; charset=utf-8"),
            );
            assert!(!has_canonical_json_content_type(&headers));
            headers.append(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            assert!(!has_canonical_json_content_type(&headers));
        }

        #[test]
        fn billing_state_machine_rejects_cross_subscription_and_stale_checkout_events() {
            let current_generation = Uuid::new_v4();
            let stale_generation = Uuid::new_v4();
            assert!(billing_event_matches_account_state(
                None,
                Some(current_generation),
                "sub_new",
                Some(current_generation),
            ));
            assert!(!billing_event_matches_account_state(
                None,
                Some(current_generation),
                "sub_stale",
                Some(stale_generation),
            ));
            assert!(billing_event_matches_account_state(
                Some("sub_current"),
                None,
                "sub_current",
                Some(stale_generation),
            ));
            assert!(!billing_event_matches_account_state(
                Some("sub_current"),
                None,
                "sub_other",
                None,
            ));
            assert!(!billing_event_matches_account_state(
                None,
                None,
                "sub_legacy",
                None,
            ));
            assert!(billing_status_is_terminal("canceled"));
            assert!(billing_status_is_terminal("incomplete_expired"));
            assert!(!billing_status_is_terminal("unpaid"));
            assert!(valid_billing_status("incomplete"));
            assert!(!valid_billing_status("free"));
            assert!(valid_stripe_identifier("evt_test_123", "evt_"));
            assert!(!valid_stripe_identifier("evt_test-123", "evt_"));
            assert!(valid_stripe_checkout_session_id("cs_test_valid_123"));
            assert!(!valid_stripe_checkout_session_id("cs_valid_123"));
        }

        #[test]
        fn internal_request_signatures_bind_every_security_relevant_component() {
            let current = internal_service_signing_key("signed-service-secret-0000000001");
            let previous = internal_service_signing_key("signed-service-secret-0000000002");
            assert_eq!(
                hex::encode(previous),
                "0a7a99713d014cbdcbb1e05ab302fc496af7e48227b2c3b112e4bdc9b54a20f1"
            );
            let body_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            let authorization_digest =
                "aff42948399b6d4baea35813ec9b41a7d17ac3c088dda2c6299c9f3467f3628d";
            let client_address_digest =
                "17af1cf3d1b5332c53349fc789abdc853bbeea7ed33eff727ff794ab741ccac9";
            let canonical = format!(
                "AUTH-INTERNAL/v2\n1800000000\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nPOST\n/v1/sessions\n{body_digest}\n{authorization_digest}\n{client_address_digest}"
            );
            let mut signer = HmacSha256::new_from_slice(&previous).unwrap();
            signer.update(canonical.as_bytes());
            let signature = signer.finalize().into_bytes();
            assert_eq!(
                hex::encode(signature),
                "e072ecc5d776de0ed7d1ce4494c2d4a4e0474c9dcd6cdcc921dd5967759694c1"
            );
            assert!(valid_internal_signature(
                &[current, previous],
                canonical.as_bytes(),
                &signature
            ));
            for changed in [
                canonical.replacen("1800000000", "1800000001", 1),
                canonical.replacen(
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    1,
                ),
                canonical.replacen("\nPOST\n", "\nPUT\n", 1),
                canonical.replacen("/v1/sessions", "/v1/recovery", 1),
                canonical.replacen(body_digest, &format!("1{}", &body_digest[1..]), 1),
                canonical.replacen(
                    authorization_digest,
                    &format!("b{}", &authorization_digest[1..]),
                    1,
                ),
                canonical.replacen(
                    client_address_digest,
                    &format!("2{}", &client_address_digest[1..]),
                    1,
                ),
            ] {
                assert!(!valid_internal_signature(
                    &[current, previous],
                    changed.as_bytes(),
                    &signature
                ));
            }
            assert!(valid_internal_nonce(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            ));
            assert!(!valid_internal_nonce(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+"
            ));
            let mut headers = HeaderMap::new();
            headers.append("x-auth-timestamp", HeaderValue::from_static("1800000000"));
            assert_eq!(
                unique_header_value(&headers, "x-auth-timestamp"),
                Ok(Some("1800000000"))
            );
            headers.append("x-auth-timestamp", HeaderValue::from_static("1800000001"));
            assert!(unique_header_value(&headers, "x-auth-timestamp").is_err());
        }

        #[test]
        fn source_rate_limit_identity_requires_and_canonicalizes_ip_addresses() {
            let mut headers = HeaderMap::new();
            assert!(rate_limit_client(&headers).is_err());
            headers.insert("x-auth-client-ip", HeaderValue::from_static("not-an-ip"));
            assert!(rate_limit_client(&headers).is_err());
            headers.insert(
                "x-auth-client-ip",
                HeaderValue::from_static("2001:0db8:0:0:0:0:0:1"),
            );
            assert_eq!(
                rate_limit_client(&headers).ok().as_deref(),
                Some("2001:db8::/64")
            );
            headers.insert(
                "x-auth-client-ip",
                HeaderValue::from_static("2001:db8::ffff:ffff:ffff:ffff"),
            );
            assert_eq!(
                rate_limit_client(&headers).ok().as_deref(),
                Some("2001:db8::/64")
            );
            headers.insert(
                "x-auth-client-ip",
                HeaderValue::from_static("2001:db8:0:1::1"),
            );
            assert_eq!(
                rate_limit_client(&headers).ok().as_deref(),
                Some("2001:db8:0:1::/64")
            );
            headers.insert(
                "x-auth-client-ip",
                HeaderValue::from_static("::ffff:203.0.113.42"),
            );
            assert_eq!(
                rate_limit_client(&headers).ok().as_deref(),
                Some("203.0.113.42")
            );
            headers.insert("x-auth-client-ip", HeaderValue::from_static("203.0.113.42"));
            assert_eq!(
                rate_limit_client(&headers).ok().as_deref(),
                Some("203.0.113.42")
            );
        }

        #[test]
        fn account_attempt_locks_hide_existence_and_survive_rolling_key_rotation() {
            let old = KeySet::derive(&[1_u8; 32], 1).unwrap();
            let mut rotating = KeySet::derive(&[2_u8; 32], 2).unwrap();
            rotating
                .previous
                .push(KeySet::derive(&[1_u8; 32], 1).unwrap());
            let id = "A".repeat(AUTH_ID_LENGTH);
            let other_id = "B".repeat(AUTH_ID_LENGTH);
            let old_lock = account_attempt_lock_key(&old, &id);
            assert_eq!(old_lock, account_attempt_lock_key(&old, &id));
            assert_eq!(old_lock, account_attempt_lock_key(&rotating, &id));
            assert_ne!(old_lock, account_attempt_lock_key(&old, &other_id));
            let after_rotation = KeySet::derive(&[2_u8; 32], 2).unwrap();
            assert_ne!(old_lock, account_attempt_lock_key(&after_rotation, &id));
        }

        #[test]
        fn session_tokens_are_unique_cookie_safe_url_safe_capabilities() {
            let mut observed = std::collections::HashSet::new();
            for _ in 0..256 {
                let token = generate_session_token();
                assert!(valid_session_token(&token));
                assert_eq!(token.len(), SESSION_LENGTH);
                assert!(observed.insert(token.to_string()));

                let mut headers = HeaderMap::new();
                headers.insert(
                    header::AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {}", token.as_str())).unwrap(),
                );
                assert_eq!(bearer(&headers).ok(), Some(token.as_str()));
            }
            for invalid in [
                "A".repeat(SESSION_LENGTH - 1),
                "A".repeat(SESSION_LENGTH + 1),
                format!("{}+", "A".repeat(SESSION_LENGTH - 1)),
                format!("{}/", "A".repeat(SESSION_LENGTH - 1)),
                format!("{}=", "A".repeat(SESSION_LENGTH - 1)),
                format!("{};", "A".repeat(SESSION_LENGTH - 1)),
            ] {
                assert!(!valid_session_token(&invalid));
            }
        }
    }
}

fn print_usage() {
    println!(
        "AUTH authentication system\n\nUsage:\n  auth [user]\n  auth server\n  auth recover\n  auth argon2-bench\n  auth fuzz-smoke\n  auth help"
    );
}

fn main() -> AppResult<()> {
    let mut arguments = env::args().skip(1);
    let mode = arguments.next().unwrap_or_else(|| "user".to_string());
    if arguments.next().is_some() {
        print_usage();
        return Err(io::Error::other("too many command-line arguments").into());
    }
    match mode.as_str() {
        "user" => run_user_cli(),
        "server" => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(api::serve()),
        "recover" => run_recovery_cli(),
        "argon2-bench" => run_argon2_benchmark(),
        "fuzz-smoke" => {
            fuzzing::run_smoke_test(1_000);
            Ok(())
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        _ => {
            print_usage();
            Err(io::Error::other(format!("unknown mode: {mode}")).into())
        }
    }
}

/// Narrow entry points used only by the cargo-fuzz package. They expose no key material and use
/// an isolated, deterministic test master secret rather than deployment secrets.
mod fuzzing {
    use super::*;

    pub fn validate_inputs(
        id: &str,
        code: &str,
        security_key: &str,
        recovery_key: &str,
    ) -> [bool; 4] {
        [
            validate_generated_credential(id, AUTH_ID_LENGTH),
            validate_code(code),
            validate_generated_credential(security_key, SECURITY_KEY_LENGTH),
            validate_generated_credential(recovery_key, RECOVERY_KEY_LENGTH),
        ]
    }

    pub fn fingerprint_input(value: &str) -> String {
        let Ok(keys) = KeySet::derive(&[0xA5; 32], 1) else {
            return String::new();
        };
        fingerprint(&keys.id_fingerprint, value)
    }

    pub fn exercise_recovery_request(id: &str, recovery_key: &str, code: &str, timestamp: i64) {
        let request = RecoveryRequest::new(id, recovery_key, code, timestamp);
        let _ = (
            request.auth_id.len(),
            request.recovery_key.len(),
            request.new_code.len(),
            request.timestamp,
        );
    }

    pub fn exercise_migration(version: i64) -> bool {
        let Ok(mut db) = Connection::open_in_memory() else {
            return false;
        };
        if db.pragma_update(None, "user_version", version).is_err() {
            return false;
        }
        let Ok(keys) = KeySet::derive(&[0xA5; 32], 1) else {
            return false;
        };
        migrate_database(&mut db, &keys).is_ok()
    }

    pub fn exercise_audit_event(event: &str, timestamp: i64) -> bool {
        if event.len() > 4096 {
            return false;
        }
        let Ok(keys) = KeySet::derive(&[0xA5; 32], 1) else {
            return false;
        };
        let Ok(mut db) = Connection::open_in_memory() else {
            return false;
        };
        if migrate_database(&mut db, &keys).is_err() {
            return false;
        }
        let Ok(tx) = db.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return false;
        };
        if append_audit(&tx, &keys, None, event, timestamp).is_err() || tx.commit().is_err() {
            return false;
        }
        verify_audit_chain(&db, &keys).unwrap_or(false)
    }

    fn exercise_input(data: &[u8]) {
        let quarter = data.len() / 4;
        let first = String::from_utf8_lossy(&data[..quarter]);
        let second = String::from_utf8_lossy(&data[quarter..quarter * 2]);
        let third = String::from_utf8_lossy(&data[quarter * 2..quarter * 3]);
        let fourth = String::from_utf8_lossy(&data[quarter * 3..]);
        let mut timestamp_bytes = [0_u8; 8];
        for (destination, source) in timestamp_bytes.iter_mut().zip(data.iter().copied()) {
            *destination = source;
        }
        let timestamp = i64::from_le_bytes(timestamp_bytes);

        let _ = validate_inputs(&first, &second, &third, &fourth);
        let fingerprint = fingerprint_input(&first);
        assert_eq!(fingerprint, fingerprint_input(&first));
        exercise_recovery_request(&first, &fourth, &second, timestamp);
        let _ = exercise_migration(timestamp);
        let _ = exercise_audit_event(&first, timestamp);
    }

    pub fn run_smoke_test(iterations: usize) {
        let mut rng = rand::thread_rng();
        let mut input = [0_u8; 256];
        for _ in 0..iterations {
            rng.fill(&mut input);
            exercise_input(&input);
        }
        println!("Robustness smoke test completed: {iterations} generated inputs");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    fn keys() -> KeySet {
        KeySet::derive(&[7; 32], 1).unwrap()
    }
    fn db() -> Connection {
        let k = keys();
        db_with_keys(&k)
    }
    fn db_with_keys(k: &KeySet) -> Connection {
        let mut d = Connection::open_in_memory().unwrap();
        migrate_database(&mut d, k).unwrap();
        d
    }

    struct TestSecretProvider {
        current: (i64, Vec<u8>),
        previous: Vec<(i64, Vec<u8>)>,
    }

    impl SecretProvider for TestSecretProvider {
        fn load_current(&self) -> AppResult<(i64, Zeroizing<Vec<u8>>)> {
            Ok((self.current.0, Zeroizing::new(self.current.1.clone())))
        }

        fn load_previous(&self) -> AppResult<Vec<(i64, Zeroizing<Vec<u8>>)>> {
            Ok(self
                .previous
                .iter()
                .map(|(version, secret)| (*version, Zeroizing::new(secret.clone())))
                .collect())
        }
    }

    fn test_master_secret(seed: u8) -> Vec<u8> {
        (0_u8..32).map(|offset| seed.wrapping_add(offset)).collect()
    }

    #[test]
    fn master_secret_validation_rejects_weak_oversized_and_reused_material() {
        assert!(validate_master_secret(&[0_u8; 31]).is_err());
        assert!(validate_master_secret(&[0_u8; 32]).is_err());
        assert!(validate_master_secret(&[0_u8, 1_u8].repeat(16)).is_err());
        assert!(validate_master_secret(&[0_u8; 65]).is_err());
        assert!(validate_master_secret(&test_master_secret(1)).is_ok());

        let duplicated = TestSecretProvider {
            current: (2, test_master_secret(1)),
            previous: vec![(1, test_master_secret(1))],
        };
        assert!(load_keys_from(&duplicated).is_err());

        let duplicate_previous = TestSecretProvider {
            current: (3, test_master_secret(1)),
            previous: vec![(2, test_master_secret(2)), (1, test_master_secret(2))],
        };
        assert!(load_keys_from(&duplicate_previous).is_err());

        let valid = TestSecretProvider {
            current: (3, test_master_secret(1)),
            previous: vec![(2, test_master_secret(2)), (1, test_master_secret(3))],
        };
        assert_eq!(load_keys_from(&valid).unwrap().previous.len(), 2);
    }

    proptest! {
        #[test]
        fn property_security_code_is_exactly_nine_ascii_digits(value in ".{0,32}") {
            let expected = value.len() == CODE_LENGTH && value.bytes().all(|byte| byte.is_ascii_digit());
            prop_assert_eq!(validate_code(&value), expected);
        }

        #[test]
        fn property_fingerprints_are_deterministic(value in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let keys = keys();
            let value = String::from_utf8_lossy(&value);
            prop_assert_eq!(
                fingerprint(&keys.id_fingerprint, &value),
                fingerprint(&keys.id_fingerprint, &value)
            );
        }

        #[test]
        fn property_distinct_credentials_have_distinct_fingerprints(
            left in proptest::collection::vec(proptest::sample::select(CREDENTIAL_ALPHABET.to_vec()), 1..256),
            right in proptest::collection::vec(proptest::sample::select(CREDENTIAL_ALPHABET.to_vec()), 1..256),
        ) {
            prop_assume!(left != right);
            let keys = keys();
            let left = String::from_utf8(left).expect("ASCII alphabet");
            let right = String::from_utf8(right).expect("ASCII alphabet");
            prop_assert_ne!(
                fingerprint(&keys.key_fingerprint, &left),
                fingerprint(&keys.key_fingerprint, &right)
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(8))]
        #[test]
        fn property_hashes_verify_only_original_and_use_fresh_salts(
            original in proptest::collection::vec(proptest::sample::select(CREDENTIAL_ALPHABET.to_vec()), 1..64),
            different in proptest::collection::vec(proptest::sample::select(CREDENTIAL_ALPHABET.to_vec()), 1..64),
        ) {
            prop_assume!(original != different);
            let keys = keys();
            let original = String::from_utf8(original).expect("ASCII alphabet");
            let different = String::from_utf8(different).expect("ASCII alphabet");
            let first = hash_secret(&original, &keys.key_pepper).unwrap();
            let second = hash_secret(&original, &keys.key_pepper).unwrap();
            prop_assert_ne!(&first, &second);
            prop_assert!(verify_secret(&original, &keys.key_pepper, &first));
            prop_assert!(!verify_secret(&different, &keys.key_pepper, &first));
        }
    }
    fn insert_user(
        d: &mut Connection,
        k: &KeySet,
        auth_id: &str,
        code: &str,
        security_key: &str,
    ) -> (i64, i64) {
        let rh = hash_secret(auth_id, &k.id_pepper).unwrap();
        let rf = fingerprint(&k.id_fingerprint, auth_id);
        let ch = hash_secret(code, &k.code_pepper).unwrap();
        d.execute("INSERT INTO users(id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version)VALUES(?1,?2,1,?3,1)",params![rh,rf,ch]).unwrap();
        let u = d.last_insert_rowid();
        let kh = hash_secret(security_key, &k.key_pepper).unwrap();
        let kf = fingerprint(&k.key_fingerprint, security_key);
        d.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(?1,?2,?3,1)",params![u,kh,kf]).unwrap();
        (u, d.last_insert_rowid())
    }
    fn creds(_u: i64, _key: i64) -> Credentials {
        Credentials {
            id: DUMMY_ID.into(),
            code: DUMMY_CODE.into(),
            security_key: DUMMY_SECURITY_KEY.into(),
        }
    }
    fn insert_recovery(d: &Connection, k: &KeySet, user: i64, recovery: &str) {
        let hash = hash_secret(recovery, &k.recovery_pepper).unwrap();
        let fp = fingerprint(&k.recovery_fingerprint, recovery);
        d.execute("INSERT INTO recovery_credentials(user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version)VALUES(?1,?2,?3,1)",params![user,hash,fp]).unwrap();
    }
    fn insert_key(d: &Connection, k: &KeySet, user: i64, secret: &str, status: &str) -> i64 {
        let hash = hash_secret(secret, &k.key_pepper).unwrap();
        let fp = fingerprint(&k.key_fingerprint, secret);
        d.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version,status)VALUES(?1,?2,?3,1,?4)",params![user,hash,fp,status]).unwrap();
        d.last_insert_rowid()
    }
    fn recover_for_test(
        d: &mut Connection,
        k: &KeySet,
        dummy: &DummyHashes,
        credentials: (&str, &str, &str),
        timestamp: i64,
    ) -> AppResult<Option<RecoveryOutput>> {
        let request = RecoveryRequest::new(credentials.0, credentials.1, credentials.2, timestamp);
        recover_account(d, k, dummy, &request)
    }
    #[test]
    fn generated_credentials_have_exact_lengths_and_approved_characters() {
        let unique_alphabet: std::collections::BTreeSet<u8> =
            CREDENTIAL_ALPHABET.iter().copied().collect();
        assert_eq!(CREDENTIAL_ALPHABET.len(), 90);
        assert_eq!(unique_alphabet.len(), CREDENTIAL_ALPHABET.len());
        let id = generate_auth_id();
        let key = generate_security_key();
        let recovery = generate_recovery_key();
        assert!(validate_generated_credential(&id, AUTH_ID_LENGTH));
        assert!(validate_generated_credential(&key, SECURITY_KEY_LENGTH));
        assert!(validate_generated_credential(
            &recovery,
            RECOVERY_KEY_LENGTH
        ));
        assert!(
            [id.as_str(), key.as_str(), recovery.as_str()]
                .into_iter()
                .all(|value| !value.chars().any(char::is_whitespace))
        );
        assert!(!CREDENTIAL_ALPHABET.len().is_power_of_two());
    }

    #[test]
    fn generated_credential_validation_accepts_alphabet_and_rejects_malformed_input() {
        let valid_id: String = CREDENTIAL_ALPHABET
            .iter()
            .copied()
            .cycle()
            .take(AUTH_ID_LENGTH)
            .map(char::from)
            .collect();
        let valid_key: String = CREDENTIAL_ALPHABET
            .iter()
            .copied()
            .cycle()
            .take(SECURITY_KEY_LENGTH)
            .map(char::from)
            .collect();
        let valid_recovery: String = CREDENTIAL_ALPHABET
            .iter()
            .copied()
            .cycle()
            .take(RECOVERY_KEY_LENGTH)
            .map(char::from)
            .collect();
        assert!(validate_generated_credential(&valid_id, AUTH_ID_LENGTH));
        assert!(validate_generated_credential(
            &valid_key,
            SECURITY_KEY_LENGTH
        ));
        assert!(validate_generated_credential(
            &valid_recovery,
            RECOVERY_KEY_LENGTH
        ));
        for forbidden in [' ', '\"', '\\', '\n', '\u{7f}', 'é'] {
            let mut malformed = valid_recovery.clone();
            malformed.replace_range(0..1, &forbidden.to_string());
            assert!(!validate_generated_credential(
                &malformed,
                RECOVERY_KEY_LENGTH
            ));
        }
        assert!(!validate_generated_credential(
            &valid_recovery[..RECOVERY_KEY_LENGTH - 1],
            RECOVERY_KEY_LENGTH
        ));
    }

    #[test]
    fn user_menu_has_delete_key_and_no_manual_recovery_enrollment() {
        assert_eq!(
            USER_MENU,
            "\n1. Register\n2. Login\n3. Create Security Key\n4. Ban Security Key\n5. Delete Security Key\n6. Change Security Code\n7. Delete Account\n8. Exit"
        );
    }

    #[test]
    fn registration_automatically_creates_a_recovery_key() {
        let k = keys();
        let mut d = db();
        let output = register_account(&mut d, &k, DUMMY_CODE).unwrap();
        assert_eq!(output.recovery_key.len(), RECOVERY_KEY_LENGTH);
        assert!(validate_generated_credential(
            &output.recovery_key,
            RECOVERY_KEY_LENGTH
        ));
        let (hash, status): (String, String) = d
            .query_row(
                "SELECT recovery_key_hash,status FROM recovery_credentials",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(status, "active");
        assert!(verify_secret(
            &output.recovery_key,
            &k.recovery_pepper,
            &hash
        ));
        assert_eq!(
            d.query_row("SELECT COUNT(*) FROM recovery_credentials", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            1
        );
    }

    #[test]
    fn recovery_key_cannot_be_used_for_normal_login() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let output = register_account(&mut d, &k, DUMMY_CODE).unwrap();
        let credentials = Credentials {
            id: output.id.to_string(),
            code: DUMMY_CODE.to_string(),
            security_key: output.recovery_key.to_string(),
        };
        assert!(
            authenticate(&mut d, &k, &dummy, &credentials, 100)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn deleting_security_keys_enforces_ownership_confirmation_and_self_protection() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (user, auth_key) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let authenticated = authenticate(&mut d, &k, &dummy, &creds(user, auth_key), 100)
            .unwrap()
            .unwrap();
        let second_secret = "2".repeat(SECURITY_KEY_LENGTH);
        let second = insert_key(&d, &k, user, &second_secret, "active");
        let banned_secret = "3".repeat(SECURITY_KEY_LENGTH);
        let banned = insert_key(&d, &k, user, &banned_secret, "banned");
        let other_id = "4".repeat(AUTH_ID_LENGTH);
        let other_secret = "4".repeat(SECURITY_KEY_LENGTH);
        let (_, other_key) = insert_user(&mut d, &k, &other_id, "444444444", &other_secret);
        assert!(
            !delete_security_key_record(&mut d, &k, &authenticated, auth_key, "DELETE").unwrap()
        );
        assert!(!delete_security_key_record(&mut d, &k, &authenticated, second, "delete").unwrap());
        assert!(
            !delete_security_key_record(&mut d, &k, &authenticated, other_key, "DELETE").unwrap()
        );
        assert!(
            !delete_security_key_record(&mut d, &k, &authenticated, 999_999, "DELETE").unwrap()
        );
        assert!(delete_security_key_record(&mut d, &k, &authenticated, second, "DELETE").unwrap());
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM security_keys WHERE key_internal_id=?1",
                [second],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            d.query_row(
                "SELECT status FROM security_keys WHERE key_internal_id=?1",
                [banned],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "banned"
        );
        let deleted_credentials = Credentials {
            id: DUMMY_ID.into(),
            code: DUMMY_CODE.into(),
            security_key: second_secret,
        };
        assert!(
            authenticate(&mut d, &k, &dummy, &deleted_credentials, 101)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM audit_events WHERE event_type='security_key_deleted'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert!(verify_audit_chain(&d, &k).unwrap());
    }

    #[test]
    fn recovery_rotates_every_credential_and_throttles_failures() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (user, old_key_id) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let old_recovery = "3".repeat(RECOVERY_KEY_LENGTH);
        insert_recovery(&d, &k, user, &old_recovery);
        assert!(
            recover_for_test(
                &mut d,
                &k,
                &dummy,
                (DUMMY_ID, &old_recovery, DUMMY_CODE),
                100
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM audit_events WHERE event_type='recovery_rejected_unchanged_security_code'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        let wrong = "4".repeat(RECOVERY_KEY_LENGTH);
        assert!(
            recover_for_test(&mut d, &k, &dummy, (DUMMY_ID, &wrong, "111111111"), 100)
                .unwrap()
                .is_none()
        );
        assert!(
            recover_for_test(
                &mut d,
                &k,
                &dummy,
                (DUMMY_ID, &old_recovery, "111111111"),
                100
            )
            .unwrap()
            .is_none()
        );
        let output = recover_for_test(
            &mut d,
            &k,
            &dummy,
            (DUMMY_ID, &old_recovery, "111111111"),
            101,
        )
        .unwrap()
        .unwrap();
        assert_eq!(output.security_key.len(), SECURITY_KEY_LENGTH);
        assert_eq!(output.recovery_key.len(), RECOVERY_KEY_LENGTH);
        let old_status: String = d
            .query_row(
                "SELECT status FROM security_keys WHERE key_internal_id=?1",
                [old_key_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old_status, "banned");
        let active: i64 = d
            .query_row(
                "SELECT COUNT(*) FROM security_keys WHERE user_internal_id=?1 AND status='active'",
                [user],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(active, 1);
        let old_recovery_status: String = d
            .query_row(
                "SELECT status FROM recovery_credentials WHERE recovery_key_fingerprint=?1",
                [fingerprint(&k.recovery_fingerprint, &old_recovery)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old_recovery_status, "revoked");
        assert!(
            authenticate(&mut d, &k, &dummy, &creds(user, old_key_id), 102)
                .unwrap()
                .is_none()
        );
        let new_credentials = Credentials {
            id: DUMMY_ID.into(),
            code: "111111111".into(),
            security_key: output.security_key.clone(),
        };
        assert!(
            authenticate(&mut d, &k, &dummy, &new_credentials, 103)
                .unwrap()
                .is_some()
        );
        let stored:(String,i64,String)=d.query_row("SELECT recovery_key_hash,recovery_key_key_version,status FROM recovery_credentials WHERE recovery_key_fingerprint=?1",[fingerprint(&k.recovery_fingerprint,&output.recovery_key)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!(stored.1, 1);
        assert_eq!(stored.2, "active");
        assert!(verify_secret(
            &output.recovery_key,
            &k.recovery_pepper,
            &stored.0
        ));
        assert!(!verify_secret("wrong", &k.recovery_pepper, &stored.0));
        assert!(
            recover_for_test(
                &mut d,
                &k,
                &dummy,
                (DUMMY_ID, &old_recovery, "222222222"),
                104
            )
            .unwrap()
            .is_none()
        );
        assert!(verify_audit_chain(&d, &k).unwrap());
        let audit_text: String = d
            .query_row(
                "SELECT GROUP_CONCAT(event_type, '|') FROM audit_events",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!audit_text.contains(DUMMY_ID));
        assert!(!audit_text.contains(&old_recovery));
    }

    #[test]
    fn recovery_rejects_every_nonstandard_length_including_old_format() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (user, _) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        for (index, length) in [76, 78, 10_000 - 1].into_iter().enumerate() {
            let invalid = "7".repeat(length);
            let hash = hash_secret(&invalid, &k.recovery_pepper).unwrap();
            let fp = fingerprint(&k.recovery_fingerprint, &invalid);
            d.execute("INSERT INTO recovery_credentials(user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version,status)VALUES(?1,?2,?3,1,'active')",params![user,hash,fp]).unwrap();
            let request =
                RecoveryRequest::new(DUMMY_ID, &invalid, "111111111", 100 + (index as i64) * 2);
            assert!(
                recover_account(&mut d, &k, &dummy, &request)
                    .unwrap()
                    .is_none()
            );
            d.execute(
                "UPDATE recovery_credentials SET status='revoked' WHERE user_internal_id=?1",
                [user],
            )
            .unwrap();
        }
    }

    #[test]
    fn dummy_hashes_are_created_once_and_authentication_only_verifies() {
        let k = keys();
        ARGON2_HASH_CALLS.with(|count| count.set(0));
        let dummy = create_dummy_hashes(&k).unwrap();
        assert_eq!(ARGON2_HASH_CALLS.with(Cell::get), 4);
        assert!(verify_secret(DUMMY_ID, &k.id_pepper, &dummy.id_hash));
        assert!(verify_secret(DUMMY_CODE, &k.code_pepper, &dummy.code_hash));
        assert!(verify_secret(
            DUMMY_SECURITY_KEY,
            &k.key_pepper,
            &dummy.key_hash
        ));
        assert!(!verify_secret("wrong", &k.id_pepper, &dummy.id_hash));

        let mut d = db();
        ARGON2_HASH_CALLS.with(|count| count.set(0));
        ARGON2_VERIFY_CALLS.with(|count| count.set(0));
        assert!(
            authenticate(&mut d, &k, &dummy, &creds(999, 999), 100)
                .unwrap()
                .is_none()
        );
        assert_eq!(ARGON2_HASH_CALLS.with(Cell::get), 0);
        assert_eq!(ARGON2_VERIFY_CALLS.with(Cell::get), 3);
    }
    #[test]
    fn code_validation_rejects_unicode() {
        assert!(validate_code("123456789"));
        assert!(!validate_code("12345678"));
        assert!(!validate_code("1234567890"));
        assert!(!validate_code("12345678a"));
        assert!(!validate_code("12345678!"));
        assert!(!validate_code("１２３４５６７"))
    }
    #[test]
    fn throttle_state_saturates_without_wrapping_counters_or_timestamps() {
        assert_eq!(next_throttle_state(0, 100), (1, 1, 101));
        assert_eq!(
            next_throttle_state(i64::MAX, i64::MAX),
            (i64::MAX, MAX_THROTTLE_SECONDS, i64::MAX)
        );
    }
    #[test]
    fn argon_is_explicit_verifies_and_salted() {
        let k = keys();
        let a = hash_secret("x", &k.code_pepper).unwrap();
        let b = hash_secret("x", &k.code_pepper).unwrap();
        assert!(a.starts_with("$argon2id$v=19$m=8192,t=1,p=1$"));
        assert_ne!(a, b);
        assert!(verify_secret("x", &k.code_pepper, &a));
        assert!(!verify_secret("y", &k.code_pepper, &a))
    }
    #[test]
    fn fingerprints_are_deterministic_distinct_and_domain_separated() {
        let k = keys();
        assert_eq!(
            fingerprint(&k.key_fingerprint, "x"),
            fingerprint(&k.key_fingerprint, "x")
        );
        assert_ne!(
            fingerprint(&k.key_fingerprint, "x"),
            fingerprint(&k.key_fingerprint, "y")
        );
        assert_ne!(
            fingerprint(&k.key_fingerprint, "x"),
            fingerprint(&k.id_fingerprint, "x")
        );
        assert_ne!(
            fingerprint(&k.session_fingerprint, "x"),
            fingerprint(&k.rate_limit_fingerprint, "x")
        );
        assert_ne!(
            fingerprint(&k.audit, "x"),
            fingerprint(&k.rate_limit_fingerprint, "x")
        )
    }
    #[test]
    fn schema_constraints_sequences_and_foreign_keys() {
        let k = keys();
        let mut d = db();
        let (u, k1) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let r = generate_auth_id();
        let second_key = "1".repeat(SECURITY_KEY_LENGTH);
        let (u2, k2) = insert_user(&mut d, &k, &r, "123456789", &second_key);
        assert_eq!(u2, u + 1);
        assert_eq!(k2, k1 + 1);
        assert!(d.execute("INSERT INTO users(id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version)VALUES('h',?1,1,'h',1)",[fingerprint(&k.id_fingerprint,DUMMY_ID)]).is_err());
        assert!(d.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(?1,'h',?2,1)",params![u,fingerprint(&k.key_fingerprint,DUMMY_SECURITY_KEY)]).is_err());
        assert!(d.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(999,'h','unique',1)",[]).is_err());
        assert!(
            d.execute(
                "UPDATE security_keys SET status='other' WHERE key_internal_id=?1",
                [k1]
            )
            .is_err()
        );
        assert_eq!(
            d.query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        )
    }
    #[test]
    fn authentication_requires_id_code_and_owned_active_security_key() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        for field in 0..3 {
            let mut d = db();
            let (user, key) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
            let mut c = creds(user, key);
            match field {
                0 => c.id = "1".repeat(AUTH_ID_LENGTH),
                1 => c.code = "111111111".into(),
                _ => c.security_key = "1".repeat(SECURITY_KEY_LENGTH),
            }
            assert!(authenticate(&mut d, &k, &dummy, &c, 100).unwrap().is_none());
        }
        let mut d = db();
        let (user, key) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        assert!(
            authenticate(&mut d, &k, &dummy, &creds(user, key), 100)
                .unwrap()
                .is_some()
        );
        let other_id = "2".repeat(AUTH_ID_LENGTH);
        let other_key = "2".repeat(SECURITY_KEY_LENGTH);
        insert_user(&mut d, &k, &other_id, "222222222", &other_key);
        let cross = Credentials {
            id: DUMMY_ID.into(),
            code: DUMMY_CODE.into(),
            security_key: other_key,
        };
        assert!(
            authenticate(&mut d, &k, &dummy, &cross, 101)
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn authentication_throttles_expires_resets_and_rejects_wrong_ownership() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (u, key) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let mut c = creds(u, key);
        c.security_key = "2".repeat(SECURITY_KEY_LENGTH);
        assert!(authenticate(&mut d, &k, &dummy, &c, 100).unwrap().is_none());
        let state: (i64, i64) = d
            .query_row(
                "SELECT failed_auth_attempts,throttle_until FROM users WHERE user_internal_id=?1",
                [u],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, (1, 101));
        c.security_key = DUMMY_SECURITY_KEY.into();
        assert!(authenticate(&mut d, &k, &dummy, &c, 100).unwrap().is_none());
        assert!(authenticate(&mut d, &k, &dummy, &c, 101).unwrap().is_some());
        let reset: (i64, Option<i64>) = d
            .query_row(
                "SELECT failed_auth_attempts,throttle_until FROM users WHERE user_internal_id=?1",
                [u],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(reset, (0, None))
    }
    #[test]
    fn banned_and_legacy_keys_are_rejected() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (u, key) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        d.execute(
            "UPDATE security_keys SET status='banned' WHERE key_internal_id=?1",
            [key],
        )
        .unwrap();
        assert!(
            authenticate(&mut d, &k, &dummy, &creds(u, key), 100)
                .unwrap()
                .is_none()
        );
        d.execute("UPDATE security_keys SET status='active',security_key_key_version=2 WHERE key_internal_id=?1",[key]).unwrap();
        assert!(
            authenticate(&mut d, &k, &dummy, &creds(u, key), 102)
                .unwrap()
                .is_none()
        )
    }
    #[test]
    fn audit_chain_detects_tampering() {
        let k = keys();
        let mut d = db();
        {
            let tx = d.transaction().unwrap();
            append_audit(&tx, &k, None, "one", 1).unwrap();
            append_audit(&tx, &k, None, "two", 2).unwrap();
            tx.commit().unwrap()
        }
        assert!(verify_audit_chain(&d, &k).unwrap());
        d.execute(
            "UPDATE audit_events SET event_type='evil' WHERE event_type='one'",
            [],
        )
        .unwrap();
        assert!(!verify_audit_chain(&d, &k).unwrap())
    }

    #[test]
    fn audit_chain_detects_deletion_previous_mac_timestamp_and_reordering() {
        let k = keys();
        for tamper in [
            "DELETE FROM audit_events WHERE event_type='middle'",
            "UPDATE audit_events SET previous_event_mac='forged' WHERE event_type='middle'",
            "UPDATE audit_events SET timestamp=timestamp+1 WHERE event_type='middle'",
            "UPDATE audit_events SET event_id=event_id+100 WHERE event_type='first'",
        ] {
            let mut d = db();
            {
                let tx = d.transaction().unwrap();
                append_audit(&tx, &k, None, "first", 1).unwrap();
                append_audit(&tx, &k, None, "middle", 2).unwrap();
                append_audit(&tx, &k, None, "last", 3).unwrap();
                tx.commit().unwrap();
            }
            assert!(verify_audit_chain(&d, &k).unwrap());
            d.execute(tamper, []).unwrap();
            assert!(!verify_audit_chain(&d, &k).unwrap(), "tamper: {tamper}");
        }
    }

    #[test]
    fn audit_chain_survives_account_deletion_and_detects_covered_field_tampering() {
        let k = keys();
        let mut d = db();
        let (user, _) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        {
            let tx = d
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            append_audit(&tx, &k, Some(user), "account_deleted", 100).unwrap();
            tx.execute("DELETE FROM users WHERE user_internal_id=?1", [user])
                .unwrap();
            tx.commit().unwrap();
        }
        assert!(verify_audit_chain(&d, &k).unwrap());
        let retained_user: i64 = d
            .query_row(
                "SELECT user_internal_id FROM audit_events WHERE event_type='account_deleted'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained_user, user);
        d.execute(
            "UPDATE audit_events SET user_internal_id=user_internal_id+1 WHERE event_type='account_deleted'",
            [],
        )
        .unwrap();
        assert!(!verify_audit_chain(&d, &k).unwrap());
    }

    #[test]
    fn configured_previous_key_version_authenticates_and_mixed_audit_versions_verify() {
        let old = KeySet::derive(&[3; 32], 1).unwrap();
        let mut d = db_with_keys(&old);
        let (user, key) = insert_user(&mut d, &old, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        {
            let tx = d.transaction().unwrap();
            append_audit(&tx, &old, Some(user), "old-version-event", 1).unwrap();
            tx.commit().unwrap();
        }
        let mut current = KeySet::derive(&[4; 32], 2).unwrap();
        current.previous.push(old);
        let dummy = create_dummy_hashes(&current).unwrap();
        assert!(
            authenticate(&mut d, &current, &dummy, &creds(user, key), 100)
                .unwrap()
                .is_some()
        );
        let upgraded_versions: (i64, i64, i64) = d
            .query_row(
                "SELECT u.id_key_version,u.security_code_key_version,k.security_key_key_version
                 FROM users u JOIN security_keys k ON k.user_internal_id=u.user_internal_id
                 WHERE u.user_internal_id=?1 AND k.key_internal_id=?2",
                params![user, key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(upgraded_versions, (2, 2, 2));
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM audit_events WHERE event_type='credential_key_version_upgraded'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        let current_only = KeySet::derive(&[4; 32], 2).unwrap();
        let current_only_dummy = create_dummy_hashes(&current_only).unwrap();
        assert!(
            authenticate(
                &mut d,
                &current_only,
                &current_only_dummy,
                &creds(user, key),
                101
            )
            .unwrap()
            .is_some()
        );
        {
            let tx = d.transaction().unwrap();
            append_audit(&tx, &current, Some(user), "new-version-event", 102).unwrap();
            tx.commit().unwrap();
        }
        assert!(verify_audit_chain(&d, &current).unwrap());
        assert_eq!(
            d.query_row(
                "SELECT COUNT(DISTINCT audit_key_version) FROM audit_events",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            2
        );
    }

    #[test]
    fn database_security_pragmas_and_integrity_checks_are_enabled() {
        let d = db();
        for (pragma, expected) in [
            ("foreign_keys", 1),
            ("secure_delete", 1),
            ("trusted_schema", 0),
            ("temp_store", 2),
            ("synchronous", 2),
        ] {
            let actual: i64 = d
                .query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
                .unwrap();
            assert_eq!(actual, expected, "unexpected PRAGMA {pragma}");
        }
        validate_database(&d).unwrap();
    }

    #[test]
    fn recovery_insert_failure_rolls_back_every_rotation_step() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (user, old_key) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let recovery = "3".repeat(RECOVERY_KEY_LENGTH);
        insert_recovery(&d, &k, user, &recovery);
        d.execute_batch(
            "CREATE TRIGGER fail_recovery_rotation BEFORE INSERT ON recovery_credentials
             WHEN (SELECT COUNT(*) FROM recovery_credentials) > 0
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
        )
        .unwrap();
        assert!(
            recover_for_test(&mut d, &k, &dummy, (DUMMY_ID, &recovery, "222222222"), 101).is_err()
        );
        let state: (i64, i64, i64) = d
            .query_row(
                "SELECT
                   (SELECT COUNT(*) FROM security_keys WHERE user_internal_id=?1 AND status='active'),
                   (SELECT COUNT(*) FROM recovery_credentials WHERE user_internal_id=?1 AND status='active'),
                   (SELECT COUNT(*) FROM audit_events WHERE event_type='recovery_key_rotated')",
                [user],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, (1, 1, 0));
        assert!(
            authenticate(&mut d, &k, &dummy, &creds(user, old_key), 102)
                .unwrap()
                .is_some()
        );
        assert!(verify_audit_chain(&d, &k).unwrap());
    }

    #[test]
    fn concurrent_immediate_audit_writes_keep_unique_ids_and_valid_chain() {
        use std::sync::{Arc, Barrier};
        let path =
            std::env::temp_dir().join(format!("auth-audit-{}-{}.db", std::process::id(), now()));
        let k = keys();
        let mut initial = Connection::open(&path).unwrap();
        migrate_database(&mut initial, &k).unwrap();
        drop(initial);
        let barrier = Arc::new(Barrier::new(2));
        let mut workers = Vec::new();
        for worker in 0..2 {
            let path = path.clone();
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                let k = keys();
                let mut d = Connection::open(path).unwrap();
                d.execute_batch(
                    "PRAGMA foreign_keys=ON;PRAGMA journal_mode=WAL;PRAGMA busy_timeout=5000;",
                )
                .unwrap();
                barrier.wait();
                for sequence in 0..10 {
                    let tx = d
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .unwrap();
                    append_audit(
                        &tx,
                        &k,
                        None,
                        &format!("worker_{worker}_{sequence}"),
                        sequence,
                    )
                    .unwrap();
                    tx.commit().unwrap();
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let d = Connection::open(&path).unwrap();
        let (count, distinct): (i64, i64) = d
            .query_row(
                "SELECT COUNT(*),COUNT(DISTINCT event_id) FROM audit_events",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, distinct);
        assert!(verify_audit_chain(&d, &k).unwrap());
        drop(d);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }
    #[test]
    fn concurrent_failed_authentication_cannot_bypass_persistent_throttle() {
        use std::sync::{Arc, Barrier};
        let path =
            std::env::temp_dir().join(format!("auth-stress-{}-{}.db", std::process::id(), now()));
        let k = keys();
        let mut initial = Connection::open(&path).unwrap();
        migrate_database(&mut initial, &k).unwrap();
        let (user, key) = insert_user(&mut initial, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        drop(initial);
        let barrier = Arc::new(Barrier::new(4));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let path = path.clone();
            let barrier = barrier.clone();
            workers.push(std::thread::spawn(move || {
                let k = keys();
                let dummy = create_dummy_hashes(&k).unwrap();
                let mut connection = Connection::open(path).unwrap();
                migrate_database(&mut connection, &k).unwrap();
                let mut credentials = creds(user, key);
                credentials.security_key = "X".repeat(SECURITY_KEY_LENGTH);
                barrier.wait();
                assert!(
                    authenticate(&mut connection, &k, &dummy, &credentials, 100)
                        .unwrap()
                        .is_none()
                );
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let connection = Connection::open(&path).unwrap();
        let (failures, throttle_until): (i64, Option<i64>) = connection
            .query_row(
                "SELECT failed_auth_attempts,throttle_until FROM users WHERE user_internal_id=?1",
                [user],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(failures, 1);
        assert_eq!(throttle_until, Some(101));
        assert!(verify_audit_chain(&connection, &k).unwrap());
        validate_database(&connection).unwrap();
        drop(connection);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn staged_registration_failures_leave_no_partial_account() {
        let k = keys();
        for fail_after_key in [false, true] {
            let mut d = db();
            {
                let tx = d
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .unwrap();
                tx.execute("INSERT INTO users(id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version)VALUES('id-hash','id-fp',1,'code-hash',1)",[]).unwrap();
                if fail_after_key {
                    tx.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(1,'key-hash','key-fp',1)",[]).unwrap();
                }
            }
            for table in ["users", "security_keys", "recovery_credentials"] {
                let count: i64 = d
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                assert_eq!(count, 0, "partial state remained in {table}");
            }
            validate_database(&d).unwrap();
            assert!(verify_audit_chain(&d, &k).unwrap());
        }
    }

    #[test]
    fn schema_is_versioned() {
        let d = db();
        assert_eq!(
            d.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        )
    }
    #[test]
    fn v7_audit_migration_preserves_chain_and_removes_legacy_authority_metadata() {
        let k = keys();
        let mut d = db();
        {
            let tx = d.transaction().unwrap();
            append_audit(&tx, &k, None, "before-v8", 1).unwrap();
            tx.commit().unwrap();
        }
        d.execute_batch(
            "ALTER TABLE audit_events RENAME TO audit_events_v9_fixture;
             CREATE TABLE audit_events (
               event_id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_internal_id INTEGER,
               event_type TEXT NOT NULL,
               officer_identity TEXT,
               timestamp INTEGER NOT NULL,
               previous_event_mac TEXT NOT NULL,
               event_mac TEXT NOT NULL,
               FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE SET NULL
             );
             INSERT INTO audit_events(event_id,user_internal_id,event_type,officer_identity,timestamp,previous_event_mac,event_mac)
             SELECT event_id,user_internal_id,event_type,NULL,timestamp,previous_event_mac,event_mac
             FROM audit_events_v9_fixture;
             DROP TABLE audit_events_v9_fixture;
             PRAGMA user_version=7;",
        )
        .unwrap();
        migrate_database(&mut d, &k).unwrap();
        assert!(verify_audit_chain(&d, &k).unwrap());
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('audit_events') WHERE name='audit_key_version'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM pragma_foreign_key_list('audit_events')",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('audit_events') WHERE name='officer_identity'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }
    #[test]
    fn v8_audit_migration_removes_legacy_authority_metadata_and_rechains() {
        let k = keys();
        let mut d = db();
        {
            let tx = d.transaction().unwrap();
            append_audit(&tx, &k, None, "before-v9", 1).unwrap();
            tx.commit().unwrap();
        }
        d.execute_batch(
            "ALTER TABLE audit_events RENAME TO audit_events_v9_fixture;
             CREATE TABLE audit_events (
               event_id INTEGER PRIMARY KEY AUTOINCREMENT,
               user_internal_id INTEGER,
               event_type TEXT NOT NULL,
               officer_identity TEXT,
               timestamp INTEGER NOT NULL,
               previous_event_mac TEXT NOT NULL,
               event_mac TEXT NOT NULL,
               audit_key_version INTEGER NOT NULL CHECK(audit_key_version > 0)
             );
             INSERT INTO audit_events
               (event_id,user_internal_id,event_type,officer_identity,timestamp,
                previous_event_mac,event_mac,audit_key_version)
             SELECT event_id,user_internal_id,event_type,'legacy-metadata',timestamp,
                    previous_event_mac,event_mac,audit_key_version
             FROM audit_events_v9_fixture;
             DROP TABLE audit_events_v9_fixture;
             PRAGMA user_version=8;",
        )
        .unwrap();
        migrate_database(&mut d, &k).unwrap();
        assert!(verify_audit_chain(&d, &k).unwrap());
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('audit_events') WHERE name='officer_identity'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            d.query_row("PRAGMA user_version", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
    }
    #[test]
    fn legacy_migration_preserves_data_and_quarantines_credentials() {
        let k = keys();
        let mut d = Connection::open_in_memory().unwrap();
        d.execute_batch("CREATE TABLE users(serial_number INTEGER PRIMARY KEY,random_string TEXT NOT NULL UNIQUE,security_code_hash TEXT NOT NULL,created_at TEXT NOT NULL);CREATE TABLE security_keys(key_serial_number INTEGER PRIMARY KEY,user_serial_number INTEGER,key_secret_hash TEXT,status TEXT,created_at TEXT);INSERT INTO users VALUES(9,'123','codehash','date');INSERT INTO security_keys VALUES(8,9,'sha','active','keydate');").unwrap();
        migrate_database(&mut d, &k).unwrap();
        let row: (i64, String) = d
            .query_row(
                "SELECT legacy_user_id,created_at FROM legacy_accounts",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(row, (9, "date".into()));
        let key: (i64, i64, String) = d
            .query_row(
                "SELECT legacy_key_id,legacy_user_id,status FROM legacy_security_keys",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(key, (8, 9, "active".into()));
        assert_eq!(
            d.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        )
    }
    #[test]
    fn v4_migration_preserves_accounts_without_fabricating_recovery_keys() {
        let k = keys();
        let mut d = Connection::open_in_memory().unwrap();
        d.execute_batch("PRAGMA foreign_keys=ON;
          CREATE TABLE users(user_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,id_hash TEXT NOT NULL,id_fingerprint TEXT NOT NULL UNIQUE,id_key_version INTEGER NOT NULL,security_code_hash TEXT NOT NULL,security_code_key_version INTEGER NOT NULL,failed_auth_attempts INTEGER NOT NULL DEFAULT 0,throttle_until INTEGER,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
          CREATE TABLE security_keys(key_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,user_internal_id INTEGER NOT NULL,security_key_hash TEXT NOT NULL,security_key_fingerprint TEXT NOT NULL UNIQUE,security_key_key_version INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'active',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,banned_at TEXT,FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE);
          CREATE TABLE audit_events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,user_internal_id INTEGER,event_type TEXT NOT NULL,timestamp INTEGER NOT NULL,previous_event_mac TEXT NOT NULL,event_mac TEXT NOT NULL,FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE SET NULL);
          INSERT INTO users(id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version)VALUES('id-hash','id-fp',1,'code-hash',1);
          PRAGMA user_version=4;").unwrap();
        migrate_database(&mut d, &k).unwrap();
        assert_eq!(
            d.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            d.query_row("SELECT COUNT(*) FROM recovery_credentials", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            d.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            SCHEMA_VERSION
        );
    }
    #[test]
    fn v6_migration_revokes_old_recovery_records() {
        let k = keys();
        let mut d = Connection::open_in_memory().unwrap();
        d.execute_batch("PRAGMA foreign_keys=ON;
          CREATE TABLE users(user_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,id_hash TEXT NOT NULL,id_fingerprint TEXT NOT NULL UNIQUE,id_key_version INTEGER NOT NULL,security_code_hash TEXT NOT NULL,security_code_key_version INTEGER NOT NULL,failed_auth_attempts INTEGER NOT NULL DEFAULT 0,throttle_until INTEGER,recovery_failed_attempts INTEGER NOT NULL DEFAULT 0,recovery_throttle_until INTEGER,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
          CREATE TABLE security_keys(key_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,user_internal_id INTEGER NOT NULL,security_key_hash TEXT NOT NULL,security_key_fingerprint TEXT NOT NULL UNIQUE,security_key_key_version INTEGER NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,banned_at TEXT,FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE);
          CREATE TABLE audit_events(event_id INTEGER PRIMARY KEY AUTOINCREMENT,user_internal_id INTEGER,event_type TEXT NOT NULL,officer_identity TEXT,timestamp INTEGER NOT NULL,previous_event_mac TEXT NOT NULL,event_mac TEXT NOT NULL,FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE SET NULL);
          CREATE TABLE recovery_credentials(recovery_internal_id INTEGER PRIMARY KEY AUTOINCREMENT,user_internal_id INTEGER NOT NULL,recovery_key_hash TEXT NOT NULL,recovery_key_fingerprint TEXT NOT NULL UNIQUE,recovery_key_key_version INTEGER NOT NULL,recovery_key_format_version INTEGER NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,revoked_at TEXT,FOREIGN KEY(user_internal_id) REFERENCES users(user_internal_id) ON DELETE CASCADE);
          CREATE UNIQUE INDEX one_active_recovery_per_user ON recovery_credentials(user_internal_id) WHERE status='active';
          INSERT INTO users(id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version)VALUES('h','f',1,'h',1);
          INSERT INTO recovery_credentials(user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version,recovery_key_format_version,status)VALUES(1,'old-hash','old-fp',1,1,'active');
          PRAGMA user_version=6;").unwrap();
        migrate_database(&mut d, &k).unwrap();
        assert_eq!(
            d.query_row(
                "SELECT COUNT(*) FROM recovery_credentials WHERE status='active'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        let columns:i64=d.query_row("SELECT COUNT(*) FROM pragma_table_info('recovery_credentials') WHERE name='recovery_key_format_version'",[],|r|r.get(0)).unwrap();
        assert_eq!(columns, 0);
    }
    #[test]
    fn transaction_rollback_is_atomic() {
        let mut d = db();
        let tx = d.transaction().unwrap();
        tx.execute("INSERT INTO users(id_hash,id_fingerprint,id_key_version,security_code_hash,security_code_key_version)VALUES('h','f',1,'h',1)",[]).unwrap();
        drop(tx);
        assert_eq!(
            d.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        )
    }
}
