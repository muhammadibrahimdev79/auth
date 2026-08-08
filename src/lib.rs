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
use sha2::Sha256;
use std::{
    env,
    io::{self, BufRead, Read, Write},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
use std::cell::Cell;

const SCHEMA_VERSION: i64 = 8;
const DEFAULT_KEY_VERSION: i64 = 1;
const OAT_ID_LENGTH: usize = 99;
const SECURITY_KEY_LENGTH: usize = 999;
const RECOVERY_KEY_LENGTH: usize = 77;
const CODE_LENGTH: usize = 9;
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
    b"OAT DEBUG ONLY master secret 2026; never deploy this value";
type HmacSha256 = Hmac<Sha256>;
pub type AppResult<T> = Result<T, Box<dyn std::error::Error>>;
type AuditEventForRechain = (i64, Option<i64>, String, Option<String>, i64, i64);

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
        let hkdf = Hkdf::<Sha256>::new(Some(b"OAT-HKDF-SHA256-v1"), master);
        Ok(Self {
            version,
            code_pepper: expand(&hkdf, b"SECURITY_CODE_PEPPER/v1")?,
            id_pepper: expand(&hkdf, b"OAT_ID_PEPPER/v1")?,
            id_fingerprint: expand(&hkdf, b"OAT_ID_FINGERPRINT_KEY/v1")?,
            key_pepper: expand(&hkdf, b"SECURITY_KEY_PEPPER/v1")?,
            key_fingerprint: expand(&hkdf, b"SECURITY_KEY_FINGERPRINT_KEY/v1")?,
            recovery_pepper: expand(&hkdf, b"RECOVERY_KEY_PEPPER/v1")?,
            recovery_fingerprint: expand(&hkdf, b"RECOVERY_KEY_FINGERPRINT_KEY/v1")?,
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
        let version = env::var("OAT_KEY_VERSION")
            .map(|value| value.parse::<i64>())
            .unwrap_or(Ok(DEFAULT_KEY_VERSION))
            .map_err(|_| io::Error::other("OAT_KEY_VERSION must be a positive integer"))?;
        if version <= 0 {
            return Err(io::Error::other("OAT_KEY_VERSION must be a positive integer").into());
        }
        let master = match env::var("OAT_MASTER_SECRET_HEX") {
            Ok(encoded) => Zeroizing::new(
                hex::decode(encoded)
                    .map_err(|_| io::Error::other("OAT_MASTER_SECRET_HEX must be valid hex"))?,
            ),
            Err(_) if cfg!(debug_assertions) => {
                eprintln!("WARNING: DEVELOPMENT CRYPTOGRAPHIC KEY IN USE");
                Zeroizing::new(DEVELOPMENT_MASTER_SECRET.to_vec())
            }
            Err(_) => {
                return Err(
                    io::Error::other("release builds require OAT_MASTER_SECRET_HEX").into(),
                );
            }
        };
        validate_master_secret(&master)?;
        Ok((version, master))
    }

    fn load_previous(&self) -> AppResult<Vec<(i64, Zeroizing<Vec<u8>>)>> {
        let Ok(value) = env::var("OAT_PREVIOUS_MASTER_SECRETS") else {
            return Ok(Vec::new());
        };
        let mut previous = Vec::new();
        for entry in value.split(',').filter(|entry| !entry.is_empty()) {
            let (version, encoded) = entry.split_once(':').ok_or_else(|| {
                io::Error::other("OAT_PREVIOUS_MASTER_SECRETS must use version:hex entries")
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
    if master.len() < 32 {
        return Err(io::Error::other("OAT master secret must contain at least 32 bytes").into());
    }
    Ok(())
}

pub fn load_keys_from(provider: &impl SecretProvider) -> AppResult<KeySet> {
    let (version, master) = provider.load_current()?;
    let mut keys = KeySet::derive(&master, version).map_err(io::Error::other)?;
    for (previous_version, previous_master) in provider.load_previous()? {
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
        keys.previous
            .push(KeySet::derive(&previous_master, previous_version).map_err(io::Error::other)?);
    }
    Ok(keys)
}

pub fn load_keys() -> AppResult<KeySet> {
    load_keys_from(&EnvironmentSecretProvider)
}

// 64 MiB, three passes, one lane: an intentionally memory-hard baseline for this local
// prototype. PHC strings retain these parameters. Deployments must benchmark their hardware.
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
      officer_identity TEXT,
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
    officer_identity: Option<&'a str>,
    event: &'a str,
    timestamp: i64,
}

fn audit_mac(key: &[u8], fields: &AuditMacFields<'_>) -> String {
    let AuditMacFields {
        key_version,
        previous,
        id,
        user,
        officer_identity,
        event,
        timestamp,
    } = fields;
    let canonical = format!(
        "AUDIT/v2|{key_version}|{previous}|{id}|{}|{}|{}|{timestamp}|{event}",
        user.map_or_else(|| "null".into(), |value| value.to_string()),
        officer_identity.unwrap_or("null"),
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
    append_audit_with_officer(tx, keys, user, None, event, timestamp)
}

fn append_audit_with_officer(
    tx: &Transaction<'_>,
    keys: &KeySet,
    user: Option<i64>,
    officer_identity: Option<&str>,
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
    tx.execute("INSERT INTO audit_events(user_internal_id,event_type,officer_identity,timestamp,previous_event_mac,event_mac,audit_key_version) VALUES(?1,?2,?3,?4,?5,'',?6)", params![user,event,officer_identity,timestamp,previous,keys.version])?;
    let id = tx.last_insert_rowid();
    let mac = audit_mac(
        &keys.audit,
        &AuditMacFields {
            key_version: keys.version,
            previous: &previous,
            id,
            user,
            officer_identity,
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
            "SELECT event_id,user_internal_id,event_type,officer_identity,timestamp,audit_key_version FROM audit_events ORDER BY event_id",
        )?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })?
            .collect::<Result<_, _>>()?
    };
    let mut previous = "GENESIS".to_string();
    for (id, user, event, officer, timestamp, audit_key_version) in events {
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
                officer_identity: officer.as_deref(),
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

fn upgrade_audit_to_v8(tx: &Transaction<'_>, keys: &KeySet) -> rusqlite::Result<()> {
    tx.execute_batch(
        "CREATE TABLE audit_events_v8 (
           event_id INTEGER PRIMARY KEY AUTOINCREMENT,
           user_internal_id INTEGER,
           event_type TEXT NOT NULL,
           officer_identity TEXT,
           timestamp INTEGER NOT NULL,
           previous_event_mac TEXT NOT NULL,
           event_mac TEXT NOT NULL,
           audit_key_version INTEGER NOT NULL CHECK(audit_key_version > 0)
         );
         INSERT INTO audit_events_v8
           (event_id,user_internal_id,event_type,officer_identity,timestamp,previous_event_mac,event_mac,audit_key_version)
         SELECT event_id,user_internal_id,event_type,officer_identity,timestamp,previous_event_mac,event_mac,1
         FROM audit_events;
         DROP TABLE audit_events;
         ALTER TABLE audit_events_v8 RENAME TO audit_events;",
    )?;
    rechain_audit_events(tx, keys)
}

pub fn verify_audit_chain(db: &Connection, keys: &KeySet) -> rusqlite::Result<bool> {
    let mut statement = db.prepare("SELECT event_id,user_internal_id,event_type,officer_identity,timestamp,previous_event_mac,event_mac,audit_key_version FROM audit_events ORDER BY event_id")?;
    let mut rows = statement.query([])?;
    let mut expected_previous = "GENESIS".to_string();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let user: Option<i64> = row.get(1)?;
        let event: String = row.get(2)?;
        let officer_identity: Option<String> = row.get(3)?;
        let timestamp: i64 = row.get(4)?;
        let previous: String = row.get(5)?;
        let stored: String = row.get(6)?;
        let audit_key_version: i64 = row.get(7)?;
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
                officer_identity: officer_identity.as_deref(),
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
    if version == 7 {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        upgrade_audit_to_v8(&tx, keys)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        append_audit(&tx, keys, None, "migration_v7_to_v8_audit_hardened", now())?;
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
        upgrade_audit_to_v8(&tx, keys)?;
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
            "ALTER TABLE audit_events ADD COLUMN officer_identity TEXT;
             DROP INDEX one_active_recovery_per_user;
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
        upgrade_audit_to_v8(&tx, keys)?;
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
             ALTER TABLE audit_events ADD COLUMN officer_identity TEXT;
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
        upgrade_audit_to_v8(&tx, keys)?;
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
        append_audit(&tx, keys, None, "schema_created_v7", now())?;
        tx.commit()?;
        validate_database(db)?;
        return Ok(());
    }
    // The three-credential model is intentionally incompatible with every earlier model.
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
        "migration_to_v4_legacy_quarantined",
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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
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
fn generate_oat_id() -> Zeroizing<String> {
    generate_credential(OAT_ID_LENGTH)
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
        .checked_shl((failures.saturating_sub(1).min(8)) as u32)
        .unwrap_or(MAX_THROTTLE_SECONDS)
        .min(MAX_THROTTLE_SECONDS)
}

fn authenticate(
    db: &mut Connection,
    keys: &KeySet,
    dummy_hashes: &DummyHashes,
    credentials: &Credentials,
    timestamp: i64,
) -> AppResult<Option<Authenticated>> {
    let id_input = if credentials.id.len() <= OAT_ID_LENGTH {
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
        && validate_generated_credential(&credentials.id, OAT_ID_LENGTH);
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
            let next = failures + 1;
            let delay = throttle_delay(next);
            tx.execute(
                "UPDATE users SET failed_auth_attempts=?1,throttle_until=?2 WHERE user_internal_id=?3",
                params![next, timestamp + delay, user_internal_id],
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
        code_hash: code_hash.to_string(),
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
        let id = generate_oat_id();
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
        "Registration Successful\n\nID:\n{}\n\nSecurity Key:\n{}\n\nRecovery Key:\n{}\n\nStore the Recovery Key offline.\nIt cannot be used for normal login.\nIt is required for office-assisted account recovery.\nOAT does not store its plaintext form.",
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
        "OAT ACCOUNT\n\nAccount Created: {}\n\nSecurity Keys:",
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
        match tx.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(?1,?2,?3,?4)",params![user.user_internal_id,hash,fp,keys.version]){Ok(_)=>{append_audit(&tx,keys,Some(user.user_internal_id),"security_key_created",now())?;tx.commit()?;println!("New Security Key:\n{}\n\nSave it securely. OAT will not display it again.", security_key.as_str());return Ok(())},Err(e)if constraint(&e)=>{drop(tx);continue},Err(e)=>return Err(e.into())}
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

#[derive(Zeroize)]
#[zeroize(drop)]
/// An opaque, short-lived capability issued only by [`authorize_recovery`].
///
/// ```compile_fail
/// use auth::RecoveryAuthorization;
/// let forged = RecoveryAuthorization { issued_at: 0, proof: [0; 32] };
/// ```
pub struct RecoveryAuthorization {
    issued_at: i64,
    officer_identity: String,
    proof: [u8; 32],
}

enum OfficerAuthenticatorKind {
    #[cfg(debug_assertions)]
    Development {
        authorized: bool,
    },
    External {
        command: String,
    },
}

pub struct OfficerAuthenticator {
    kind: OfficerAuthenticatorKind,
}

impl OfficerAuthenticator {
    #[cfg(debug_assertions)]
    pub fn development(prototype_token: &str) -> Self {
        Self {
            kind: OfficerAuthenticatorKind::Development {
                authorized: prototype_token == "OAT-OFFICE-PROTOTYPE",
            },
        }
    }

    pub fn from_external_configuration() -> AppResult<Self> {
        let command = env::var("OAT_OFFICER_AUTH_COMMAND").map_err(|_| {
            io::Error::other("release office recovery requires OAT_OFFICER_AUTH_COMMAND")
        })?;
        if command.trim().is_empty() {
            return Err(io::Error::other("OAT_OFFICER_AUTH_COMMAND cannot be empty").into());
        }
        Ok(Self {
            kind: OfficerAuthenticatorKind::External { command },
        })
    }

    fn authenticate(&self) -> AppResult<Option<String>> {
        match &self.kind {
            #[cfg(debug_assertions)]
            OfficerAuthenticatorKind::Development { authorized } => {
                Ok(authorized.then(|| "development-officer".to_string()))
            }
            OfficerAuthenticatorKind::External { command } => {
                let output = Command::new(command)
                    .arg("--authenticate-oat-recovery")
                    .output()?;
                if !output.status.success() {
                    return Ok(None);
                }
                let identity = String::from_utf8(output.stdout).map_err(|_| {
                    io::Error::other("officer authenticator returned invalid UTF-8")
                })?;
                let identity = identity.trim();
                if identity.is_empty() || identity.len() > 256 {
                    return Ok(None);
                }
                Ok(Some(identity.to_string()))
            }
        }
    }
}

// PRODUCTION REQUIREMENT:
// Replace this prototype mechanism with strong officer authentication, authorization,
// RBAC/ABAC as appropriate, hardware-backed credentials, and real identity verification.
pub fn authorize_recovery(
    keys: &KeySet,
    authenticator: &OfficerAuthenticator,
    identity_confirmation: &str,
    timestamp: i64,
) -> AppResult<Option<RecoveryAuthorization>> {
    if identity_confirmation != "VERIFIED" {
        return Ok(None);
    }
    let Some(officer_identity) = authenticator.authenticate()? else {
        return Ok(None);
    };
    let canonical = format!("RECOVERY_AUTHORIZATION/v1|{timestamp}|{officer_identity}");
    Ok(Some(RecoveryAuthorization {
        issued_at: timestamp,
        officer_identity,
        proof: hmac_bytes(&keys.audit, canonical.as_bytes()),
    }))
}

fn valid_recovery_authorization(
    keys: &KeySet,
    authorization: &RecoveryAuthorization,
    timestamp: i64,
) -> bool {
    if timestamp < authorization.issued_at || timestamp - authorization.issued_at > 300 {
        return false;
    }
    let canonical = format!(
        "RECOVERY_AUTHORIZATION/v1|{}|{}",
        authorization.issued_at, authorization.officer_identity
    );
    let mut mac = HmacSha256::new_from_slice(&keys.audit).expect("valid HMAC key");
    mac.update(canonical.as_bytes());
    mac.verify_slice(&authorization.proof).is_ok()
}

pub struct RecoveryRequest<'a> {
    oat_id: &'a str,
    recovery_key: &'a str,
    new_code: &'a str,
    timestamp: i64,
}

impl<'a> RecoveryRequest<'a> {
    pub fn new(oat_id: &'a str, recovery_key: &'a str, new_code: &'a str, timestamp: i64) -> Self {
        Self {
            oat_id,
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
    authorization: &RecoveryAuthorization,
    request: &RecoveryRequest<'_>,
) -> AppResult<Option<RecoveryOutput>> {
    let RecoveryRequest {
        oat_id,
        recovery_key,
        new_code,
        timestamp,
    } = request;
    let timestamp = *timestamp;
    let id_input = if oat_id.len() <= OAT_ID_LENGTH {
        *oat_id
    } else {
        DUMMY_ID
    };
    let recovery_input = if recovery_key.len() <= RECOVERY_KEY_LENGTH {
        *recovery_key
    } else {
        ""
    };
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !valid_recovery_authorization(keys, authorization, timestamp) {
        append_audit(&tx, keys, None, "recovery_failed", timestamp)?;
        tx.commit()?;
        return Ok(None);
    }
    let officer = Some(authorization.officer_identity.as_str());
    append_audit_with_officer(&tx, keys, None, officer, "recovery_started", timestamp)?;
    append_audit_with_officer(
        &tx,
        keys,
        None,
        officer,
        "recovery_identity_verified",
        timestamp,
    )?;
    let mut user = None;
    for candidate in keys.accepted() {
        let id_fp = fingerprint(&candidate.id_fingerprint, id_input);
        user = tx.query_row("SELECT user_internal_id,id_hash,id_key_version,recovery_failed_attempts,recovery_throttle_until FROM users WHERE id_fingerprint=?1",[&id_fp],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?,r.get::<_,Option<i64>>(4)?))).optional()?;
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
    let (user_id, id_hash, id_version, failures, throttle) =
        user.as_ref().map_or((0, &dummy.id_hash, 0, 0, None), |u| {
            (u.0, &u.1, u.2, u.3, u.4)
        });
    let (recovery_id, recovery_hash, recovery_version, status) = recovery
        .as_ref()
        .map_or((0, &dummy.recovery_hash, 0, "revoked"), |r| {
            (r.0, &r.1, r.2, r.3.as_str())
        });
    let id_keys = keys.for_version(id_version).unwrap_or(keys);
    let recovery_keys = keys.for_version(recovery_version).unwrap_or(keys);
    let id_ok = verify_secret(id_input, &id_keys.id_pepper, id_hash)
        && keys.for_version(id_version).is_some()
        && validate_generated_credential(oat_id, OAT_ID_LENGTH);
    let recovery_ok = verify_secret(
        recovery_input,
        &recovery_keys.recovery_pepper,
        recovery_hash,
    ) && keys.for_version(recovery_version).is_some()
        && status == "active"
        && validate_generated_credential(recovery_key, RECOVERY_KEY_LENGTH);
    let throttled = throttle.is_some_and(|until| until > timestamp);
    if user.is_none() || !id_ok || !recovery_ok || throttled || !validate_code(new_code) {
        if user.is_some() && !throttled {
            let next = failures + 1;
            let delay = throttle_delay(next);
            tx.execute("UPDATE users SET recovery_failed_attempts=?1,recovery_throttle_until=?2 WHERE user_internal_id=?3",params![next,timestamp+delay,user_id])?;
            if delay == MAX_THROTTLE_SECONDS {
                append_audit_with_officer(
                    &tx,
                    keys,
                    Some(user_id),
                    officer,
                    "recovery_throttle_maximum",
                    timestamp,
                )?;
            }
        }
        append_audit_with_officer(
            &tx,
            keys,
            user.as_ref().map(|_| user_id),
            officer,
            "recovery_failed",
            timestamp,
        )?;
        tx.commit()?;
        return Ok(None);
    }
    append_audit_with_officer(
        &tx,
        keys,
        Some(user_id),
        officer,
        "recovery_authorized",
        timestamp,
    )?;
    let new_security_key = generate_security_key();
    let new_recovery_key = generate_recovery_key();
    let code_hash = hash_secret(new_code, &keys.code_pepper).map_err(io::Error::other)?;
    let key_hash = hash_secret(&new_security_key, &keys.key_pepper).map_err(io::Error::other)?;
    let key_fp = fingerprint(&keys.key_fingerprint, &new_security_key);
    let new_recovery_hash =
        hash_secret(&new_recovery_key, &keys.recovery_pepper).map_err(io::Error::other)?;
    let new_recovery_fp = fingerprint(&keys.recovery_fingerprint, &new_recovery_key);
    tx.execute("UPDATE security_keys SET status='banned',banned_at=CURRENT_TIMESTAMP WHERE user_internal_id=?1 AND status='active'",[user_id])?;
    append_audit_with_officer(
        &tx,
        keys,
        Some(user_id),
        officer,
        "security_keys_revoked_for_recovery",
        timestamp,
    )?;
    tx.execute("UPDATE users SET security_code_hash=?1,security_code_key_version=?2,failed_auth_attempts=0,throttle_until=NULL,recovery_failed_attempts=0,recovery_throttle_until=NULL WHERE user_internal_id=?3",params![code_hash,keys.version,user_id])?;
    append_audit_with_officer(
        &tx,
        keys,
        Some(user_id),
        officer,
        "security_code_replaced_for_recovery",
        timestamp,
    )?;
    tx.execute("INSERT INTO security_keys(user_internal_id,security_key_hash,security_key_fingerprint,security_key_key_version)VALUES(?1,?2,?3,?4)",params![user_id,key_hash,key_fp,keys.version])?;
    tx.execute("UPDATE recovery_credentials SET status='revoked',revoked_at=CURRENT_TIMESTAMP WHERE recovery_internal_id=?1 AND status='active'",[recovery_id])?;
    tx.execute("INSERT INTO recovery_credentials(user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version)VALUES(?1,?2,?3,?4)",params![user_id,new_recovery_hash,new_recovery_fp,keys.version])?;
    append_audit_with_officer(
        &tx,
        keys,
        Some(user_id),
        officer,
        "recovery_key_rotated",
        timestamp,
    )?;
    append_audit_with_officer(
        &tx,
        keys,
        Some(user_id),
        officer,
        "account_recovered",
        timestamp,
    )?;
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

/// Narrow entry points used only by the cargo-fuzz package. They expose no key material and use
/// an isolated, deterministic test master secret rather than deployment secrets.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    use super::*;

    pub fn validate_inputs(
        id: &str,
        code: &str,
        security_key: &str,
        recovery_key: &str,
    ) -> [bool; 4] {
        [
            validate_generated_credential(id, OAT_ID_LENGTH),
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
            request.oat_id.len(),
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

    pub fn exercise_audit_fields(event: &str, officer: Option<&str>, timestamp: i64) -> bool {
        if event.len() > 4096 || officer.is_some_and(|value| value.len() > 4096) {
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
        if append_audit_with_officer(&tx, &keys, None, officer, event, timestamp).is_err()
            || tx.commit().is_err()
        {
            return false;
        }
        verify_audit_chain(&db, &keys).unwrap_or(false)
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
        oat_id: &str,
        code: &str,
        security_key: &str,
    ) -> (i64, i64) {
        let rh = hash_secret(oat_id, &k.id_pepper).unwrap();
        let rf = fingerprint(&k.id_fingerprint, oat_id);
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
        authorization: &RecoveryAuthorization,
        credentials: (&str, &str, &str),
        timestamp: i64,
    ) -> AppResult<Option<RecoveryOutput>> {
        let request = RecoveryRequest::new(credentials.0, credentials.1, credentials.2, timestamp);
        recover_account(d, k, dummy, authorization, &request)
    }
    #[test]
    fn generated_credentials_have_exact_lengths_and_approved_characters() {
        let id = generate_oat_id();
        let key = generate_security_key();
        let recovery = generate_recovery_key();
        assert!(validate_generated_credential(&id, OAT_ID_LENGTH));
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
            .take(OAT_ID_LENGTH)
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
        assert!(validate_generated_credential(&valid_id, OAT_ID_LENGTH));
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
        let other_id = "4".repeat(OAT_ID_LENGTH);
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
        let officer = OfficerAuthenticator::development("OAT-OFFICE-PROTOTYPE");
        let authorization = authorize_recovery(&k, &officer, "VERIFIED", 100)
            .unwrap()
            .unwrap();
        let mut d = db();
        let (user, old_key_id) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let old_recovery = "3".repeat(RECOVERY_KEY_LENGTH);
        insert_recovery(&d, &k, user, &old_recovery);
        let wrong = "4".repeat(RECOVERY_KEY_LENGTH);
        assert!(
            recover_for_test(
                &mut d,
                &k,
                &dummy,
                &authorization,
                (DUMMY_ID, &wrong, "111111111"),
                100
            )
            .unwrap()
            .is_none()
        );
        assert!(
            recover_for_test(
                &mut d,
                &k,
                &dummy,
                &authorization,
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
            &authorization,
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
                &authorization,
                (DUMMY_ID, &old_recovery, "222222222"),
                104
            )
            .unwrap()
            .is_none()
        );
        assert!(verify_audit_chain(&d, &k).unwrap());
        let officer: String = d
            .query_row(
                "SELECT officer_identity FROM audit_events WHERE event_type='account_recovered'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(officer, "development-officer");
        let audit_text: String = d.query_row(
            "SELECT GROUP_CONCAT(event_type || COALESCE(officer_identity,''), '|') FROM audit_events",
            [],
            |r| r.get(0),
        ).unwrap();
        assert!(!audit_text.contains(DUMMY_ID));
        assert!(!audit_text.contains(&old_recovery));
    }

    #[test]
    fn recovery_rejects_every_nonstandard_length_including_old_format() {
        let k = keys();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (user, _) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let officer = OfficerAuthenticator::development("OAT-OFFICE-PROTOTYPE");
        for (index, length) in [76, 78, 10_000 - 1].into_iter().enumerate() {
            let invalid = "7".repeat(length);
            let hash = hash_secret(&invalid, &k.recovery_pepper).unwrap();
            let fp = fingerprint(&k.recovery_fingerprint, &invalid);
            d.execute("INSERT INTO recovery_credentials(user_internal_id,recovery_key_hash,recovery_key_fingerprint,recovery_key_key_version,status)VALUES(?1,?2,?3,1,'active')",params![user,hash,fp]).unwrap();
            let authorization =
                authorize_recovery(&k, &officer, "VERIFIED", 100 + (index as i64) * 2)
                    .unwrap()
                    .unwrap();
            let request =
                RecoveryRequest::new(DUMMY_ID, &invalid, "111111111", 100 + (index as i64) * 2);
            assert!(
                recover_account(&mut d, &k, &dummy, &authorization, &request)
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
    fn recovery_authorization_requires_officer_token_and_verified_marker() {
        let k = keys();
        let invalid = OfficerAuthenticator::development("wrong");
        assert!(
            authorize_recovery(&k, &invalid, "VERIFIED", 100)
                .unwrap()
                .is_none()
        );
        let officer = OfficerAuthenticator::development("OAT-OFFICE-PROTOTYPE");
        assert!(authorize_recovery(&k, &officer, "", 100).unwrap().is_none());
        let authorization = authorize_recovery(&k, &officer, "VERIFIED", 100)
            .unwrap()
            .unwrap();
        let dummy = create_dummy_hashes(&k).unwrap();
        let mut d = db();
        let (user, _) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let recovery = "3".repeat(RECOVERY_KEY_LENGTH);
        insert_recovery(&d, &k, user, &recovery);
        assert!(
            recover_for_test(
                &mut d,
                &k,
                &dummy,
                &authorization,
                (DUMMY_ID, &recovery, "111111111"),
                401
            )
            .unwrap()
            .is_none()
        );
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
        )
    }
    #[test]
    fn schema_constraints_sequences_and_foreign_keys() {
        let k = keys();
        let mut d = db();
        let (u, k1) = insert_user(&mut d, &k, DUMMY_ID, DUMMY_CODE, DUMMY_SECURITY_KEY);
        let r = generate_oat_id();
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
                0 => c.id = "1".repeat(OAT_ID_LENGTH),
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
        let other_id = "2".repeat(OAT_ID_LENGTH);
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
            "UPDATE audit_events SET officer_identity='forged' WHERE event_type='account_deleted'",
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
        {
            let tx = d.transaction().unwrap();
            append_audit(&tx, &current, Some(user), "new-version-event", 101).unwrap();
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
        let officer = OfficerAuthenticator::development("OAT-OFFICE-PROTOTYPE");
        let authorization = authorize_recovery(&k, &officer, "VERIFIED", 100)
            .unwrap()
            .unwrap();
        assert!(
            recover_for_test(
                &mut d,
                &k,
                &dummy,
                &authorization,
                (DUMMY_ID, &recovery, "222222222"),
                101
            )
            .is_err()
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
            std::env::temp_dir().join(format!("oat-audit-{}-{}.db", std::process::id(), now()));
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
        let path = std::env::temp_dir().join(format!(
            "oat-auth-stress-{}-{}.db",
            std::process::id(),
            now()
        ));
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
    fn v7_audit_migration_preserves_chain_and_removes_mutating_foreign_key() {
        let k = keys();
        let mut d = db();
        {
            let tx = d.transaction().unwrap();
            append_audit(&tx, &k, None, "before-v8", 1).unwrap();
            tx.commit().unwrap();
        }
        d.execute_batch(
            "ALTER TABLE audit_events RENAME TO audit_events_v8_fixture;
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
             SELECT event_id,user_internal_id,event_type,officer_identity,timestamp,previous_event_mac,event_mac
             FROM audit_events_v8_fixture;
             DROP TABLE audit_events_v8_fixture;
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
