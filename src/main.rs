use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};

use rand::RngCore;

use rusqlite::{Connection, Error, ErrorCode, params};

use sha2::{Digest, Sha256};

use std::io::{self, Write};

const SECURITY_CODE_LENGTH: usize = 7;
const RANDOM_STRING_BYTES: usize = 32;
const KEY_SECRET_BYTES: usize = 32;

fn create_database(database: &Connection) -> rusqlite::Result<()> {
    database.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            serial_number INTEGER PRIMARY KEY,

            random_string TEXT NOT NULL UNIQUE,

            security_code_hash TEXT NOT NULL,

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS security_keys (
            key_serial_number INTEGER PRIMARY KEY AUTOINCREMENT,

            user_serial_number INTEGER NOT NULL,

            key_secret_hash TEXT NOT NULL UNIQUE,

            status TEXT NOT NULL
                DEFAULT 'active',

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(user_serial_number)
                REFERENCES users(serial_number)
        );
        ",
    )?;

    let users_table_sql: String = database.query_row(
        "
        SELECT sql
        FROM sqlite_master
        WHERE type = 'table'
          AND name = 'users'
        ",
        [],
        |row| row.get(0),
    )?;

    if users_table_sql.contains("serial_number INTEGER PRIMARY KEY AUTOINCREMENT")
        || users_table_sql.contains("security_code_fingerprint")
    {
        database.execute_batch(
            "
            PRAGMA foreign_keys = OFF;

            BEGIN IMMEDIATE;

            CREATE TABLE users_without_autoincrement (
                serial_number INTEGER PRIMARY KEY,
                random_string TEXT NOT NULL UNIQUE,
                security_code_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP
            );

            INSERT INTO users_without_autoincrement (
                serial_number,
                random_string,
                security_code_hash,
                created_at
            )
            SELECT
                serial_number,
                random_string,
                security_code_hash,
                created_at
            FROM users;

            DROP TABLE users;

            ALTER TABLE users_without_autoincrement
            RENAME TO users;

            COMMIT;

            PRAGMA foreign_keys = ON;
            ",
        )?;
    }

    database.execute_batch("PRAGMA foreign_keys = ON;")?;

    Ok(())
}

fn read_input(prompt: &str) -> io::Result<String> {
    print!("{}", prompt);
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;

    Ok(input.trim().to_string())
}

fn read_positive_number(
    prompt: &str,
    description: &str,
) -> Result<Option<i64>, Box<dyn std::error::Error>> {
    let input = read_input(prompt)?;

    match input.parse::<i64>() {
        Ok(number) if number > 0 => Ok(Some(number)),

        _ => {
            println!("{} must be a positive integer.", description);
            Ok(None)
        }
    }
}

struct AuthenticatedUser {
    serial_number: i64,
    random_string: String,
    security_code_hash: String,
    account_created: String,
    authenticating_key_serial_number: i64,
}

fn authenticate_user(
    database: &Connection,
) -> Result<Option<AuthenticatedUser>, Box<dyn std::error::Error>> {
    let Some(serial_number) = read_positive_number("Serial Number: ", "Serial number")? else {
        return Ok(None);
    };

    let random_string = read_input("Random String: ")?;

    let security_code = rpassword::prompt_password("7-digit Security Code: ")?;

    let Some(key_serial_number) =
        read_positive_number("Security Key Serial Number: ", "Security key serial number")?
    else {
        return Ok(None);
    };

    let key_secret = rpassword::prompt_password("Security Key Secret: ")?;

    if !validate_security_code(&security_code) {
        println!("Authentication failed.");
        return Ok(None);
    }

    let result = database.query_row(
        "
        SELECT
            users.security_code_hash,
            users.created_at,
            security_keys.key_secret_hash,
            security_keys.status

        FROM users

        INNER JOIN security_keys
        ON users.serial_number =
           security_keys.user_serial_number

        WHERE users.serial_number = ?1
          AND users.random_string = ?2
          AND security_keys.key_serial_number = ?3
        ",
        params![serial_number, random_string, key_serial_number],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        },
    );

    let (stored_security_code_hash, account_created, stored_key_secret_hash, status) = match result
    {
        Ok(values) => values,

        Err(Error::QueryReturnedNoRows) => {
            println!("Authentication failed.");
            return Ok(None);
        }

        Err(error) => return Err(error.into()),
    };

    if status != "active"
        || !verify_security_code(&security_code, &stored_security_code_hash)
        || hash_key_secret(&key_secret) != stored_key_secret_hash
    {
        println!("Authentication failed.");
        return Ok(None);
    }

    Ok(Some(AuthenticatedUser {
        serial_number,
        random_string,
        security_code_hash: stored_security_code_hash,
        account_created,
        authenticating_key_serial_number: key_serial_number,
    }))
}

fn validate_security_code(code: &str) -> bool {
    code.len() == SECURITY_CODE_LENGTH && code.chars().all(|character| character.is_ascii_digit())
}

fn hash_security_code(code: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);

    Argon2::default()
        .hash_password(code.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| error.to_string())
}

fn is_constraint_violation(error: &Error) -> bool {
    matches!(
        error,
        Error::SqliteFailure(error, _)
            if error.code == ErrorCode::ConstraintViolation
    )
}

fn verify_security_code(code: &str, stored_hash: &str) -> bool {
    let hash = match PasswordHash::new(stored_hash) {
        Ok(hash) => hash,
        Err(_) => return false,
    };

    Argon2::default()
        .verify_password(code.as_bytes(), &hash)
        .is_ok()
}

fn generate_random_string() -> String {
    let mut bytes = [0u8; RANDOM_STRING_BYTES];

    rand::rngs::OsRng.fill_bytes(&mut bytes);

    hex::encode(bytes)
}

fn generate_key_secret() -> String {
    let mut bytes = [0u8; KEY_SECRET_BYTES];

    rand::rngs::OsRng.fill_bytes(&mut bytes);

    hex::encode(bytes)
}

fn hash_key_secret(secret: &str) -> String {
    let mut hasher = Sha256::new();

    hasher.update(secret.as_bytes());

    hex::encode(hasher.finalize())
}

fn generate_unique_random_string(database: &Connection) -> rusqlite::Result<String> {
    loop {
        let random_string = generate_random_string();

        let result = database.query_row(
            "
                SELECT 1
                FROM users
                WHERE random_string = ?1
                ",
            params![random_string],
            |_row| Ok(()),
        );

        match result {
            Err(Error::QueryReturnedNoRows) => {
                return Ok(random_string);
            }

            Ok(_) => continue,

            Err(error) => {
                return Err(error);
            }
        }
    }
}

fn generate_unique_key_secret(database: &Connection) -> rusqlite::Result<String> {
    loop {
        let secret = generate_key_secret();

        let hash = hash_key_secret(&secret);

        let result = database.query_row(
            "
                SELECT 1
                FROM security_keys
                WHERE key_secret_hash = ?1
                ",
            params![hash],
            |_row| Ok(()),
        );

        match result {
            Err(Error::QueryReturnedNoRows) => {
                return Ok(secret);
            }

            Ok(_) => continue,

            Err(error) => {
                return Err(error);
            }
        }
    }
}
fn register(database: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    println!();
    println!("=== REGISTER ===");

    let serial_number = loop {
        let input = read_input("Choose a positive Serial Number: ")?;

        let serial_number = match input.parse::<i64>() {
            Ok(serial_number) if serial_number > 0 => serial_number,

            _ => {
                println!("Serial number must be a positive integer.");
                continue;
            }
        };

        let serial_number_exists = database.query_row(
            "
            SELECT EXISTS(
                SELECT 1
                FROM users
                WHERE serial_number = ?1
            )
            ",
            params![serial_number],
            |row| row.get::<_, bool>(0),
        )?;

        if serial_number_exists {
            println!("Serial number already exists. Choose another one.");
            continue;
        }

        break serial_number;
    };

    let security_code = rpassword::prompt_password("Enter your 7-digit security code: ")?;

    if !validate_security_code(&security_code) {
        println!("Invalid security code.");
        return Ok(());
    }

    let security_code_hash = hash_security_code(&security_code).map_err(io::Error::other)?;

    let random_string = generate_unique_random_string(database)?;

    let key_secret = generate_unique_key_secret(database)?;

    let key_secret_hash = hash_key_secret(&key_secret);

    let transaction = database.transaction()?;

    let result = transaction.execute(
        "
        INSERT INTO users (
            serial_number,
            random_string,
            security_code_hash
        )
        VALUES (?1, ?2, ?3)
        ",
        params![serial_number, random_string, security_code_hash],
    );

    if let Err(error) = result {
        if is_constraint_violation(&error) {
            println!("Serial number already exists. Choose another one.");
            return Ok(());
        }

        return Err(error.into());
    }

    transaction.execute(
        "
        INSERT INTO security_keys (
            user_serial_number,
            key_secret_hash
        )
        VALUES (?1, ?2)
        ",
        params![serial_number, key_secret_hash],
    )?;

    let key_serial_number = transaction.last_insert_rowid();

    transaction.commit()?;

    println!();
    println!("==============================");
    println!("Registration Successful");
    println!("==============================");

    println!("Serial Number: {}", serial_number);

    println!("Random String: {}", random_string);

    println!("Security Key Serial Number: {}", key_serial_number);

    println!("Security Key Secret: {}", key_secret);

    println!();

    Ok(())
}
fn login(database: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    println!();
    println!("=== LOGIN ===");

    let Some(user) = authenticate_user(database)? else {
        return Ok(());
    };

    println!();
    println!("==============================");
    println!("OAT DASHBOARD");
    println!("==============================");

    println!("Serial Number: {}", user.serial_number);
    println!("Random String: {}", user.random_string);
    println!("Account Created: {}", user.account_created);
    println!();
    println!("Security Keys");
    println!("------------------------------");

    let mut statement = database.prepare(
        "
        SELECT
            key_serial_number,
            status,
            created_at
        FROM security_keys
        WHERE user_serial_number = ?1
        ORDER BY key_serial_number
        ",
    )?;

    let keys = statement.query_map(params![user.serial_number], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;

    for key in keys {
        let (key_serial_number, status, created_at) = key?;

        println!("Key Serial Number: {}", key_serial_number);
        println!("Status: {}", status);
        println!("Created At: {}", created_at);
        println!();
    }

    Ok(())
}
fn create_security_key(database: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    println!();
    println!("=== CREATE SECURITY KEY ===");

    let Some(user) = authenticate_user(database)? else {
        return Ok(());
    };

    let new_key_secret = generate_unique_key_secret(database)?;

    let new_key_secret_hash = hash_key_secret(&new_key_secret);

    database.execute(
        "
        INSERT INTO security_keys (
            user_serial_number,
            key_secret_hash,
            status
        )
        VALUES (?1, ?2, 'active')
        ",
        params![user.serial_number, new_key_secret_hash],
    )?;

    let new_key_serial_number = database.last_insert_rowid();

    println!("New Security Key Serial Number: {}", new_key_serial_number);

    println!("New Security Key Secret: {}", new_key_secret);

    Ok(())
}
fn ban_security_key(database: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    println!();
    println!("=== BAN SECURITY KEY ===");

    let Some(user) = authenticate_user(database)? else {
        return Ok(());
    };

    let Some(target_key_serial_number) = read_positive_number(
        "Security Key Serial Number to Ban: ",
        "Security key serial number",
    )?
    else {
        return Ok(());
    };

    if target_key_serial_number == user.authenticating_key_serial_number {
        println!("Authenticate with another active security key before banning this key.");
        return Ok(());
    }

    let transaction = database.transaction()?;

    let target_status = transaction.query_row(
        "
        SELECT status
        FROM security_keys
        WHERE key_serial_number = ?1
          AND user_serial_number = ?2
        ",
        params![target_key_serial_number, user.serial_number],
        |row| row.get::<_, String>(0),
    );

    let target_status = match target_status {
        Ok(status) => status,

        Err(Error::QueryReturnedNoRows) => {
            println!("Security key not found.");
            return Ok(());
        }

        Err(error) => return Err(error.into()),
    };

    if target_status == "banned" {
        println!("Security key is already banned.");
        return Ok(());
    }

    let active_key_count: i64 = transaction.query_row(
        "
        SELECT COUNT(*)
        FROM security_keys
        WHERE user_serial_number = ?1
          AND status = 'active'
        ",
        params![user.serial_number],
        |row| row.get(0),
    )?;

    if active_key_count <= 1 {
        println!("Cannot ban the last active security key.");
        return Ok(());
    }

    transaction.execute(
        "
        UPDATE security_keys
        SET status = 'banned'
        WHERE key_serial_number = ?1
          AND user_serial_number = ?2
          AND status = 'active'
        ",
        params![target_key_serial_number, user.serial_number],
    )?;

    transaction.commit()?;

    println!();
    println!("==============================");
    println!("Security Key Banned");
    println!("==============================");

    Ok(())
}

fn change_security_code(database: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    println!();
    println!("=== CHANGE SECURITY CODE ===");

    let Some(user) = authenticate_user(database)? else {
        return Ok(());
    };

    let new_security_code = rpassword::prompt_password("New 7-digit Security Code: ")?;

    let confirmed_security_code =
        rpassword::prompt_password("Confirm New 7-digit Security Code: ")?;

    if new_security_code != confirmed_security_code {
        println!("Security codes do not match.");
        return Ok(());
    }

    if !validate_security_code(&new_security_code) {
        println!("Invalid security code.");
        return Ok(());
    }

    if verify_security_code(&new_security_code, &user.security_code_hash) {
        println!("New security code must be different.");
        return Ok(());
    }

    let new_security_code_hash =
        hash_security_code(&new_security_code).map_err(io::Error::other)?;

    let transaction = database.transaction()?;

    transaction.execute(
        "
        UPDATE users
        SET security_code_hash = ?1
        WHERE serial_number = ?2
        ",
        params![new_security_code_hash, user.serial_number],
    )?;

    transaction.commit()?;

    println!("Security code changed successfully.");

    Ok(())
}
fn menu(database: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        println!();
        println!("==============================");
        println!("        OAT AUTH");
        println!("==============================");
        println!("1. Register");
        println!("2. Login");
        println!("3. Create Security Key");
        println!("4. Ban Security Key");
        println!("5. Change Security Code");
        println!("6. Delete Account");
        println!("7. Exit");

        let choice = read_input("Select: ")?;

        match choice.as_str() {
            "1" => {
                register(database)?;
            }

            "2" => {
                login(database)?;
            }

            "3" => {
                create_security_key(database)?;
            }

            "4" => {
                ban_security_key(database)?;
            }

            "5" => {
                change_security_code(database)?;
            }

            "6" => {
                delete_account(database)?;
            }

            "7" => {
                println!("Goodbye.");
                break;
            }

            _ => {
                println!("Invalid option.");
            }
        }
    }

    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut database = Connection::open("auth.db")?;

    create_database(&database)?;

    menu(&mut database)?;

    Ok(())
}

fn delete_account(database: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    println!();
    println!("=== DELETE ACCOUNT ===");

    let Some(user) = authenticate_user(database)? else {
        return Ok(());
    };

    let confirmation = read_input("Type DELETE to permanently delete this account: ")?;

    if confirmation != "DELETE" {
        println!("Account deletion cancelled.");
        return Ok(());
    }

    let transaction = database.transaction()?;

    transaction.execute(
        "
        DELETE FROM security_keys
        WHERE user_serial_number = ?1
        ",
        params![user.serial_number],
    )?;

    transaction.execute(
        "
        DELETE FROM users
        WHERE serial_number = ?1
        ",
        params![user.serial_number],
    )?;

    transaction.commit()?;

    println!();
    println!("==============================");
    println!("Account Deleted Successfully");
    println!("==============================");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_code_requires_exactly_seven_ascii_digits() {
        assert!(validate_security_code("1234567"));
        assert!(validate_security_code("0000000"));
        assert!(!validate_security_code("123456"));
        assert!(!validate_security_code("12345678"));
        assert!(!validate_security_code("123456a"));
        assert!(!validate_security_code("１２３４５６７"));
    }

    #[test]
    fn security_code_hash_verifies_only_the_original_code() {
        let hash = hash_security_code("1234567").expect("hashing should succeed");

        assert!(verify_security_code("1234567", &hash));
        assert!(!verify_security_code("7654321", &hash));
        assert!(!verify_security_code("1234567", "invalid hash"));
    }

    #[test]
    fn security_code_hashes_use_fresh_salts() {
        let first_hash = hash_security_code("1234567").expect("hashing should succeed");
        let second_hash = hash_security_code("1234567").expect("hashing should succeed");

        assert_ne!(first_hash, second_hash);
        assert!(verify_security_code("1234567", &first_hash));
        assert!(verify_security_code("1234567", &second_hash));
    }

    #[test]
    fn key_secret_hash_is_deterministic_and_sensitive_to_input() {
        let first_hash = hash_key_secret("key-secret");
        let second_hash = hash_key_secret("key-secret");
        let different_hash = hash_key_secret("different-secret");

        assert_eq!(first_hash, second_hash);
        assert_ne!(first_hash, different_hash);
        assert_eq!(first_hash.len(), 64);
    }

    #[test]
    fn generated_credentials_have_expected_lengths() {
        assert_eq!(generate_random_string().len(), RANDOM_STRING_BYTES * 2);
        assert_eq!(generate_key_secret().len(), KEY_SECRET_BYTES * 2);
    }

    #[test]
    fn database_schema_enables_foreign_keys() {
        let database = Connection::open_in_memory().expect("database should open");

        create_database(&database).expect("schema should be created");

        let foreign_keys_enabled: i64 = database
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .expect("foreign-key state should be readable");

        assert_eq!(foreign_keys_enabled, 1);
    }

    #[test]
    fn users_schema_uses_manual_serial_numbers() {
        let database = Connection::open_in_memory().expect("database should open");

        create_database(&database).expect("schema should be created");

        let schema: String = database
            .query_row(
                "
                SELECT sql
                FROM sqlite_master
                WHERE type = 'table'
                  AND name = 'users'
                ",
                [],
                |row| row.get(0),
            )
            .expect("users schema should exist");

        assert!(!schema.contains("AUTOINCREMENT"));
        assert!(!schema.contains("security_code_fingerprint"));
    }

    #[test]
    fn legacy_schema_migration_preserves_users_and_keys() {
        let database = Connection::open_in_memory().expect("database should open");

        database
            .execute_batch(
                "
                CREATE TABLE users (
                    serial_number INTEGER PRIMARY KEY AUTOINCREMENT,
                    random_string TEXT NOT NULL UNIQUE,
                    security_code_hash TEXT NOT NULL,
                    security_code_fingerprint TEXT UNIQUE,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE security_keys (
                    key_serial_number INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_serial_number INTEGER NOT NULL,
                    key_secret_hash TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(user_serial_number)
                        REFERENCES users(serial_number)
                );

                INSERT INTO users (
                    serial_number,
                    random_string,
                    security_code_hash,
                    security_code_fingerprint,
                    created_at
                )
                VALUES (42, 'random', 'argon2-hash', 'old-fingerprint', 'created');

                INSERT INTO security_keys (
                    key_serial_number,
                    user_serial_number,
                    key_secret_hash,
                    status,
                    created_at
                )
                VALUES (7, 42, 'key-hash', 'active', 'created');
                ",
            )
            .expect("legacy schema should be created");

        create_database(&database).expect("migration should succeed");

        let user_count: i64 = database
            .query_row(
                "SELECT COUNT(*) FROM users WHERE serial_number = 42",
                [],
                |row| row.get(0),
            )
            .expect("user should remain");

        let key_count: i64 = database
            .query_row(
                "
                SELECT COUNT(*)
                FROM security_keys
                WHERE key_serial_number = 7
                  AND user_serial_number = 42
                ",
                [],
                |row| row.get(0),
            )
            .expect("key should remain linked");

        assert_eq!(user_count, 1);
        assert_eq!(key_count, 1);
    }
}
