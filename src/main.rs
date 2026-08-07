use argon2::{
    password_hash::{
        rand_core::OsRng,
        PasswordHash,
        PasswordHasher,
        PasswordVerifier,
        SaltString,
    },
    Argon2,
};

use rand::RngCore;

use rusqlite::{
    params,
    Connection,
    Error,
};

use sha2::{
    Digest,
    Sha256,
};

use std::io::{
    self,
    Write,
};

const SECURITY_CODE_LENGTH: usize = 7;
const RANDOM_STRING_BYTES: usize = 32;
const KEY_SECRET_BYTES: usize = 32;

fn create_database(
    database: &Connection,
) -> rusqlite::Result<()> {
    database.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            serial_number INTEGER PRIMARY KEY AUTOINCREMENT,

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
        "
    )?;

    Ok(())
}
fn read_input(prompt: &str) -> io::Result<String> {
    print!("{}", prompt);
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;

    Ok(input.trim().to_string())
}

fn validate_security_code(
    code: &str,
) -> bool {
    code.len() == SECURITY_CODE_LENGTH
        && code
            .chars()
            .all(|character| character.is_ascii_digit())
}

fn hash_security_code(
    code: &str,
) -> Result<String, String> {
    let salt =
        SaltString::generate(&mut OsRng);

    Argon2::default()
        .hash_password(
            code.as_bytes(),
            &salt,
        )
        .map(|hash| hash.to_string())
        .map_err(|error| error.to_string())
}

fn verify_security_code(
    code: &str,
    stored_hash: &str,
) -> bool {
    let hash =
        match PasswordHash::new(stored_hash) {
            Ok(hash) => hash,
            Err(_) => return false,
        };

    Argon2::default()
        .verify_password(
            code.as_bytes(),
            &hash,
        )
        .is_ok()
}

fn generate_random_string() -> String {
    let mut bytes =
        [0u8; RANDOM_STRING_BYTES];

    rand::rngs::OsRng
        .fill_bytes(&mut bytes);

    hex::encode(bytes)
}

fn generate_key_secret() -> String {
    let mut bytes =
        [0u8; KEY_SECRET_BYTES];

    rand::rngs::OsRng
        .fill_bytes(&mut bytes);

    hex::encode(bytes)
}

fn hash_key_secret(
    secret: &str,
) -> String {
    let mut hasher =
        Sha256::new();

    hasher.update(secret.as_bytes());

    hex::encode(hasher.finalize())
}

fn generate_unique_random_string(
    database: &Connection,
) -> rusqlite::Result<String> {
    loop {
        let random_string =
            generate_random_string();

        let result =
            database.query_row(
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

fn generate_unique_key_secret(
    database: &Connection,
) -> rusqlite::Result<String> {
    loop {
        let secret =
            generate_key_secret();

        let hash =
            hash_key_secret(&secret);

        let result =
            database.query_row(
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
fn register(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {

    println!();
    println!("=== REGISTER ===");

    let security_code =
        rpassword::prompt_password(
            "Enter your 7-digit security code: "
        )?;

    if !validate_security_code(&security_code) {
        println!("Invalid security code.");
        return Ok(());
    }

    let security_code_hash =
        hash_security_code(&security_code)
            .map_err(io::Error::other)?;

    let random_string =
        generate_unique_random_string(database)?;

    database.execute(
        "
        INSERT INTO users (
            random_string,
            security_code_hash
        )
        VALUES (?1, ?2)
        ",
        params![
            random_string,
            security_code_hash
        ],
    )?;

    let serial_number =
        database.last_insert_rowid();

    let key_secret =
        generate_unique_key_secret(database)?;

    let key_secret_hash =
        hash_key_secret(&key_secret);

    database.execute(
        "
        INSERT INTO security_keys (
            user_serial_number,
            key_secret_hash
        )
        VALUES (?1, ?2)
        ",
        params![
            serial_number,
            key_secret_hash
        ],
    )?;

    let key_serial_number =
        database.last_insert_rowid();

    println!();
    println!("==============================");
    println!("Registration Successful");
    println!("==============================");

    println!(
        "Serial Number: {}",
        serial_number
    );

    println!(
        "Random String: {}",
        random_string
    );

    println!(
        "Security Key Serial Number: {}",
        key_serial_number
    );

    println!(
        "Security Key Secret: {}",
        key_secret
    );

    println!();

    Ok(())
}
fn login(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {

    println!();
    println!("=== LOGIN ===");

    let serial_number: i64 =
        read_input("Serial Number: ")?
            .parse()?;

    let random_string =
        read_input("Random String: ")?;

    let key_serial_number: i64 =
        read_input("Security Key Serial Number: ")?
            .parse()?;

    let key_secret =
        rpassword::prompt_password(
            "Security Key Secret: "
        )?;

    let security_code =
        rpassword::prompt_password(
            "7-digit Security Code: "
        )?;

    let result =
        database.query_row(
            "
            SELECT
                users.security_code_hash,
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
            params![
                serial_number,
                random_string,
                key_serial_number
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        );

    let (
        stored_security_code_hash,
        stored_key_secret_hash,
        status,
    ) = match result {

        Ok(values) => values,

        Err(Error::QueryReturnedNoRows) => {
            println!("Login failed.");
            return Ok(());
        }

        Err(error) => {
            return Err(error.into());
        }
    };

    if status != "active" {
        println!("Security key is banned.");
        return Ok(());
    }

    if !verify_security_code(
        &security_code,
        &stored_security_code_hash,
    ) {
        println!("Login failed.");
        return Ok(());
    }

    if hash_key_secret(&key_secret)
        != stored_key_secret_hash
    {
        println!("Login failed.");
        return Ok(());
    }

    println!();
    println!("==============================");
    println!("LOGIN SUCCESSFUL");
    println!("==============================");

    println!("Serial Number: {}", serial_number);
    println!("Random String: {}", random_string);
    println!("Security Key Serial Number: {}", key_serial_number);

    Ok(())
}
fn create_security_key(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {

    let serial_number: i64 =
        read_input("User Serial Number: ")?
            .parse()?;

    let random_string =
        read_input("User Random String: ")?;

    let key_serial_number: i64 =
        read_input("Existing Security Key Serial Number: ")?
            .parse()?;

    let key_secret =
        rpassword::prompt_password(
            "Existing Security Key Secret: "
        )?;

    let security_code =
        rpassword::prompt_password(
            "7-digit Security Code: "
        )?;

    if !validate_security_code(&security_code) {
        println!("Verification failed.");
        return Ok(());
    }

    let result =
        database.query_row(
            "
            SELECT
                users.security_code_hash,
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
            params![
                serial_number,
                random_string,
                key_serial_number
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        );

    let (
        stored_security_code_hash,
        stored_key_secret_hash,
        status,
    ) = match result {

        Ok(values) => values,

        Err(Error::QueryReturnedNoRows) => {
            println!("Verification failed.");
            return Ok(());
        }

        Err(error) => {
            return Err(error.into());
        }
    };

    if status != "active" {
        println!("Verification failed.");
        return Ok(());
    }

    if !verify_security_code(
        &security_code,
        &stored_security_code_hash,
    ) {
        println!("Verification failed.");
        return Ok(());
    }

    if hash_key_secret(&key_secret)
        != stored_key_secret_hash
    {
        println!("Verification failed.");
        return Ok(());
    }

    let new_key_secret =
        generate_unique_key_secret(database)?;

    let new_key_secret_hash =
        hash_key_secret(&new_key_secret);

    database.execute(
        "
        INSERT INTO security_keys (
            user_serial_number,
            key_secret_hash,
            status
        )
        VALUES (?1, ?2, 'active')
        ",
        params![
            serial_number,
            new_key_secret_hash
        ],
    )?;

    let new_key_serial_number =
        database.last_insert_rowid();

    println!(
        "New Security Key Serial Number: {}",
        new_key_serial_number
    );

    println!(
        "New Security Key Secret: {}",
        new_key_secret
    );

    Ok(())
}
fn ban_security_key(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {

    println!();
    println!("=== BAN SECURITY KEY ===");

    let serial_number: i64 =
        read_input("Serial Number: ")?
            .parse()?;

    let random_string =
        read_input("Random String: ")?;

    let key_serial_number: i64 =
        read_input("Security Key Serial Number: ")?
            .parse()?;

    let key_secret =
        rpassword::prompt_password(
            "Security Key Secret: "
        )?;

    let security_code =
        rpassword::prompt_password(
            "7-digit Security Code: "
        )?;

    let result =
        database.query_row(
            "
            SELECT
                users.security_code_hash,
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
            params![
                serial_number,
                random_string,
                key_serial_number
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        );

    let (
        stored_security_code_hash,
        stored_key_secret_hash,
        status,
    ) = match result {

        Ok(values) => values,

        Err(Error::QueryReturnedNoRows) => {
            println!("Security key not found.");
            return Ok(());
        }

        Err(error) => {
            return Err(error.into());
        }
    };

    if status != "active" {
        println!("Security key is already banned.");
        return Ok(());
    }

    if !verify_security_code(
        &security_code,
        &stored_security_code_hash,
    ) {
        println!("Verification failed.");
        return Ok(());
    }

    if hash_key_secret(&key_secret)
        != stored_key_secret_hash
    {
        println!("Verification failed.");
        return Ok(());
    }

    database.execute(
        "
        UPDATE security_keys
        SET status = 'banned'
        WHERE key_serial_number = ?1
        ",
        params![key_serial_number],
    )?;

    println!();
    println!("==============================");
    println!("Security Key Banned");
    println!("==============================");

    Ok(())
}
fn menu(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {

    loop {

        println!();
        println!("==============================");
        println!("        OAT AUTH");
        println!("==============================");
        println!("1. Register");
        println!("2. Login");
        println!("3. Create Security Key");
        println!("4. Ban Security Key");
        println!("5. Delete Account");
        println!("6. Exit");

        let choice =
            read_input("Select: ")?;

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
        delete_account(database)?;
    }

    "6" => {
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

    let database =
        Connection::open("auth.db")?;

    create_database(&database)?;

    menu(&database)?;

    Ok(())
}

fn delete_account(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {

    println!();
    println!("=== DELETE ACCOUNT ===");

    let serial_number: i64 =
        read_input("Serial Number: ")?
            .parse()?;

    let random_string =
        read_input("Random String: ")?;

    let key_serial_number: i64 =
        read_input("Security Key Serial Number: ")?
            .parse()?;

    let key_secret =
        rpassword::prompt_password(
            "Security Key Secret: "
        )?;

    let security_code =
        rpassword::prompt_password(
            "7-digit Security Code: "
        )?;

    let result =
        database.query_row(
            "
            SELECT
                users.security_code_hash,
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
            params![
                serial_number,
                random_string,
                key_serial_number
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        );

    let (
        stored_security_code_hash,
        stored_key_secret_hash,
        status,
    ) = match result {

        Ok(values) => values,

        Err(Error::QueryReturnedNoRows) => {
            println!("Verification failed.");
            return Ok(());
        }

        Err(error) => {
            return Err(error.into());
        }
    };

    if status != "active" {
        println!("Verification failed.");
        return Ok(());
    }

    if !verify_security_code(
        &security_code,
        &stored_security_code_hash,
    ) {
        println!("Verification failed.");
        return Ok(());
    }

    if hash_key_secret(&key_secret)
        != stored_key_secret_hash
    {
        println!("Verification failed.");
        return Ok(());
    }

    database.execute(
        "
        DELETE FROM security_keys
        WHERE user_serial_number = ?1
        ",
        params![serial_number],
    )?;

    database.execute(
        "
        DELETE FROM users
        WHERE serial_number = ?1
        ",
        params![serial_number],
    )?;

    println!();
    println!("==============================");
    println!("Account Deleted Successfully");
    println!("==============================");

    Ok(())
}
