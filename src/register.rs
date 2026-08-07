use argon2::{
    password_hash::{
        rand_core::OsRng,
        PasswordHasher,
        SaltString,
    },
    Argon2,
};

use rand::RngCore;
use rusqlite::{params, Connection, Error};
use std::io;

const SECURITY_CODE_LENGTH: usize = 7;
const RANDOM_STRING_BYTES: usize = 32;

pub struct RegistrationResult {
    pub serial_number: i64,
    pub random_string: String,
}

pub fn create_database(
    database: &Connection,
) -> rusqlite::Result<()> {
    database.execute(
        "
        CREATE TABLE IF NOT EXISTS users (
            serial_number INTEGER PRIMARY KEY AUTOINCREMENT,
            random_string TEXT NOT NULL UNIQUE,
            user_id TEXT UNIQUE,
            security_code_hash TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        ",
        [],
    )?;

    Ok(())
}

pub fn register_identity(
    database: &Connection,
) -> Result<RegistrationResult, Box<dyn std::error::Error>> {
    let security_code =
        rpassword::prompt_password(
            "Enter your 7-digit security code: "
        )?;

    if !validate_security_code(&security_code) {
        return Err(
            io::Error::other(
                "Security code must be exactly 7 digits."
            )
            .into()
        );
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

    Ok(RegistrationResult {
        serial_number,
        random_string,
    })
}

fn validate_security_code(
    code: &str,
) -> bool {
    code.len() == SECURITY_CODE_LENGTH
        && code
            .chars()
            .all(|character| {
                character.is_ascii_digit()
            })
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

fn generate_random_string() -> String {
    let mut bytes =
        [0u8; RANDOM_STRING_BYTES];

    rand::rngs::OsRng
        .fill_bytes(&mut bytes);

    hex::encode(bytes)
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