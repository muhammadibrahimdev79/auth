use argon2::{
    password_hash::{
        PasswordHash,
        PasswordVerifier,
    },
    Argon2,
};

use rand::RngCore;
use rusqlite::{params, Connection, Error};
use sha2::{Digest, Sha256};
use std::io::{self, Write};

const KEY_SECRET_BYTES: usize = 32;

pub struct SecurityKey {
    pub key_serial_number: i64,
    pub user_random_string: String,
    pub key_secret: String,
}

pub fn create_security_key_table(
    database: &Connection,
) -> rusqlite::Result<()> {
    database.execute(
        "
        CREATE TABLE IF NOT EXISTS security_keys (
            key_serial_number INTEGER PRIMARY KEY AUTOINCREMENT,

            user_serial_number INTEGER NOT NULL,

            key_secret_hash TEXT NOT NULL UNIQUE,

            created_at TEXT NOT NULL
                DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(user_serial_number)
                REFERENCES users(serial_number)
        )
        ",
        [],
    )?;

    Ok(())
}

pub fn create_security_key(
    database: &Connection,
) -> Result<SecurityKey, Box<dyn std::error::Error>> {
    println!();

    print!("Enter your serial number: ");
    io::stdout().flush()?;

    let mut serial_input = String::new();
    io::stdin().read_line(&mut serial_input)?;

    let serial_number: i64 =
        serial_input.trim().parse()?;

    print!("Enter your random string: ");
    io::stdout().flush()?;

    let mut random_string = String::new();
    io::stdin().read_line(&mut random_string)?;

    let random_string =
        random_string.trim().to_string();

    let security_code =
        rpassword::prompt_password(
            "Enter your 7-digit security code: "
        )?;

    let result =
        database.query_row(
            "
            SELECT security_code_hash
            FROM users
            WHERE serial_number = ?1
              AND random_string = ?2
            ",
            params![
                serial_number,
                random_string
            ],
            |row| row.get::<_, String>(0),
        );

    let security_code_hash =
        match result {
            Ok(hash) => hash,

            Err(Error::QueryReturnedNoRows) => {
                return Err(
                    io::Error::other(
                        "Identity verification failed."
                    )
                    .into()
                );
            }

            Err(error) => {
                return Err(error.into());
            }
        };

    if !verify_security_code(
        &security_code,
        &security_code_hash,
    ) {
        return Err(
            io::Error::other(
                "Identity verification failed."
            )
            .into()
        );
    }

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

    Ok(SecurityKey {
        key_serial_number,
        user_random_string: random_string,
        key_secret,
    })
}

fn verify_security_code(
    security_code: &str,
    stored_hash: &str,
) -> bool {
    let hash =
        match PasswordHash::new(stored_hash) {
            Ok(hash) => hash,
            Err(_) => return false,
        };

    Argon2::default()
        .verify_password(
            security_code.as_bytes(),
            &hash,
        )
        .is_ok()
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

    hasher.update(
        secret.as_bytes()
    );

    hex::encode(
        hasher.finalize()
    )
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