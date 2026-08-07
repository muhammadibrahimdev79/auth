use argon2::{
    password_hash::{PasswordHash, PasswordVerifier},
    Argon2,
};

use rusqlite::{params, Connection, Error};
use std::io::{self, Write};

pub fn login(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {
    println!();

    print!("Serial Number: ");
    io::stdout().flush()?;

    let mut serial_input = String::new();
    io::stdin().read_line(&mut serial_input)?;

    let serial_number: i64 =
        match serial_input.trim().parse() {
            Ok(value) => value,
            Err(_) => {
                println!("Login failed.");
                return Ok(());
            }
        };

    print!("Random String: ");
    io::stdout().flush()?;

    let mut random_string = String::new();
    io::stdin().read_line(&mut random_string)?;

    let random_string =
        random_string.trim().to_string();

    let security_code =
        rpassword::prompt_password(
            "7-digit Security Code: "
        )?;

    let result =
        database.query_row(
            "
            SELECT security_code_hash, created_at
            FROM users
            WHERE serial_number = ?1
              AND random_string = ?2
            ",
            params![
                serial_number,
                random_string
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                ))
            },
        );

    let (
        stored_security_code_hash,
        created_at,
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

    if !verify_security_code(
        &security_code,
        &stored_security_code_hash,
    ) {
        println!("Login failed.");
        return Ok(());
    }

    println!();
    println!("=== OAT DASHBOARD ===");
    println!();
    println!("Serial Number: {}", serial_number);
    println!("Random String: {}", random_string);
    println!("Created At: {}", created_at);

    println!();
    println!("=== SECURITY KEYS ===");

    let mut statement =
        database.prepare(
            "
            SELECT
                key_serial_number,
                status,
                created_at

            FROM security_keys

            WHERE user_serial_number = ?1

            ORDER BY key_serial_number
            "
        )?;

    let keys =
        statement.query_map(
            params![serial_number],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )?;

    let mut found_key = false;

    for key in keys {
        let (
            key_serial,
            status,
            key_created_at,
        ) = key?;

        found_key = true;

        println!();
        println!("Key Serial Number: {}", key_serial);
        println!("Status: {}", status);
        println!("Created At: {}", key_created_at);
        println!("Secret: Protected and not retrievable");
    }

    if !found_key {
        println!("No security keys registered.");
    }

    println!();

    Ok(())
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