use argon2::{
    password_hash::{
        PasswordHash,
        PasswordVerifier,
    },
    Argon2,
};

use rusqlite::{params, Connection, Error};
use std::io::{self, Write};

pub fn prepare_database(
    database: &Connection,
) -> rusqlite::Result<()> {
    let mut statement =
        database.prepare(
            "PRAGMA table_info(security_keys)"
        )?;

    let columns =
        statement.query_map([], |row| {
            row.get::<_, String>(1)
        })?;

    let mut has_status = false;

    for column in columns {
        if column? == "status" {
            has_status = true;
            break;
        }
    }

    if !has_status {
        database.execute(
            "
            ALTER TABLE security_keys
            ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
            ",
            [],
        )?;
    }

    Ok(())
}

pub fn ban_security_key(
    database: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {
    println!();

    print!("Enter your serial number: ");
    io::stdout().flush()?;

    let mut serial_input = String::new();
    io::stdin().read_line(&mut serial_input)?;

    let serial_number: i64 =
        match serial_input.trim().parse() {
            Ok(value) => value,
            Err(_) => {
                println!("Invalid serial number.");
                return Ok(());
            }
        };

    print!("Enter your random string: ");
    io::stdout().flush()?;

    let mut random_string = String::new();
    io::stdin().read_line(&mut random_string)?;

    let random_string =
        random_string.trim();

    let security_code =
        rpassword::prompt_password(
            "Enter your 7-digit security code: "
        )?;

    let stored_hash =
        match database.query_row(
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
        ) {
            Ok(hash) => hash,

            Err(Error::QueryReturnedNoRows) => {
                println!("Identity verification failed.");
                return Ok(());
            }

            Err(error) => return Err(error.into()),
        };

    if !verify_security_code(
        &security_code,
        &stored_hash,
    ) {
        println!("Identity verification failed.");
        return Ok(());
    }

    print!("Enter lost security key serial number: ");
    io::stdout().flush()?;

    let mut key_input = String::new();
    io::stdin().read_line(&mut key_input)?;

    let key_serial_number: i64 =
        match key_input.trim().parse() {
            Ok(value) => value,
            Err(_) => {
                println!("Invalid security key serial number.");
                return Ok(());
            }
        };

    let updated =
        database.execute(
            "
            UPDATE security_keys
            SET status = 'banned'
            WHERE key_serial_number = ?1
              AND user_serial_number = ?2
              AND status = 'active'
            ",
            params![
                key_serial_number,
                serial_number
            ],
        )?;

    if updated == 0 {
        println!("Security key not found or already banned.");
        return Ok(());
    }

    println!();
    println!("Security key banned successfully.");
    println!(
        "Security Key Serial Number: {}",
        key_serial_number
    );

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