mod register;
mod security_key;
mod ban_security_key;

use rusqlite::Connection;
use std::io::{self, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database =
        Connection::open("auth.db")?;

    register::create_database(&database)?;

    security_key::create_security_key_table(
        &database
    )?;

    ban_security_key::prepare_database(
        &database
    )?;

    loop {
        println!();
        println!("=== OAT AUTH ===");
        println!("1. Register identity");
        println!("2. Create security key");
        println!("3. Ban lost security key");
        println!("4. Exit");

        print!("> ");
        io::stdout().flush()?;

        let mut choice =
            String::new();

        io::stdin()
            .read_line(&mut choice)?;

        match choice.trim() {
            "1" => {
                let result =
                    register::register_identity(
                        &database
                    )?;

                println!();
                println!("Registration successful.");

                println!(
                    "Serial Number: {}",
                    result.serial_number
                );

                println!(
                    "Random String: {}",
                    result.random_string
                );
            }

            "2" => {
                let key =
                    security_key::create_security_key(
                        &database
                    )?;

                println!();
                println!("Security Key created.");

                println!(
                    "Security Key Serial Number: {}",
                    key.key_serial_number
                );

                println!(
                    "User Random String: {}",
                    key.user_random_string
                );

                println!(
                    "Security Key Secret: {}",
                    key.key_secret
                );
            }

            "3" => {
                ban_security_key::ban_security_key(
                    &database
                )?;
            }

            "4" => break,

            _ => {
                println!("Invalid option.");
            }
        }
    }

    Ok(())
}