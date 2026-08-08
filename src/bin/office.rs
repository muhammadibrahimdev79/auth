use auth::{
    OfficerAuthenticator, RecoveryRequest, authorize_recovery, create_dummy_hashes, load_keys,
    migrate_database, recover_account, verify_audit_chain,
};
use rusqlite::Connection;
use std::{
    io::{self, BufRead, Read, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

type OfficeResult<T> = Result<T, Box<dyn std::error::Error>>;
const MAX_CLI_INPUT_BYTES: u64 = 2048;

// PRODUCTION REQUIREMENT:
// Officer access must use strong employee authentication, authorization, roles, audit logging,
// and preferably hardware-backed credentials. This local marker is not real authorization.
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
    Ok(value.trim().to_string())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn recover(
    db: &mut Connection,
    keys: &auth::KeySet,
    dummy: &auth::DummyHashes,
) -> OfficeResult<()> {
    #[cfg(debug_assertions)]
    let authenticator = {
        let officer_token = Zeroizing::new(rpassword::prompt_password(
            "Development-only officer authorization token: ",
        )?);
        OfficerAuthenticator::development(&officer_token)
    };
    #[cfg(not(debug_assertions))]
    let authenticator = OfficerAuthenticator::from_external_configuration()?;
    println!("In-person identity verification must be completed before continuing.");
    let identity_confirmation =
        Zeroizing::new(read("Type VERIFIED to confirm in-person verification: ")?);
    let authorization_time = now();
    let Some(authorization) = authorize_recovery(
        keys,
        &authenticator,
        &identity_confirmation,
        authorization_time,
    )?
    else {
        println!("Officer authorization failed or identity verification was not confirmed.");
        return Ok(());
    };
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
    match recover_account(db, keys, dummy, &authorization, &request)? {
        Some(output) => println!(
            "Account Recovery Successful\n\nNew Security Key:\n{}\n\nNew Recovery Key:\n{}",
            output.security_key, output.recovery_key
        ),
        None => println!("Account recovery failed."),
    }
    Ok(())
}

fn main() -> OfficeResult<()> {
    let keys = load_keys()?;
    let dummy = create_dummy_hashes(&keys).map_err(io::Error::other)?;
    let mut db = Connection::open("auth.db")?;
    migrate_database(&mut db, &keys)?;
    if !verify_audit_chain(&db, &keys)? {
        return Err(io::Error::other("audit chain verification failed").into());
    }
    loop {
        println!("\n=== OAT OFFICE ===\n\n1. Recover Account\n2. Exit");
        match read("Select: ")?.as_str() {
            "1" => recover(&mut db, &keys, &dummy)?,
            "2" => break,
            _ => println!("Invalid option."),
        }
    }
    Ok(())
}
