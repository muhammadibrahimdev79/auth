use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use std::{hint::black_box, io, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let params =
        Params::new(64 * 1024, 3, 1, None).map_err(|error| io::Error::other(error.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let secret = b"OAT synthetic benchmark input; not a credential";
    let salt = SaltString::generate(&mut OsRng);
    let encoded = argon2
        .hash_password(secret, &salt)
        .map_err(|error| io::Error::other(error.to_string()))?
        .to_string();
    let parsed =
        PasswordHash::new(&encoded).map_err(|error| io::Error::other(error.to_string()))?;
    let samples = 5_u32;
    let started = Instant::now();
    for _ in 0..samples {
        argon2
            .verify_password(black_box(secret), &parsed)
            .map_err(|error| io::Error::other(error.to_string()))?;
    }
    let elapsed = started.elapsed();
    println!(
        "argon2id m=65536 KiB t=3 p=1: {samples} verifications, {:.2} ms average, 64 MiB working memory per concurrent verification",
        elapsed.as_secs_f64() * 1000.0 / f64::from(samples)
    );
    Ok(())
}
