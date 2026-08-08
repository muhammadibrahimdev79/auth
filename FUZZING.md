# Fuzzing and verification

Install nightly Rust and cargo-fuzz, then list or run targets from the repository root:

```text
cargo install cargo-fuzz
cargo fuzz list
cargo fuzz run credential_validation
cargo fuzz run authentication_input
cargo fuzz run recovery_request
cargo fuzz run migration_version
cargo fuzz run audit_chain
cargo fuzz run fingerprinting
```

Corpus and crash artifacts are ignored. Targets use a fixed non-production fuzz key and never read
deployment secrets. Keep useful minimized regression inputs in a separately reviewed test fixture;
never copy real credentials into a fuzz corpus.

The repeatable CI verification sequence is:

```text
cargo fmt --check
cargo check --all-targets --all-features
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo build
git diff --check
cargo audit
```

Run the production Argon2 microbenchmark with:

```text
cargo run --release --bin argon2_bench
```
