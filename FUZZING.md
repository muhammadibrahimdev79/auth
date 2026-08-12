# Robustness and verification

The single executable includes a self-contained robustness smoke mode. Run it from the repository
root:

```text
cargo run --release -- fuzz-smoke
```

The mode sends 1,000 generated inputs through credential validation, authentication fingerprints,
recovery requests, schema migration, and audit chaining. It uses a fixed non-production key and never reads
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
cargo run --release -- argon2-bench
```
