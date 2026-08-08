#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str, &str)| {
    let validation = auth::fuzzing::validate_inputs(data.0, data.1, data.2, "");
    let first = auth::fuzzing::fingerprint_input(data.0);
    let second = auth::fuzzing::fingerprint_input(data.0);
    assert_eq!(first, second);
    assert!(!validation[3]);
});

