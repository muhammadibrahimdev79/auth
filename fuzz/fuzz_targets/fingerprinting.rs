#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str)| {
    let left = auth::fuzzing::fingerprint_input(data.0);
    assert_eq!(left, auth::fuzzing::fingerprint_input(data.0));
    if data.0 != data.1 {
        assert_ne!(left, auth::fuzzing::fingerprint_input(data.1));
    }
});
