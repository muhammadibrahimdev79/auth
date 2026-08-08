#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str, &str, i64)| {
    auth::fuzzing::exercise_recovery_request(data.0, data.1, data.2, data.3);
    let _ = auth::fuzzing::validate_inputs(data.0, data.2, "", data.1);
});

