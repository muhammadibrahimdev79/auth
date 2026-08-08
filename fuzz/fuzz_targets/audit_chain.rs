#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, Option<&str>, i64)| {
    let _ = auth::fuzzing::exercise_audit_fields(data.0, data.1, data.2);
});

