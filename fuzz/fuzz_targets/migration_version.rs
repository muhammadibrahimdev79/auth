#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|version: i64| {
    let _ = auth::fuzzing::exercise_migration(version);
});

