#![no_main]
// Target logic lives in the library (`src/fuzz_targets.rs`) so the stable
// smoke test in `cargo test` exercises exactly the same code.
libfuzzer_sys::fuzz_target!(|data: &[u8]| tracevault_lib::fuzz_targets::ioc_osint_import(data));
