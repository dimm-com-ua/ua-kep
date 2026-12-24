#![no_main]
use ua_kep::pades;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let single = pades::verify(data).is_ok();
    let all = pades::verify_all(data);
    // `verify_all` accepts everything that `verify` accepts.
    assert!(!single || all.is_ok());
});
