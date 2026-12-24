#![no_main]
use ua_kep::keys::KeyStore;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = KeyStore::open_all(data, None);
    let _ = KeyStore::open_all(data, Some("example"));
});
