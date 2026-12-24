#![no_main]
use ua_kep::asice::Package;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(package) = Package::read_any(data) {
        // Whatever was accepted must survive a round trip.
        let again = Package::read_any(&package.to_bytes().unwrap()).unwrap();
        assert_eq!(again.signed_bytes(), package.signed_bytes());
    }
});
