#![no_main]
use ua_kep::{PureRust, Status, VerificationReport};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let report = VerificationReport::auto(data, None);
    // Without a trust store nothing may look trusted.
    assert!(!report.is_trusted());
    assert_ne!(report.trust, Status::Valid);
    let _ = PureRust::check_signatures(data, None);
});
