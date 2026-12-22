#![cfg(feature = "iit")]
use std::{env, fs, path::PathBuf};
use ua_kep::{Error, Provider, iit::Iit};

#[test]
#[ignore = "requires a trusted IIT bridge, configured SDK and known-good detached signature"]
fn verify_external_fixture() {
    let path = PathBuf::from(env::var_os("UA_KEP_BRIDGE").unwrap());
    assert!(path.is_absolute());
    // Operator must provide a trusted local build of native/bridge.cpp.
    let provider = unsafe { Iit::open(&path) }.unwrap();
    assert!(matches!(unsafe { Iit::open(&path) }, Err(Error::IitBusy)));
    let mut document = fs::read(env::var_os("UA_KEP_DOCUMENT").unwrap()).unwrap();
    let signature = fs::read(env::var_os("UA_KEP_SIGNATURE").unwrap()).unwrap();
    assert!(matches!(
        provider.sign_detached(&document),
        Err(Error::NoKey)
    ));
    provider.verify_detached(&document, &signature).unwrap();
    document.push(0);
    assert!(provider.verify_detached(&document, &signature).is_err());
}
