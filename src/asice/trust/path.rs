use super::*;

use rustls_pki_types::{
    CertificateDer, InvalidSignature, SignatureVerificationAlgorithm, UnixTime,
};
use x509_cert::{
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    spki::AlgorithmIdentifierOwned,
};

use crate::{DigestAlgorithm::*, dstu};
use hex_literal::hex;
use rustls_pki_types::alg_id::*;
use x509_cert::spki::SubjectPublicKeyInfoOwned;
#[derive(Debug)]
struct Profile(AlgorithmIdentifier, AlgorithmIdentifier, DigestAlgorithm);
impl SignatureVerificationAlgorithm for Profile {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.0
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.1
    }
    fn verify_signature(
        &self,
        key: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> std::result::Result<(), InvalidSignature> {
        let algorithm = Any::new(der::Tag::Sequence, self.0.as_ref())
            .and_then(|a| a.decode_as())
            .map_err(|_| InvalidSignature)?;
        let spki = SubjectPublicKeyInfoOwned {
            algorithm,
            subject_public_key: der::asn1::BitString::from_bytes(key)
                .map_err(|_| InvalidSignature)?,
        };
        let pss = [RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512].contains(&self.1);
        crate::pure::verify_pki(&spki, self.2, pss, msg, sig).map_err(|_| InvalidSignature)
    }
}

// WebPKI requires static AlgorithmIdentifier contents (without the outer SEQUENCE).
const LE: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&hex!("060b2a86240201010101030101"));
const KUPYNA: AlgorithmIdentifier =
    AlgorithmIdentifier::from_slice(&hex!("060c2a8624020101010103060101"));
const fn key_id<const N: usize>(curve: &[u8], dke: bool) -> [u8; N] {
    let mut out = [0; N];
    let length = curve.len() + if dke { 66 } else { 0 };
    let mut i = 0;
    let le = hex!("060b2a86240201010101030101");
    while i < le.len() {
        out[i] = le[i];
        i += 1;
    }
    out[i] = 0x30;
    i += 1;
    if length >= 256 {
        out[i] = 0x82;
        out[i + 1] = (length >> 8) as u8;
        i += 2;
    } else if length >= 128 {
        out[i] = 0x81;
        i += 1;
    }
    out[i] = length as u8;
    i += 1;
    let mut j = 0;
    while j < curve.len() {
        out[i] = curve[j];
        i += 1;
        j += 1;
    }
    if dke {
        out[i] = 4;
        out[i + 1] = 64;
        i += 2;
        j = 0;
        while j < dstu::DKE.len() {
            out[i] = dstu::DKE[j];
            i += 1;
            j += 1;
        }
    }
    assert!(i == N);
    out
}
macro_rules! domain {
    ($curve:expr,$dke:literal) => {{
        const LEN: usize = $curve.len() + if $dke { 66 } else { 0 };
        const ID: [u8; LEN + 15 + (LEN >= 128) as usize + (LEN >= 256) as usize] =
            key_id($curve, $dke);
        AlgorithmIdentifier::from_slice(&ID)
    }};
}
macro_rules! profiles {
 ($($domain:expr),*) => {static PROFILES:&[&Profile]=&[
 &Profile(ECDSA_P256,ECDSA_SHA256,Sha256),
 &Profile(ECDSA_P384,ECDSA_SHA384,Sha384),
 &Profile(ECDSA_P521,ECDSA_SHA512,Sha512),
 &Profile(RSA_ENCRYPTION,RSA_PKCS1_SHA256,Sha256),
 &Profile(RSA_ENCRYPTION,RSA_PKCS1_SHA384,Sha384),
 &Profile(RSA_ENCRYPTION,RSA_PKCS1_SHA512,Sha512),
 &Profile(RSA_ENCRYPTION,RSA_PSS_SHA256,Sha256),
 &Profile(RSA_ENCRYPTION,RSA_PSS_SHA384,Sha384),
 &Profile(RSA_ENCRYPTION,RSA_PSS_SHA512,Sha512),
 $(&Profile(domain!($domain,false),LE,Gost34311),
 &Profile(domain!($domain,true),LE,Gost34311),
 &Profile(domain!($domain,false),KUPYNA,Kupyna256),
 &Profile(domain!($domain,true),KUPYNA,Kupyna256),)*
 ];};
}
profiles!(
    dstu::EXPLICIT6,
    dstu::EXPLICIT9,
    &hex!("060d2a862402010101010301010206"),
    &hex!("060d2a862402010101010301010207"),
    &hex!("060d2a862402010101010301010208"),
    &hex!("060d2a862402010101010301010209")
);

pub(super) fn verify(
    cert: &Certificate,
    alg: &AlgorithmIdentifierOwned,
    body: &[u8],
    sig: &der::asn1::BitString,
) -> Result<()> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key = Any::encode_from(&spki.algorithm)?;
    let signature = Any::encode_from(alg)?;
    let profile = PROFILES
        .iter()
        .find(|p| p.0.as_ref() == key.value() && p.1.as_ref() == signature.value())
        .ok_or(Error::Unsupported)?;
    profile
        .verify_signature(
            spki.subject_public_key.as_bytes().ok_or(Error::Key)?,
            body,
            sig.as_bytes().ok_or(Error::InvalidSignature)?,
        )
        .map_err(|_| Error::InvalidSignature)
}
pub(super) fn issuer_of(c: &Certificate, issuer: &Certificate) -> bool {
    let t = &c.tbs_certificate;
    t.issuer == issuer.tbs_certificate.subject
        && t.signature == c.signature_algorithm
        && t.to_der()
            .is_ok_and(|der| verify(issuer, &c.signature_algorithm, &der, &c.signature).is_ok())
}

pub(super) fn ca(c: &Certificate, at: u64, below: usize) -> Result<()> {
    let t = &c.tbs_certificate;
    if t.validity.not_before.to_unix_duration().as_secs() > at
        || t.validity.not_after.to_unix_duration().as_secs() < at
        || !t.get::<BasicConstraints>()?.is_some_and(|(critical, b)| {
            critical
                && b.ca
                && b.path_len_constraint
                    .is_none_or(|n| below <= usize::from(n))
        })
        || !t.get::<KeyUsage>()?.is_some_and(|(_, k)| k.key_cert_sign())
    {
        return Err(Error::Trust("CA validity, path length or key usage"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Signer,
    Tsa,
    Responder,
}

// DPS issuing CAs record the Gryada-301 hardware identifier as their only
// non-critical EKU. WebPKI applies its validator to every path element. Allow
// this exact marker provisionally, then bind it to known intermediate DERs.
const HARDWARE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.19398.1.1.8.31");
struct Usage<'a> {
    required: webpki::KeyPurposeId<'static>,
    extra: &'a [ObjectIdentifier],
}

/// Caller-approved additions. The default keeps the built-in policy.
#[derive(Default)]
pub(super) struct Policy {
    pub(super) hardware_cas: Vec<[u8; 32]>,
    pub(super) signer_purposes: Vec<ObjectIdentifier>,
}
impl webpki::ExtendedKeyUsageValidator for Usage<'_> {
    fn validate(
        &self,
        iter: webpki::KeyPurposeIdIter<'_, '_>,
    ) -> std::result::Result<(), webpki::Error> {
        let mut count = 0;
        let mut hardware = false;
        let mut permitted = false;
        for purpose in iter {
            let purpose = purpose?;
            count += 1;
            hardware |= purpose == webpki::KeyPurposeId::new(HARDWARE.as_bytes());
            permitted |= purpose == self.required
                || self
                    .extra
                    .iter()
                    .any(|oid| purpose == webpki::KeyPurposeId::new(oid.as_bytes()));
        }
        if count == 0 || permitted || (count == 1 && hardware) {
            Ok(())
        } else {
            Err(webpki::Error::ExtensionValueInvalid)
        }
    }
}
fn check_hardware_eku(c: &Certificate, intermediate: bool, policy: &Policy) -> Result<()> {
    use sha2::{Digest, Sha256};
    if let Some((critical, eku)) = c.tbs_certificate.get::<ExtendedKeyUsage>()? {
        if eku.0.as_slice() == [HARDWARE] {
            let known = [
                hex!("5e7d58c786cd587c062f3cd3c2378b251d86f6d01dbfdcdbd224a75b498969a7"),
                hex!("855e9cdc1a3396282dd0e5054b47e1133ca0b1beef3a71ea2781241e0d21d2f2"),
                hex!("bb2d90aa2d801e9196cd0cc7ad0190914c8d2ac8c2ad458247874debcee140e5"),
                hex!("4b36768e138d3543b07a2df8ed32e68f363a3479e674be9f18100645207ab854"),
            ];
            let id: [u8; 32] = Sha256::digest(c.to_der()?).into();
            if critical
                || !intermediate
                || !(known.contains(&id) || policy.hardware_cas.contains(&id))
            {
                return Err(Error::Trust(
                    "hardware marker does not grant signing permission",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn path(
    leaf: &Certificate,
    candidates: &[Certificate],
    roots: &[Certificate],
    role: Role,
    at: u64,
    policy: &Policy,
) -> Result<Vec<Certificate>> {
    let t = &leaf.tbs_certificate;
    let ku = t
        .get::<KeyUsage>()?
        .ok_or(Error::Trust("missing key usage"))?
        .1;
    if !(ku.digital_signature() || matches!(role, Role::Signer) && ku.non_repudiation())
        || ku.key_cert_sign()
    {
        return Err(Error::Trust("incorrect signing key usage"));
    }
    check_hardware_eku(leaf, false, policy)?;
    let usage = match role {
        Role::Signer => webpki::KeyPurposeId::new(&[43, 6, 1, 5, 5, 7, 3, 36]),
        Role::Tsa => {
            if !t.get::<ExtendedKeyUsage>()?.is_some_and(|(critical, v)| {
                critical && v.0.as_slice() == [ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8")]
            }) {
                return Err(Error::Trust(
                    "TSA must have exclusive critical timeStamping EKU",
                ));
            }
            webpki::KeyPurposeId::new(&[43, 6, 1, 5, 5, 7, 3, 8])
        }
        Role::Responder => {
            // A delegated responder needs explicit OCSP signing permission.
            // For issuing CAs, WebPKI must enforce an EKU only when present.
            if !t.get::<ExtendedKeyUsage>()?.is_some_and(|(_, v)| {
                v.0.contains(&ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9"))
            }) {
                return Err(Error::Trust("missing OCSP signing EKU"));
            }
            webpki::KeyPurposeId::new(&[43, 6, 1, 5, 5, 7, 3, 9])
        }
    };
    let leaf_der = CertificateDer::from(leaf.to_der()?);
    let ee = webpki::EndEntityCert::try_from(&leaf_der)?;
    let encode = |c: &Certificate| c.to_der().map(CertificateDer::from);
    let root_der = roots.iter().map(encode).collect::<der::Result<Vec<_>>>()?;
    let anchors = root_der
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let intermediates = candidates
        .iter()
        .filter(|c| *c != leaf && !roots.contains(c))
        .map(encode)
        .collect::<der::Result<Vec<_>>>()?;
    let selected = ee.verify_for_usage(
        &PROFILES
            .iter()
            .map(|p| *p as &dyn SignatureVerificationAlgorithm)
            .collect::<Vec<_>>(),
        &anchors,
        &intermediates,
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(at)),
        Usage {
            required: usage,
            extra: if matches!(role, Role::Signer) {
                &policy.signer_purposes
            } else {
                &[]
            },
        },
        None,
        None,
    )?;
    let mut chain = vec![leaf.clone()];
    for intermediate in selected.intermediate_certificates() {
        let parsed = Certificate::from_der(intermediate.der().as_ref())?;
        check_hardware_eku(&parsed, true, policy)?;
        chain.push(parsed);
    }
    let index = anchors
        .iter()
        .position(|a| std::ptr::eq(a, selected.anchor()))
        .ok_or(Error::Trust("unrecognized anchor"))?;
    chain.push(roots[index].clone());
    for (depth, pair) in chain.windows(2).enumerate() {
        ca(&pair[1], at, depth)?;
        if !issuer_of(&pair[0], &pair[1]) {
            return Err(Error::Trust("invalid issuer link"));
        }
    }
    Ok(chain)
}

#[cfg(test)]
#[test]
fn hardware_eku_is_not_signing_authority() {
    use x509_cert::ext::AsExtension;
    let mut cert = Certificate::from_der(include_bytes!("../../../tests/data/test.cer")).unwrap();
    cert.tbs_certificate.extensions = Some(vec![
        ExtendedKeyUsage(vec![HARDWARE])
            .to_extension(&cert.tbs_certificate.subject, &[])
            .unwrap(),
    ]);
    let ext = cert.tbs_certificate.extensions.as_mut().unwrap();
    ext[0].critical = false;
    let mut policy = Policy::default();
    assert!(check_hardware_eku(&cert, false, &policy).is_err());
    assert!(check_hardware_eku(&cert, true, &policy).is_err());
    // An explicit fingerprint admits this intermediate only, never a leaf.
    use sha2::{Digest, Sha256};
    policy
        .hardware_cas
        .push(Sha256::digest(cert.to_der().unwrap()).into());
    assert!(check_hardware_eku(&cert, true, &policy).is_ok());
    assert!(check_hardware_eku(&cert, false, &policy).is_err());
}

#[cfg(test)]
#[test]
fn signer_purpose_is_opt_in() {
    use der::asn1::BitString;
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };
    use x509_cert::ext::{AsExtension, pkix::KeyUsages};
    const SEAL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.3.4.5");
    let key =
        SigningKey::from_pkcs8_der(include_bytes!("../../../tests/data/test-only.pk8")).unwrap();
    let sign = |c: &mut Certificate| {
        let sig: Signature = key.sign(&c.tbs_certificate.to_der().unwrap());
        c.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    };
    let mut root = Certificate::from_der(include_bytes!("../../../tests/data/test.cer")).unwrap();
    let name = root.tbs_certificate.subject.clone();
    root.tbs_certificate.extensions = Some(vec![
        BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
        .to_extension(&name, &[])
        .unwrap(),
        KeyUsage(KeyUsages::KeyCertSign.into())
            .to_extension(&name, &[])
            .unwrap(),
    ]);
    sign(&mut root);
    let mut leaf = root.clone();
    leaf.tbs_certificate.serial_number = 7u32.into();
    leaf.tbs_certificate.subject = "CN=synthetic seal".parse().unwrap();
    leaf.tbs_certificate.extensions = Some(vec![
        KeyUsage(KeyUsages::DigitalSignature.into())
            .to_extension(&name, &[])
            .unwrap(),
        ExtendedKeyUsage(vec![SEAL])
            .to_extension(&name, &[])
            .unwrap(),
    ]);
    sign(&mut leaf);
    let at = root
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    let check = |store: &TrustStore, role| path(&leaf, &[], &store.roots, role, at, &store.policy);
    let store = || TrustStore::new(vec![root.clone()]).unwrap();
    assert!(check(&store(), Role::Signer).is_err());
    let open = store().with_signer_purpose("1.2.3.4.5").unwrap();
    assert_eq!(check(&open, Role::Signer).unwrap().len(), 2);
    assert!(check(&open, Role::Responder).is_err());
    let other = store().with_signer_purpose("1.2.3.4.6").unwrap();
    assert!(check(&other, Role::Signer).is_err());
    for bad in ["", "seal", "1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9"] {
        assert!(store().with_signer_purpose(bad).is_err());
    }
}
