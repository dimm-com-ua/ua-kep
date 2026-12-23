//! No customer data. A synthetic local CA signs the test leaf and answers its
//! OCSP query. Only test imprints and public service certificate IDs leave the process.
use super::*;
use der::asn1::{BitString, GeneralizedTime, Ia5String};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::DecodePrivateKey,
};
use x509_cert::ext::{
    AsExtension,
    pkix::{
        AccessDescription, AuthorityInfoAccessSyntax, BasicConstraints, KeyUsage, KeyUsages,
        name::GeneralName,
    },
};
use x509_ocsp::{
    BasicOcspResponse, CertStatus, OcspGeneralizedTime, OcspRequest, OcspResponse, ResponderId,
    ResponseData, SingleResponse,
};

const KEY: &[u8] = include_bytes!("../../../tests/data/test-only.pk8");
fn sign(bytes: &[u8]) -> BitString {
    let signature: Signature = SigningKey::from_pkcs8_der(KEY).unwrap().sign(bytes);
    BitString::from_bytes(signature.to_der().as_bytes()).unwrap()
}
struct Live {
    client: Https,
    root: Certificate,
}
impl Transport for Live {
    fn fetch(&self, kind: Service, uri: &str, request: &[u8]) -> Result<Vec<u8>> {
        if uri != "https://example.invalid/ocsp" {
            return self.client.fetch(kind, uri, request);
        }
        assert_eq!(kind, Service::Ocsp);
        let req = OcspRequest::from_der(request)?;
        let time = OcspGeneralizedTime(GeneralizedTime::from_system_time(SystemTime::now())?);
        let body = ResponseData {
            version: Default::default(),
            responder_id: ResponderId::ByName(self.root.tbs_certificate.subject.clone()),
            produced_at: time,
            responses: vec![SingleResponse {
                cert_id: req.tbs_request.request_list[0].req_cert.clone(),
                cert_status: CertStatus::good(),
                this_update: time,
                next_update: None,
                single_extensions: None,
            }],
            response_extensions: req.tbs_request.request_extensions,
        };
        let response = BasicOcspResponse {
            signature: sign(&body.to_der()?),
            signature_algorithm: self.root.signature_algorithm.clone(),
            certs: None,
            tbs_response_data: body,
        };
        Ok(OcspResponse::successful(response)?.to_der()?)
    }
}

#[test]
#[ignore = "live public TSA, OCSP and CRL services"]
fn complete_and_replay() -> Result<()> {
    replay("http://ca.diia.gov.ua/services/tsp/ecdsa/")
}

#[test]
#[ignore = "public DPS TSA, OCSP and CRL services"]
fn tax_and_replay() -> Result<()> {
    replay("http://ca.tax.gov.ua/services/tsp/")
}

fn replay(tsa: &str) -> Result<()> {
    let client = Https::ukraine()?;
    let bundle = client.fetch(Service::Issuer, TrustStore::CZO_BUNDLE_URL, &[])?;
    let mut store = TrustStore::czo(&bundle)?;
    assert_eq!(store.roots.len(), 5);
    assert!(store.local.len() > store.roots.len());
    let mut root = Certificate::from_der(include_bytes!("../../../tests/data/test.cer"))?;
    let ca = &root.tbs_certificate.subject;
    root.tbs_certificate.extensions = Some(vec![
        BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
        .to_extension(ca, &[])?,
        KeyUsage(KeyUsages::DigitalSignature | KeyUsages::KeyCertSign).to_extension(ca, &[])?,
    ]);
    root.signature = sign(&root.tbs_certificate.to_der()?);
    let mut leaf = root.clone();
    leaf.tbs_certificate.serial_number = 102u32.into();
    leaf.tbs_certificate.subject = "CN=ua-kep local test leaf".parse().unwrap();
    let endpoint = |oid: &str, url: &str| AccessDescription {
        access_method: oid.parse().unwrap(),
        access_location: GeneralName::UniformResourceIdentifier(Ia5String::new(url).unwrap()),
    };
    leaf.tbs_certificate.extensions = Some(vec![
        KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(ca, &[])?,
        AuthorityInfoAccessSyntax(vec![
            endpoint("1.3.6.1.5.5.7.48.1", "https://example.invalid/ocsp"),
            endpoint("1.3.6.1.5.5.7.48.3", tsa),
        ])
        .to_extension(ca, &[])?,
    ]);
    let signer = || -> Result<PureRust> {
        let mut leaf = leaf.clone();
        #[cfg(feature = "dstu-sign")]
        if tsa.contains("ca.tax.gov.ua") {
            use hex_literal::hex;
            // Same synthetic DSTU-257 fixture as tests/dstu.rs.
            let spki = &mut leaf.tbs_certificate.subject_public_key_info;
            spki.algorithm.oid = "1.2.804.2.1.1.1.1.3.1.1".parse().unwrap();
            spki.algorithm.parameters =
                Some(Any::from_der(&hex!("300f060d2a862402010101010301010206"))?);
            let q = hex!("b70fd2d8dce8a93423c6101bca91c47a007e6c300b26cd556c9b0e7d20ef292a00");
            spki.subject_public_key =
                BitString::from_bytes(&der::asn1::OctetString::new(q.to_vec())?.to_der()?)?;
            leaf.signature = sign(&leaf.tbs_certificate.to_der()?);
            let mut scalar = [0; 32];
            scalar[0] = 1;
            return PureRust::dstu_signer(leaf, &scalar, crate::DigestAlgorithm::Gost34311);
        }
        leaf.signature = sign(&leaf.tbs_certificate.to_der()?);
        PureRust::signer(leaf, KEY)
    };
    let signer = signer()?;
    store.roots.push(root.clone());
    let p = Package::sign("test.json", "application/json", b"{}".to_vec(), &signer)?;
    assert!(store.validate(&p, &[]).is_err());
    let transport = Live { client, root };
    let doc = b"synthetic detached";
    let timed = signer.sign_detached_t(doc, &store, &transport)?;
    let (_, material) = evidence::verify(&timed, doc)?;
    assert!(material.timestamp_token.is_some());
    let parsed = crate::inspect(&timed)?;
    assert!(
        parsed
            .signer_infos
            .0
            .get(0)
            .unwrap()
            .signed_attrs
            .as_ref()
            .unwrap()
            .iter()
            .any(|a| a.oid == ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5"))
    );
    assert!(store.timestamp_detached(doc, &timed, &transport).is_err());
    assert!(evidence::verify(&timed, b"altered").is_err());
    let basic = signer.sign_detached(doc)?;
    let upgraded = store.timestamp_detached(doc, &basic, &transport)?;
    let original = crate::inspect(&basic)?;
    let after = crate::inspect(&upgraded)?;
    let before = original.signer_infos.0.get(0).unwrap();
    let after = after.signer_infos.0.get(0).unwrap();
    assert_eq!(before.signature, after.signature);
    assert_eq!(before.signed_attrs, after.signed_attrs);

    #[cfg(feature = "pades")]
    {
        use crate::pades::{self, Level};

        let input = if tsa.contains("ca.tax.gov.ua") {
            scanner_pdf().0
        } else {
            blank()
        };
        let signed = pades::sign_with_level(&input, &signer, Level::T, &store, &transport)?;
        assert_eq!(pades::level(&signed)?, Level::T);
        assert!(pades::validate_lt(&signed, &store).is_err());
        let mut lt = pades::sign_with_level(&input, &signer, Level::Lt, &store, &transport)?;
        assert_eq!(pades::level(&lt)?, Level::Lt);
        pades::validate_lt(&lt, &store)?;
        assert!(
            crate::VerificationReport::auto_with_policy(
                &lt,
                None,
                crate::VerificationPolicy::Lt(&store)
            )
            .is_trusted()
        );
        if let Some(dir) = std::env::var_os("UA_KEP_PDF_TEST_DIR") {
            use std::io::Write;
            let provider = if tsa.contains("ca.tax.gov.ua") {
                "tax"
            } else {
                "diia"
            };
            for (profile, data) in [("T", &signed), ("LT", &lt)] {
                std::fs::File::create_new(
                    std::path::Path::new(&dir).join(format!("synthetic-{provider}-{profile}.pdf")),
                )
                .unwrap()
                .write_all(data)
                .unwrap();
            }
        }
        let offset = lt.windows(4).rposition(|b| b == b"/DSS").unwrap();
        lt[offset + 1] = b'X';
        assert!(pades::verify(&lt).is_err());
        lt[offset + 1] = b'D';
        lt.push(b' ');
        assert!(pades::verify(&lt).is_err());
        lt.pop();
        lt[1] ^= 1;
        assert!(pades::verify(&lt).is_err());
    }
    if tsa.contains("ca.tax.gov.ua") {
        use sha2::{Digest, Sha256};
        let find = |pin: [u8; 32]| {
            store
                .local
                .iter()
                .find(|cert| Sha256::digest(cert.to_der().unwrap())[..] == pin)
                .unwrap()
                .clone()
        };
        let ca = find(hex_literal::hex!(
            "bb2d90aa2d801e9196cd0cc7ad0190914c8d2ac8c2ad458247874debcee140e5"
        ));
        let cmp = find(hex_literal::hex!(
            "2c0358d5234821ea4b61a8369cd83eba842a96e4a5535c5ccfe75c22e9dbd894"
        ));
        let root = find(hex_literal::hex!(
            "f23eb04f63ddc7f38baaacc78cbef26e62a506865d98bfcb3e5089164408a2cf"
        ));
        assert!(path::issuer_of(&ca, &root));
        let mut ctx = Context::new(&store, &p, Some(&transport))?;
        ctx.collect = true;
        ctx.material.certificates.push(ca.clone());
        ctx.status(&cmp, &ca, now()?, true)?;
        ctx.status(&ca, &root, now()?, false)?;
    }
    let completed = store.complete(&p, &transport)?;
    let xl = store.complete_xl(&p, &transport)?;
    store.validate_xl(&Package::read(&xl.to_bytes()?)?)?;
    assert!(store.validate_xl(&completed).is_err());
    let mut replay = Package::read(&completed.to_bytes()?)?;
    let report = store.validate(&replay, &[])?;
    assert_eq!(report.signer_path.len(), 2);
    assert_eq!(report.tsa_path.len(), 2);
    assert_eq!(replay.evidence.ocsp_responses.len(), 2);
    assert!(!report.crls.is_empty());
    let legacy = evidence::legacy_values(&replay, &report)?;
    store.validate_detached(replay.manifest(), &legacy, &[])?;
    assert!(store.validate_detached(b"changed", &legacy, &[]).is_err());
    assert!(
        TrustStore::new(vec![store.roots[0].clone()])?
            .validate(&replay, &[])
            .is_err()
    );
    let mut changed = report.crls.clone();
    *changed[0].last_mut().unwrap() ^= 1;
    assert!(store.validate(&replay, &changed).is_err());
    let mut ctx = Context::new(&store, &replay, None)?;
    ctx.now = report.timestamp_unix - 2 * SKEW;
    assert!(ctx.validate(replay.signer()).is_err());
    // Flip a bit of the BasicOCSPResponse signature, retaining valid ASN.1.
    let mut response = OcspResponse::from_der(&replay.evidence.ocsp_responses[0])?;
    let body = response.response_bytes.as_mut().unwrap();
    let mut basic = BasicOcspResponse::from_der(body.response.as_bytes())?;
    let mut sig = basic.signature.raw_bytes().to_vec();
    *sig.last_mut().unwrap() ^= 1;
    basic.signature = BitString::from_bytes(&sig)?;
    body.response = der::asn1::OctetString::new(basic.to_der()?)?;
    let original = std::mem::replace(&mut replay.evidence.ocsp_responses[0], response.to_der()?);
    assert!(store.validate(&replay, &[]).is_err());
    replay.evidence.ocsp_responses[0] = original;
    replay.evidence.ocsp_responses.pop();
    assert!(store.validate(&replay, &[]).is_err());
    Ok(())
}

#[test]
#[ignore = "local Diia ASiC-E, public issuer and CRL downloads only"]
fn recover_issuer() -> Result<()> {
    let client = Https::diia()?;
    let pins = [
        hex_literal::hex!("7b3b7d03b2af284774fd8a46722defcb38eee6771c65ae5cb113e936386ebdd4"),
        hex_literal::hex!("944f1e01408f0fd0a20820bcb92044971e5f15ac5dc69871149bfcd0bbf3016d"),
    ];
    let mut store = match (
        std::env::var_os("UA_KEP_CAS"),
        std::env::var_os("UA_KEP_CERT_ZIP"),
    ) {
        (Some(json), Some(zip)) => TrustStore::from_files(json, zip, &pins)?,
        (None, None) => TrustStore::pinned(
            &client.fetch(Service::Issuer, TrustStore::CZO_BUNDLE_URL, &[])?,
            &pins,
        )?,
        _ => panic!("provide both CA files"),
    };
    let mut p = Package::read(&std::fs::read(std::env::var_os("UA_KEP_ASICE").unwrap())?)?;
    let original = store.validate_with(&p, &client)?;
    store.validate_detached(p.manifest(), p.signature(), &original.crls)?;
    let issuer = &original.signer_path[1];
    p.evidence.certificates.retain(|c| c != issuer);
    let offline = store.validate(&p, &original.crls)?;
    assert!(offline.signer_path == original.signer_path);
    if !store.directory().entries().is_empty() {
        let authority = store.directory().for_certificate(p.signer()).unwrap();
        assert_eq!(authority.edrpou.as_deref(), Some("43395033"));
        assert_eq!(
            authority.endpoint(Service::Ocsp).as_deref(),
            Some("http://ca.diia.gov.ua/services/ocsp/")
        );
        assert_eq!(
            authority.endpoint(Service::Timestamp).as_deref(),
            Some("http://ca.diia.gov.ua/services/tsp/ecdsa/")
        );
    }
    store.local.clear();
    assert!(store.validate(&p, &original.crls).is_err());
    let recovered = store.validate_with(&p, &client)?;
    assert!(recovered.signer_path == original.signer_path);
    Ok(())
}

#[cfg(feature = "pades")]
include!("../../../tests/data/blank.rs");
