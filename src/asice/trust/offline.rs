// Synthetic OpenSSL hierarchy. The RSA CA signed P-384 and P-256 leaves using PSS.
use super::*;
use crate::report::{Qualification, Status, VerificationReport};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../../tests/data/v4/", $name))
    };
}
fn snapshot() -> Vec<u8> {
    let cert = STANDARD.encode(fixture!("root.der"));
    let expires =
        der::DateTime::from_unix_duration(std::time::Duration::from_secs(now().unwrap() + 86400))
            .unwrap();
    format!(r#"<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
 <SchemeInformation><TSLVersionIdentifier>6</TSLVersionIdentifier><TSLSequenceNumber>42</TSLSequenceNumber>
 <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/UAlist</TSLType><SchemeTerritory>UA</SchemeTerritory>
 <ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime><NextUpdate><dateTime>{expires}</dateTime></NextUpdate></SchemeInformation>
 <TrustServiceProviderList><TrustServiceProvider><TSPServices><TSPService><ServiceInformation>
 <ServiceTypeIdentifier>http://czo.gov.ua/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
 <ServiceDigitalIdentity><DigitalId><X509Certificate>{cert}</X509Certificate></DigitalId></ServiceDigitalIdentity>
 <ServiceStatus>http://czo.gov.ua/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
 <StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime>
 <ServiceInformationExtensions><Extension Critical="true"><AdditionalServiceInformation><URI>http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures</URI></AdditionalServiceInformation></Extension></ServiceInformationExtensions>
 </ServiceInformation></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList></TrustServiceStatusList>"#).into_bytes()
}
fn store() -> TrustStore {
    TrustStore::new(vec![Certificate::from_der(fixture!("root.der")).unwrap()]).unwrap()
}
fn evidence_set() -> Evidence {
    Evidence {
        timestamp_token: Some(fixture!("stamp.der").to_vec()),
        certificates: vec![],
        ocsp_responses: vec![
            fixture!("signer.ocsp").to_vec(),
            fixture!("tsa.ocsp").to_vec(),
        ],
    }
}
const DOC: &[u8] = include_bytes!("../../../tests/data/message.bin");

#[test]
fn xl_values_include_each_referenced_issuer_once() -> Result<()> {
    let store = store();
    let sig = evidence::extend(fixture!("original.p7s"), evidence_set())?;
    let mut p = Package::assemble_simple("sample.bin", DOC.to_vec(), sig)?;
    let report = store.validate(&p, &[])?;
    assert_eq!(report.signer_path.len(), 2);
    let root = &report.signer_path[1];
    assert!(!p.evidence.certificates.contains(root));
    for _ in 0..2 {
        let cms = evidence::legacy_values(&p, &report)?;
        let replay = p.replace_signature(cms)?;
        assert_eq!(
            replay
                .evidence
                .certificates
                .iter()
                .filter(|c| *c == root)
                .count(),
            1
        );
        store.validate(&replay, &[])?;
        p.evidence.certificates.push(root.clone());
    }
    Ok(())
}

#[test]
fn offline_trust() {
    let sig = evidence::extend(fixture!("original.p7s"), evidence_set()).unwrap();
    let v = store().validate_detached(DOC, &sig, &[]).unwrap();
    assert_eq!(v.qualification, Qualification::NoList);
    let xml = snapshot();
    let pin = Sha256::digest(&xml).into();
    assert!(TrustedList::pinned(&xml, [0; 32], "UA", 42).is_err());
    assert!(TrustedList::pinned(&xml, pin, "AT", 42).is_err());
    assert!(TrustedList::pinned(&xml, pin, "UA", 43).is_err());
    let list = TrustedList::pinned(&xml, pin, "UA", 42).unwrap();
    let store = store().with_trusted_list(list).unwrap();
    let report = VerificationReport::detached(DOC, &sig, &store);
    assert_eq!(report.trust, Status::Valid);
    assert!(report.is_trusted());
    assert_eq!(report.qualification_reason, Qualification::QualifiedProfile);
    assert_eq!(report.qualification, Status::Valid);
    assert_eq!(report.timestamp_unix, Some(v.timestamp_unix));
    assert_eq!(report.chain_sha256.len(), 2);
    assert!(store.validate_detached(b"wrong", &sig, &[]).is_err());
    let mut bad = evidence_set();
    *bad.ocsp_responses[0].last_mut().unwrap() ^= 1;
    let altered = evidence::extend(fixture!("original.p7s"), bad).unwrap();
    assert!(store.validate_detached(DOC, &altered, &[]).is_err());
    let mut missing = evidence_set();
    missing.ocsp_responses.pop();
    let altered = evidence::extend(fixture!("original.p7s"), missing).unwrap();
    assert!(store.validate_detached(DOC, &altered, &[]).is_err());
}

#[test]
fn offline_trust_evidence() {
    let store = store();
    let sig = evidence::extend(fixture!("original.p7s"), evidence_set()).unwrap();
    let attached = evidence::attached_fixture(&sig, DOC).unwrap();
    use crate::report::{Policy, VerificationPolicy};
    let package = Package::assemble_simple("sample.bin", DOC.to_vec(), sig.clone())
        .unwrap()
        .to_bytes()
        .unwrap();
    for raw in [
        &attached,
        &sig,
        &package,
        &STANDARD.encode(&sig).into_bytes(),
    ] {
        let result =
            VerificationReport::auto_with_policy(raw, Some(DOC), VerificationPolicy::Lt(&store));
        assert_eq!(result.policy, Policy::Lt);
        assert_eq!(result.status, Status::Valid);
        let strict =
            VerificationReport::auto_with_policy(raw, Some(DOC), VerificationPolicy::Xl(&store));
        assert_eq!(strict.policy, Policy::Xl);
        assert_ne!(strict.status, Status::Valid);
    }
    assert_eq!(
        VerificationReport::attached(&attached, &store).trust,
        Status::Valid
    );
    assert!(store.validate_attached(&sig, &[]).is_err());
    assert!(store.validate_detached(DOC, &attached, &[]).is_err());
    let mut revoked = evidence_set();
    revoked.ocsp_responses[0] = fixture!("revoked.ocsp").to_vec();
    let bad = evidence::extend(fixture!("original.p7s"), revoked.clone()).unwrap();
    let report = VerificationReport::detached(DOC, &bad, &store);
    assert_eq!(report.integrity, Status::Valid);
    assert_eq!(report.trust, Status::Invalid);
    assert!(!report.is_trusted());
    assert_eq!(report.issues, [crate::report::Issue::Revoked]);
    *revoked.ocsp_responses[0].last_mut().unwrap() ^= 1;
    let forged = evidence::extend(fixture!("original.p7s"), revoked).unwrap();
    assert_eq!(
        VerificationReport::detached(DOC, &forged, &store).trust,
        Status::Indeterminate
    );
    let (verified, mut material) = evidence::verify(&sig, DOC).unwrap();
    material.ocsp_responses.clear();
    let mut ctx = Context::from_parts(&store, &sig, material, None).unwrap();
    let at = ctx
        .timestamp()
        .unwrap()
        .1
        .gen_time
        .to_unix_duration()
        .as_secs();
    ctx.crls.push(fixture!("list.crl").to_vec());
    ctx.status(&verified.certificate, &store.roots[0], at, false)
        .unwrap();
    *ctx.crls[0].last_mut().unwrap() ^= 1;
    assert!(
        ctx.status(&verified.certificate, &store.roots[0], at, false)
            .is_err()
    );
}

#[test]
fn offline_trust_dstu() {
    for (tsa, root, child) in [
        (
            true,
            fixture!("r0.cer").as_slice(),
            fixture!("child0.cer").as_slice(),
        ),
        (
            false,
            fixture!("r1.cer").as_slice(),
            fixture!("child1.cer").as_slice(),
        ),
    ] {
        let root = Certificate::from_der(root).unwrap();
        let child = Certificate::from_der(child).unwrap();
        assert!(path::issuer_of(&child, &root));
        let at = child
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs();
        path::ca(&root, at, 0).unwrap();
        if tsa {
            path::path(
                &child,
                &[],
                &[root],
                Role::Tsa,
                at,
                &path::Policy::default(),
            )
            .unwrap();
        }
    }
}

#[test]
fn offline_trust_rejects_unsupported_policy() {
    let sig = evidence::extend(fixture!("original.p7s"), evidence_set()).unwrap();
    let xml = String::from_utf8(snapshot()).unwrap();
    for changed in [
        xml.replace("ForeSignatures", "ForeSeals"),
        xml.replace("/granted", "/withdrawn"),
        xml.replace("AdditionalServiceInformation", "Qualifications"),
    ] {
        let pin = Sha256::digest(changed.as_bytes()).into();
        let list = TrustedList::pinned(changed.as_bytes(), pin, "UA", 42).unwrap();
        let store = store().with_trusted_list(list).unwrap();
        let r = VerificationReport::detached(DOC, &sig, &store);
        assert_eq!(r.trust, Status::Valid);
        assert_eq!(r.qualification, Status::Indeterminate);
    }
    let expired = format!(
        "{}2026-02-01T00:00:00Z{}",
        xml.split_once("<dateTime>").unwrap().0.to_owned() + "<dateTime>",
        "</dateTime>".to_owned() + xml.split_once("</dateTime>").unwrap().1
    );
    assert!(
        TrustedList::pinned(
            expired.as_bytes(),
            Sha256::digest(expired.as_bytes()).into(),
            "UA",
            42
        )
        .is_err()
    );
    let root = Certificate::from_der(fixture!("r3.cer")).unwrap();
    let list = TrustedList::pinned(
        xml.as_bytes(),
        Sha256::digest(xml.as_bytes()).into(),
        "UA",
        42,
    )
    .unwrap();
    let wrong = TrustStore::new(vec![root])
        .unwrap()
        .with_trusted_list(list)
        .unwrap();
    assert!(wrong.validate_detached(DOC, &sig, &[]).is_err());
}

#[test]
fn offline_trust_service_history() {
    let xml = String::from_utf8(snapshot()).unwrap();
    let (_, tail) = xml.split_once("<ServiceInformation>").unwrap();
    let past = tail.split_once("</ServiceInformation>").unwrap().0;
    let current = past
        .replace("/granted", "/withdrawn")
        .replace("2026-01-01", "2026-12-01");
    let xml=xml.replace(&format!("{past}</ServiceInformation>"),&format!("{current}</ServiceInformation><ServiceHistory><ServiceHistoryInstance>{past}</ServiceHistoryInstance></ServiceHistory>"));
    let list = TrustedList::pinned(
        xml.as_bytes(),
        Sha256::digest(xml.as_bytes()).into(),
        "UA",
        42,
    )
    .unwrap();
    let store = store().with_trusted_list(list).unwrap();
    let sig = evidence::extend(fixture!("original.p7s"), evidence_set()).unwrap();
    let mut chain = store.validate_detached(DOC, &sig, &[]).unwrap().signer_path;
    // Isolate the service timeline by moving the hypothetical validity start before withdrawal.
    let before = "2026-11-30T23:59:59Z".parse::<der::DateTime>().unwrap();
    chain[0].tbs_certificate.validity.not_before =
        x509_cert::time::Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(before));
    let at = before.unix_duration().as_secs();
    assert_eq!(
        store.qualification(&chain, at, now().unwrap()),
        Qualification::QualifiedProfile
    );
    assert_eq!(
        store.qualification(&chain, at + 1, now().unwrap()),
        Qualification::NoListedIssuer
    );
}

#[test]
fn archive_renewal() {
    let store = store();
    let lt = evidence::extend(fixture!("original.p7s"), evidence_set()).unwrap();
    let original = Some(DOC);
    assert!(store.validate_lta(&lt, original, &[]).is_err());
    let mut sig = lt;
    let mut statuses = vec![];
    for (req, resp) in [
        (
            fixture!("../v5/1.tsq").as_slice(),
            fixture!("../v5/1.tsr").as_slice(),
        ),
        (
            fixture!("../v5/2.tsq").as_slice(),
            fixture!("../v5/2.tsr").as_slice(),
        ),
    ] {
        let generated = store.archive_request(&sig, original, &statuses).unwrap();
        assert_eq!(
            TimeStampReq::from_der(&generated).unwrap().message_imprint,
            TimeStampReq::from_der(req).unwrap().message_imprint
        );
        statuses.push(ArchiveStatus {
            ocsp_responses: vec![fixture!("../v5/archive.ocsp").to_vec()],
            crls: vec![],
        });
        assert!(
            store
                .apply_archive(&sig, original, &generated, resp, &statuses)
                .is_err()
        );
        sig = store
            .apply_archive(&sig, original, req, resp, &statuses)
            .unwrap();
    }
    let report = VerificationReport::lta(&sig, original, &store, &statuses);
    assert_eq!(report.trust, Status::Valid);
    assert_eq!(report.archive_times.len(), 2);
    assert!(
        store
            .validate_lta(&sig, Some(b"changed"), &statuses)
            .is_err()
    );
    let mut damaged = sig.clone();
    // Change the hash-index algorithm inside a timestamp unsigned attribute.
    let alg = hex_literal::hex!("060704008195320105");
    let pos = damaged.windows(alg.len()).rposition(|v| v == alg).unwrap();
    damaged[pos + alg.len() - 1] ^= 1;
    assert!(store.validate_lta(&damaged, original, &statuses).is_err());
}

#[test]
fn czo_rejects_incomplete_or_unrelated_roots() {
    assert!(TrustStore::czo(fixture!("r0.cer")).is_err());
    assert!(TrustStore::czo(b"invalid").is_err());
}

#[test]
fn detached_timestamp_requires_original_and_fresh_evidence() {
    struct NoNetwork;
    impl Transport for NoNetwork {
        fn fetch(&self, _: Service, _: &str, _: &[u8]) -> Result<Vec<u8>> {
            panic!("invalid input must be rejected before contacting TSA")
        }
    }
    let basic = fixture!("original.p7s");
    assert!(
        store()
            .timestamp_detached(b"wrong", basic, &NoNetwork)
            .is_err()
    );
    let stamped = evidence::timestamp_only(basic, fixture!("stamp.der")).unwrap();
    let (_, material) = evidence::verify(&stamped, DOC).unwrap();
    assert!(material.timestamp_token.is_some());
    assert!(
        store()
            .timestamp_detached(DOC, &stamped, &NoNetwork)
            .is_err()
    );
    assert!(evidence::verify(&stamped, b"wrong").is_err());
}
