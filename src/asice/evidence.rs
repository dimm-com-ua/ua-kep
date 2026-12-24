use crate::*;
use cms::{
    cert::CertificateChoices,
    content_info::CmsVersion,
    signed_data::{
        CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignerInfos,
    },
};
use der::{
    Any, Tag, TagNumber, Tagged,
    asn1::{OctetString, SetOfVec},
};
use sha2::{Digest, Sha256};
use x509_cert::attr::{Attribute, Attributes};
use x509_ocsp::{BasicOcspResponse, OcspResponse, OcspResponseStatus};
use x509_tsp::{MessageImprint, TimeStampReq, TspVersion, TstInfo};

const TIMESTAMP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.16.2");
const BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OTHER: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber::N1,
};

// cms 0.2.3 models otherRevInfoFormat as AlgorithmIdentifier. RFC 5652 §10.2.1
// actually stores a bare OID. Keep those choices lossless, reuse all other CMS types.
#[derive(der::Sequence)]
pub(super) struct Envelope {
    version: CmsVersion,
    digest_algorithms: DigestAlgorithmIdentifiers,
    pub(super) encap_content_info: EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    pub(super) certificates: CertificateSet,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub(super) revocations: Option<SetOfVec<Any>>,
    pub(super) signer_infos: SignerInfos,
}

#[derive(der::Sequence)]
struct Other {
    oid: ObjectIdentifier,
    response: OcspResponse,
}

/// Untrusted chain material and DER evidence. The token is CMS ContentInfo,
/// not the surrounding TimeStampResp. OCSP entries are full OCSPResponse values.
#[derive(Default, Clone)]
pub struct Evidence {
    /// Untrusted issuer candidates, never anchors.
    pub certificates: Vec<Certificate>,
    /// DER ContentInfo of the signature timestamp.
    pub timestamp_token: Option<Vec<u8>>,
    /// Full DER OCSPResponse values.
    pub ocsp_responses: Vec<Vec<u8>>,
}

fn parse(bytes: &[u8]) -> Result<Envelope> {
    let env = parse_cms_envelope(bytes)?;
    if env.encap_content_info.econtent.is_some() {
        return Err(Error::Unsupported);
    }
    Ok(env)
}
pub(super) fn parse_cms_envelope(bytes: &[u8]) -> Result<Envelope> {
    let info = ContentInfo::from_der(bytes)?;
    if info.content_type != SIGNED_DATA {
        return Err(Error::Unsupported);
    }
    let env: Envelope = info.content.decode_as()?;
    if env.to_der()? != info.content.to_der()?
        || env.signer_infos.0.len() != 1
        || env.encap_content_info.econtent_type != DATA
        || !matches!(
            (env.version, &env.revocations),
            (CmsVersion::V1, None) | (CmsVersion::V5, Some(_))
        )
    {
        return Err(Error::Unsupported);
    }
    Ok(env)
}

pub(super) fn imprint(signature: &[u8]) -> Result<MessageImprint> {
    Ok(MessageImprint {
        hash_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
            oid: SHA256,
            parameters: None,
        },
        hashed_message: OctetString::new(Sha256::digest(signature).to_vec())?,
    })
}

pub(super) fn request(bytes: &[u8]) -> Result<Vec<u8>> {
    let env = parse(bytes)?;
    let signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
    Ok(TimeStampReq {
        version: TspVersion::V1,
        message_imprint: imprint(signer.signature.as_bytes())?,
        req_policy: None,
        nonce: None,
        cert_req: true,
        extensions: None,
    }
    .to_der()?)
}

pub(super) fn token_details(value: &Any) -> Result<(Certificate, TstInfo)> {
    let info: ContentInfo = value.decode_as()?;
    if info.content_type != SIGNED_DATA {
        return Err(Error::Unsupported);
    }
    let signed: SignedData = info.content.decode_as()?;
    if signed.version != CmsVersion::V3
        || signed.encap_content_info.econtent_type != TST_INFO
        || signed.to_der()? != info.content.to_der()?
    {
        return Err(Error::Unsupported);
    }
    let verified = PureRust::verify_signed(signed, None)?;
    let tst = TstInfo::from_der(&verified.content)?;
    Ok((verified.certificate, tst))
}

fn check_token(value: &Any, signature: &[u8]) -> Result<()> {
    let (_, tst) = token_details(value)?;
    let imprint = tst.message_imprint;
    let alg = imprint.hash_algorithm;
    let hash = [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
        DigestAlgorithm::Gost34311,
        DigestAlgorithm::Kupyna256,
    ]
    .into_iter()
    .find(|h| h.oid() == alg.oid)
    .ok_or(Error::Unsupported)?;
    if tst.version != TspVersion::V1
        || tst.extensions.iter().flatten().any(|e| e.critical)
        || alg.parameters.is_some_and(|p| !p.is_null())
    {
        return Err(Error::Unsupported);
    }
    if imprint.hashed_message.as_bytes() != hash.hash(signature) {
        return Err(Error::InvalidSignature);
    }
    Ok(())
}

// RFC 5126 §§6.3.5–6.3.6. Older CAdES-X-L places the material in
// unsigned attributes. Its OCSP entries are BasicOCSPResponse, not OCSPResponse.
pub(super) const CERT_VALUES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.23");
pub(super) const REV_VALUES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.24");

#[derive(der::Sequence, Default)]
struct RevocationValues {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    crls: Option<Vec<x509_cert::crl::CertificateList>>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    ocsp: Option<Vec<BasicOcspResponse>>,
}

fn unsigned(env: &Envelope, oid: ObjectIdentifier) -> Result<Option<&Any>> {
    let signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
    let mut entries = signer
        .unsigned_attrs
        .iter()
        .flat_map(|set| set.iter())
        .filter(|a| a.oid == oid);
    let Some(attr) = entries.next() else {
        return Ok(None);
    };
    if entries.next().is_some() || attr.values.len() != 1 {
        return Err(Error::Unsupported);
    }
    Ok(attr.values.get(0))
}

fn legacy(env: &Envelope) -> Result<RevocationValues> {
    Ok(unsigned(env, REV_VALUES)?
        .map(Any::decode_as)
        .transpose()?
        .unwrap_or_default())
}

pub(super) fn crls(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let env = parse_cms_envelope(bytes)?;
    let mut out = Vec::new();
    for item in env
        .revocations
        .iter()
        .flat_map(|set| set.iter())
        .filter(|item| item.tag() == Tag::Sequence)
    {
        out.push(item.to_der()?);
    }
    for list in legacy(&env)?.crls.into_iter().flatten() {
        out.push(list.to_der()?);
    }
    Ok(out)
}

pub(super) fn verify(bytes: &[u8], manifest: &[u8]) -> Result<(VerifiedContent, Evidence)> {
    verify_cms(bytes, Some(manifest))
}
pub(super) fn verify_cms(
    bytes: &[u8],
    original: Option<&[u8]>,
) -> Result<(VerifiedContent, Evidence)> {
    let env = parse_cms_envelope(bytes)?;
    let mut evidence = Evidence::default();
    let signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
    if let Some(value) = unsigned(&env, TIMESTAMP)? {
        check_token(value, signer.signature.as_bytes())?;
        evidence.timestamp_token = Some(value.to_der()?);
    }
    if let Some(value) = unsigned(&env, CERT_VALUES)? {
        evidence.certificates = value.decode_as::<Vec<Certificate>>()?;
    }
    for basic in legacy(&env)?.ocsp.into_iter().flatten() {
        evidence
            .ocsp_responses
            .push(OcspResponse::successful(basic)?.to_der()?);
    }
    if let Some(choices) = env.revocations {
        if choices.is_empty() {
            return Err(Error::Unsupported);
        }
        let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(id) = &signer.sid else {
            return Err(Error::Unsupported);
        };
        let mut covers_signer = false;
        for item in choices.iter() {
            if item.tag() == Tag::Sequence {
                let _: x509_cert::crl::CertificateList = item.decode_as()?;
                continue;
            }
            if item.tag() != OTHER {
                return Err(Error::Unsupported);
            }
            let other: Other = Any::new(Tag::Sequence, item.value())?.decode_as()?;
            let r = other.response;
            let body = r.response_bytes.as_ref().ok_or(Error::Unsupported)?;
            if other.oid != OCSP
                || r.response_status != OcspResponseStatus::Successful
                || body.response_type != BASIC
            {
                return Err(Error::Unsupported);
            }
            let basic = BasicOcspResponse::from_der(body.response.as_bytes())?;
            if basic.tbs_response_data.responses.is_empty() {
                return Err(Error::Unsupported);
            }
            for single in basic.tbs_response_data.responses {
                if single.cert_id.serial_number == id.serial_number {
                    // Only the trust layer authenticates the responder, full CertID and status.
                    covers_signer = true;
                }
            }
            evidence.ocsp_responses.push(r.to_der()?);
        }
        if !covers_signer {
            return Err(Error::Package("missing OCSP response for signer serial"));
        }
    }
    let verified = PureRust::verify_signed(
        SignedData {
            version: env.version,
            digest_algorithms: env.digest_algorithms,
            encap_content_info: env.encap_content_info,
            certificates: Some(env.certificates.clone()),
            crls: None,
            signer_infos: env.signer_infos,
        },
        original,
    )?;
    for choice in env.certificates.0.iter() {
        if let CertificateChoices::Certificate(c) = choice
            && c != &verified.certificate
            && !evidence.certificates.contains(c)
        {
            evidence.certificates.push(c.clone());
        }
    }
    Ok((verified, evidence))
}

pub(super) fn extend(bytes: &[u8], evidence: Evidence) -> Result<Vec<u8>> {
    extend_with_crls(bytes, evidence, &[])
}

fn add_timestamp(env: &mut Envelope, token: &[u8]) -> Result<()> {
    let mut signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?.clone();
    let attrs = signer.unsigned_attrs.get_or_insert_with(Attributes::new);
    if attrs.iter().any(|a| a.oid == TIMESTAMP) {
        return Err(Error::Unsupported);
    }
    attrs.insert(Attribute {
        oid: TIMESTAMP,
        values: SetOfVec::from_iter([Any::from_der(token)?])?,
    })?;
    env.signer_infos = SignerInfos(SetOfVec::from_iter([signer])?);
    Ok(())
}

pub(super) fn timestamp_only(bytes: &[u8], token: &[u8]) -> Result<Vec<u8>> {
    let mut env = parse(bytes)?;
    add_timestamp(&mut env, token)?;
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&env)?,
    }
    .to_der()?)
}

pub(super) fn extend_with_crls(
    bytes: &[u8],
    evidence: Evidence,
    crls: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let mut env = parse(bytes)?;
    if env.revocations.is_some() || evidence.ocsp_responses.is_empty() {
        return Err(Error::Package("expected base signature and OCSP responses"));
    }
    let token = evidence
        .timestamp_token
        .ok_or(Error::Package("missing timestamp token"))?;
    add_timestamp(&mut env, &token)?;
    for c in evidence.certificates {
        let entry = CertificateChoices::Certificate(c);
        if !env.certificates.0.iter().any(|x| x == &entry) {
            env.certificates.0.insert(entry)?;
        }
    }
    let mut responses = SetOfVec::new();
    for raw in evidence.ocsp_responses {
        let other = Other {
            oid: OCSP,
            response: OcspResponse::from_der(&raw)?,
        };
        responses.insert(Any::new(OTHER, Any::encode_from(&other)?.value())?)?;
    }
    for crl in crls {
        responses.insert(Any::from_der(crl)?)?;
    }
    env.revocations = Some(responses);
    env.version = CmsVersion::V5;
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&env)?,
    }
    .to_der()?)
}

impl Evidence {
    /// Decode a full RFC 3161 response. Token integrity and binding are checked
    /// by Package::with_evidence, not by this transport conversion.
    pub fn from_responses(
        tsr: &[u8],
        certificates: Vec<Certificate>,
        ocsp_responses: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let response = x509_tsp::TimeStampResp::from_der(tsr)?;
        if !matches!(response.status.status as u8, 0 | 1) || response.status.fail_info.is_some() {
            return Err(Error::Package("timestamp request rejected"));
        }
        let token = response
            .time_stamp_token
            .ok_or(Error::Package("missing timestamp token"))?;
        Ok(Self {
            certificates,
            ocsp_responses,
            timestamp_token: Some(token.to_der()?),
        })
    }
}

pub(super) fn certificate_values(
    evidence: &Evidence,
    report: &super::trust::Validation,
) -> Result<Attribute> {
    // CompleteCertificateRefs covers every issuer, including the pinned anchor.
    // LT can rely on a local anchor, but IIT requires its DER in CertificateValues.
    // Keep TSA and OCSP certificates too. Embedded values never grant trust.
    let mut certificates = evidence.certificates.clone();
    for issuer in report.signer_path.iter().skip(1) {
        if !certificates.contains(issuer) {
            certificates.push(issuer.clone());
        }
    }
    Ok(Attribute {
        oid: CERT_VALUES,
        values: SetOfVec::from_iter([Any::encode_from(&certificates)?])?,
    })
}

pub(super) fn legacy_values(
    package: &super::Package,
    report: &super::trust::Validation,
) -> Result<Vec<u8>> {
    let mut env = parse(package.signature())?;
    let mut signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?.clone();
    let attrs = signer.unsigned_attrs.as_mut().ok_or(Error::Unsupported)?;
    let evidence = package.evidence();
    let mut basic = Vec::new();
    for bytes in &evidence.ocsp_responses {
        let body = OcspResponse::from_der(bytes)?
            .response_bytes
            .ok_or(Error::Unsupported)?;
        basic.push(BasicOcspResponse::from_der(body.response.as_bytes())?);
    }
    let lists = crls(package.signature())?
        .iter()
        .map(|v| x509_cert::crl::CertificateList::from_der(v))
        .collect::<der::Result<Vec<_>>>()?;
    let values = RevocationValues {
        crls: (!lists.is_empty()).then_some(lists),
        ocsp: Some(basic),
    };
    attrs.insert(Attribute {
        oid: REV_VALUES,
        values: SetOfVec::from_iter([Any::encode_from(&values)?])?,
    })?;
    attrs.insert(certificate_values(evidence, report)?)?;
    env.version = CmsVersion::V1;
    env.certificates = CertificateSet(SetOfVec::from_iter([CertificateChoices::Certificate(
        package.signer().clone(),
    )])?);
    env.revocations = None;
    env.signer_infos = SignerInfos(SetOfVec::from_iter([signer])?);
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&env)?,
    }
    .to_der()?)
}

#[cfg(test)]
pub(super) fn attached_fixture(bytes: &[u8], doc: &[u8]) -> Result<Vec<u8>> {
    let mut env = parse(bytes)?;
    env.encap_content_info.econtent = Some(Any::encode_from(&OctetString::new(doc)?)?);
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&env)?,
    }
    .to_der()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asice::Package;

    #[test]
    #[ignore = "set UA_KEP_ASICE to a local ASiC-E with timestamp and OCSP"]
    fn reassemble_external_evidence() -> Result<()> {
        let raw = std::fs::read(std::env::var_os("UA_KEP_ASICE").unwrap())?;
        let package = Package::read(&raw)?;
        let mut env = parse(package.signature())?;
        let mut signer = env.signer_infos.0.get(0).unwrap().clone();
        signer.unsigned_attrs = None;
        env.signer_infos = SignerInfos(SetOfVec::from_iter([signer])?);
        env.certificates = CertificateSet(SetOfVec::from_iter([CertificateChoices::Certificate(
            package.signer().clone(),
        )])?);
        env.revocations = None;
        env.version = CmsVersion::V1;
        let base = ContentInfo {
            content_type: SIGNED_DATA,
            content: Any::encode_from(&env)?,
        }
        .to_der()?;
        let plain = Package::assemble(
            package.name(),
            package.document().to_vec(),
            package.manifest().to_vec(),
            base,
        )?;
        let rebuilt = plain.with_evidence(package.evidence().clone())?;
        assert!(rebuilt.signature() == package.signature());
        assert_eq!(
            Package::read(&rebuilt.to_bytes()?)?.document(),
            package.document()
        );
        Ok(())
    }
}
