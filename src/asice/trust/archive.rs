//! ETSI EN 319 122-1 §§5.5.2–3. One SignerInfo, SHA-256, exact evidence coverage.
use super::*;
use cms::signed_data::{SignerInfo, SignerInfos};
use der::asn1::OctetString;
use sha2::{Digest, Sha256};
use x509_cert::{
    attr::{Attribute, Attributes},
    spki::AlgorithmIdentifierOwned,
};
use x509_tsp::{MessageImprint, TspVersion};

const ARCHIVE: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1733.2.4");
const INDEX: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.19122.1.5");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const LIMIT: usize = 16;

#[derive(der::Sequence)]
struct HashIndex {
    algorithm: AlgorithmIdentifierOwned,
    certs: Vec<OctetString>,
    revocations: Vec<OctetString>,
    unsigned: Vec<OctetString>,
}
fn hash(data: impl AsRef<[u8]>) -> Result<OctetString> {
    Ok(OctetString::new(Sha256::digest(data).to_vec())?)
}
fn index(env: &evidence::Envelope, attrs: &Attributes) -> Result<Any> {
    let mut unsigned = vec![];
    for attr in attrs.iter() {
        if attr.values.is_empty() {
            return Err(Error::Unsupported);
        }
        for value in attr.values.iter() {
            let mut bytes = attr.oid.to_der()?;
            bytes.extend(value.to_der()?);
            unsigned.push(hash(bytes)?);
        }
    }
    Ok(Any::encode_from(&HashIndex {
        algorithm: AlgorithmIdentifierOwned {
            oid: SHA256,
            parameters: None,
        },
        certs: env
            .certificates
            .0
            .iter()
            .map(|c| hash(c.to_der()?))
            .collect::<Result<_>>()?,
        revocations: env
            .revocations
            .iter()
            .flat_map(|r| r.iter())
            .map(|r| hash(r.to_der()?))
            .collect::<Result<_>>()?,
        unsigned,
    })?)
}
fn imprint(s: &SignerInfo, doc: &[u8], idx: &Any) -> Result<MessageImprint> {
    let mut fixed = s.clone();
    fixed.unsigned_attrs = None;
    let mut input = DATA.to_der()?;
    input.extend(Sha256::digest(doc));
    // Drop only the outer SEQUENCE header. signedAttrs retains its implicit [0] tag.
    input.extend(Any::encode_from(&fixed)?.value());
    input.extend(idx.to_der()?);
    evidence::imprint(&input)
}
fn single(attr: &Attribute) -> Result<&Any> {
    if attr.values.len() != 1 {
        return Err(Error::Unsupported);
    }
    attr.values.get(0).ok_or(Error::Unsupported)
}
fn stamp_index(token: &Any) -> Result<Any> {
    let ci: ContentInfo = token.decode_as()?;
    let signed: SignedData = ci.content.decode_as()?;
    let signer = signed.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
    let attrs = signer.unsigned_attrs.as_ref().ok_or(Error::Unsupported)?;
    let mut indexes = attrs.iter().filter(|a| a.oid == INDEX);
    let value = single(indexes.next().ok_or(Error::Unsupported)?)?;
    if indexes.next().is_some() {
        return Err(Error::Unsupported);
    }
    Ok(value.clone())
}
fn add_index(raw: &[u8], idx: Any) -> Result<Any> {
    let mut ci = ContentInfo::from_der(raw)?;
    let mut signed: SignedData = ci.content.decode_as()?;
    if signed.signer_infos.0.len() != 1 {
        return Err(Error::Unsupported);
    }
    let mut s = signed
        .signer_infos
        .0
        .get(0)
        .ok_or(Error::Unsupported)?
        .clone();
    let attrs = s.unsigned_attrs.get_or_insert_with(Attributes::new);
    if attrs.iter().any(|a| a.oid == INDEX) {
        return Err(Error::Unsupported);
    }
    attrs.insert(Attribute {
        oid: INDEX,
        values: SetOfVec::from_iter([idx])?,
    })?;
    signed.signer_infos = SignerInfos(SetOfVec::from_iter([s])?);
    ci.content = Any::encode_from(&signed)?;
    Ok(Any::encode_from(&ci)?)
}

/// Optional independently cached status evidence for one archive TSA at its own validation instant.
#[derive(Default)]
pub struct ArchiveStatus {
    /// Full DER OCSPResponse values. Empty means the embedded evidence is used.
    pub ocsp_responses: Vec<Vec<u8>>,
    /// Additional DER CRLs.
    pub crls: Vec<Vec<u8>>,
}

impl TrustStore {
    fn archive_chain(
        &self,
        sig: &[u8],
        original: Option<&[u8]>,
        statuses: &[ArchiveStatus],
        appending: bool,
    ) -> Result<(Validation, evidence::Envelope, Vec<u8>)> {
        if sig.len()
            > super::super::MAX_SIG
                + if original.is_none() {
                    super::super::MAX_DATA
                } else {
                    0
                }
            || original.is_some_and(|d| d.len() > super::super::MAX_DATA)
        {
            return Err(Error::Trust("archive input size"));
        }
        let (verified, material) = evidence::verify_cms(sig, original)?;
        if verified.content.len() > super::super::MAX_DATA
            || (original.is_none() && sig.len() - verified.content.len() > super::super::MAX_SIG)
        {
            return Err(Error::Trust("archive content size"));
        }
        let mut ctx = Context::from_parts(self, sig, material, None)?;
        let mut report = ctx.validate(&verified.certificate)?;
        let env = evidence::parse_cms_envelope(sig)?;
        let signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
        let mut covered = Attributes::new();
        let mut stamps = vec![];
        for attr in signer
            .unsigned_attrs
            .as_ref()
            .ok_or(Error::Unsupported)?
            .iter()
        {
            if attr.oid != ARCHIVE {
                covered.insert(attr.clone())?;
                continue;
            }
            if stamps.len() >= LIMIT {
                return Err(Error::Trust("archive chain limit"));
            }
            let token = single(attr)?;
            let (tsa, tst) = evidence::token_details(token)?;
            let at = tst.gen_time.to_unix_duration().as_secs();
            if tst.version != TspVersion::V1
                || tst.extensions.iter().flatten().any(|e| e.critical)
                || at < report.timestamp_unix
                || at > ctx.now + SKEW
                || report.tsa_path.first() != Some(&tsa)
            {
                return Err(Error::Trust("archive TSA or time"));
            }
            stamps.push((at, attr, tsa, tst.message_imprint));
        }
        stamps.sort_by_key(|v| v.0);
        if statuses.len() > stamps.len() + usize::from(appending) {
            return Err(Error::Trust("unexpected archive evidence"));
        }
        for (i, (at, attr, tsa, actual)) in stamps.into_iter().enumerate() {
            let idx = stamp_index(single(attr)?)?;
            if report.archive_times.last().is_some_and(|prev| *prev >= at)
                || idx != index(&env, &covered)?
                || !same_imprint(&actual, &imprint(signer, &verified.content, &idx)?)
            {
                return Err(Error::Trust("archive coverage, chronology or imprint"));
            }
            let mut material = ctx.material.clone();
            if let Some(status) = statuses.get(i)
                && !status.ocsp_responses.is_empty()
            {
                material.ocsp_responses.clone_from(&status.ocsp_responses)
            }
            let mut historical = Context::from_parts(self, sig, material, None)?;
            if let Some(status) = statuses.get(i) {
                historical.crls.extend_from_slice(&status.crls)
            }
            let chain = historical.chain(&tsa, Role::Tsa, at)?;
            for (n, pair) in chain.windows(2).enumerate() {
                historical.status(&pair[0], &pair[1], at, n == 0)?;
            }
            report.archive_times.push(at);
            covered.insert(attr.clone())?;
        }
        Ok((report, env, verified.content))
    }
    /// Require a complete archive chain in addition to LT validation.
    pub fn validate_lta(
        &self,
        sig: &[u8],
        original: Option<&[u8]>,
        statuses: &[ArchiveStatus],
    ) -> Result<Validation> {
        let (v, _, _) = self.archive_chain(sig, original, statuses, false)?;
        if v.archive_times.is_empty() {
            return Err(Error::Trust("missing archive timestamp"));
        }
        Ok(v)
    }
    /// Return DER RFC 3161 request. Retain it to match the response.
    pub fn archive_request(
        &self,
        sig: &[u8],
        original: Option<&[u8]>,
        statuses: &[ArchiveStatus],
    ) -> Result<Vec<u8>> {
        let (v, env, doc) = self.archive_chain(sig, original, statuses, false)?;
        if v.archive_times.len() >= LIMIT {
            return Err(Error::Unsupported);
        }
        let signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
        let idx = index(
            &env,
            signer.unsigned_attrs.as_ref().ok_or(Error::Unsupported)?,
        )?;
        Ok(TimeStampReq {
            version: TspVersion::V1,
            message_imprint: imprint(signer, &doc, &idx)?,
            req_policy: None,
            nonce: Some(Uint::new(&rand::random::<[u8; 16]>())?.into()),
            cert_req: true,
            extensions: None,
        }
        .to_der()?)
    }
    /// Attach the archive timestamp only after nonce, binding and trust checks succeed.
    pub fn apply_archive(
        &self,
        sig: &[u8],
        original: Option<&[u8]>,
        request: &[u8],
        response: &[u8],
        statuses: &[ArchiveStatus],
    ) -> Result<Vec<u8>> {
        if request.len() > 4096 || response.len() > super::super::MAX_SIG || statuses.len() > LIMIT
        {
            return Err(Error::Unsupported);
        }
        let (v, mut env, doc) = self.archive_chain(sig, original, statuses, true)?;
        let req = TimeStampReq::from_der(request)?;
        let raw = Evidence::from_responses(response, vec![], vec![])?
            .timestamp_token
            .ok_or(Error::Unsupported)?;
        let (_, tst) = evidence::token_details(&Any::from_der(&raw)?)?;
        let mut signer = env.signer_infos.0.get(0).ok_or(Error::Unsupported)?.clone();
        let idx = index(
            &env,
            signer.unsigned_attrs.as_ref().ok_or(Error::Unsupported)?,
        )?;
        if v.archive_times.len() >= LIMIT
            || req.nonce.is_none()
            || req.nonce != tst.nonce
            || req.version != TspVersion::V1
            || req.req_policy.is_some_and(|p| p != tst.policy)
            || !same_imprint(&tst.message_imprint, &req.message_imprint)
            || req.message_imprint != imprint(&signer, &doc, &idx)?
        {
            return Err(Error::Trust("archive request mismatch"));
        }
        signer
            .unsigned_attrs
            .as_mut()
            .ok_or(Error::Unsupported)?
            .insert(Attribute {
                oid: ARCHIVE,
                values: SetOfVec::from_iter([add_index(&raw, idx)?])?,
            })?;
        env.signer_infos = SignerInfos(SetOfVec::from_iter([signer])?);
        let output = ContentInfo {
            content_type: SIGNED_DATA,
            content: Any::encode_from(&env)?,
        }
        .to_der()?;
        self.validate_lta(&output, original, statuses)?;
        Ok(output)
    }
    /// Add an archive timestamp to a package with LT evidence, using the signer's TSA.
    pub fn complete_lta(&self, lt: &Package, transport: &dyn Transport) -> Result<Package> {
        let req = self.archive_request(lt.signature(), Some(lt.signed_bytes()), &[])?;
        let response = Context::new(self, lt, Some(transport))?.fetch(
            lt.signer(),
            Service::Timestamp,
            &req,
        )?;
        let sig = self.apply_archive(
            lt.signature(),
            Some(lt.signed_bytes()),
            &req,
            &response,
            &[],
        )?;
        lt.replace_signature(sig)
    }
}
fn same_imprint(actual: &MessageImprint, expected: &MessageImprint) -> bool {
    actual.hash_algorithm.oid == SHA256
        && actual
            .hash_algorithm
            .parameters
            .as_ref()
            .is_none_or(Any::is_null)
        && actual.hashed_message == expected.hashed_message
}
