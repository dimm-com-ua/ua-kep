//! Bounded CMS co-signatures and RFC 5652 countersignatures.
use super::*;
pub(super) const COUNTER: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.6");
pub(super) fn has_counters(s: &SignerInfo) -> bool {
    s.unsigned_attrs
        .iter()
        .flat_map(|a| a.iter())
        .any(|a| a.oid == COUNTER)
}
fn id(s: &SignerInfo) -> [u8; 32] {
    Sha256::digest(s.signature.as_bytes()).into()
}

/// Integrity result for one signature. A failed check never authenticates the named certificate.
pub struct SignatureCheck {
    /// SHA-256 of the signature value.
    pub id: [u8; 32],
    /// Identifier of the countersigned signature, or None for a primary one.
    pub parent: Option<[u8; 32]>,
    /// Certificate named by the signature.
    pub certificate: Certificate,
    /// Dotted OID of the signature algorithm.
    pub signature_oid: String,
    /// Hash function on success, otherwise the reason this signature failed.
    pub digest: Result<DigestAlgorithm>,
}
/// Individual results for every signature in a CMS container.
pub struct SignatureSet {
    /// Exact signed bytes.
    pub content: Vec<u8>,
    /// Primary signatures and countersignatures.
    pub signatures: Vec<SignatureCheck>,
}
impl SignatureSet {
    /// Fail unless every signature is valid. Does not check who signed.
    pub fn require_valid(&self) -> Result<()> {
        if self.signatures.is_empty() || self.signatures.iter().any(|s| s.digest.is_err()) {
            Err(Error::InvalidSignature)
        } else {
            Ok(())
        }
    }
}

fn examine(signed: &SignedData, original: Option<&[u8]>) -> Result<SignatureSet> {
    if signed.version != CmsVersion::V1
        || signed.crls.is_some()
        || signed.signer_infos.0.len() > 32
        || signed.certificates.as_ref().is_none_or(|c| c.0.len() > 64)
    {
        return Err(Error::Unsupported);
    }
    let content = match (&signed.encap_content_info.econtent, original) {
        (None, Some(bytes)) => bytes.to_vec(),
        (Some(v), None) => v.decode_as::<OctetString>()?.into_bytes(),
        _ => return Err(Error::Unsupported),
    };
    let mut checks = vec![];
    for signer in signed.signer_infos.0.iter() {
        visit(signed, signer, &content, None, 0, &mut checks)?;
    }
    Ok(SignatureSet {
        content,
        signatures: checks,
    })
}
fn visit(
    signed: &SignedData,
    s: &SignerInfo,
    data: &[u8],
    parent: Option<[u8; 32]>,
    depth: u8,
    checks: &mut Vec<SignatureCheck>,
) -> Result<()> {
    let key = id(s);
    if depth > 4 || checks.len() >= 64 || checks.iter().any(|e| e.id == key) {
        return Err(Error::Unsupported);
    }
    let cert = PureRust::find_certificate(signed, s)?;
    let digest = PureRust::verifier(cert.clone())
        .and_then(|v| v.verify_info(data, signed, s, parent.is_some(), None));
    checks.push(SignatureCheck {
        id: key,
        parent,
        certificate: cert.clone(),
        signature_oid: s.signature_algorithm.oid.to_string(),
        digest,
    });
    for attr in s
        .unsigned_attrs
        .iter()
        .flat_map(|a| a.iter())
        .filter(|a| a.oid == COUNTER)
    {
        if attr.values.is_empty() {
            return Err(Error::InvalidSignature);
        }
        for value in attr.values.iter() {
            let child: SignerInfo = value.decode_as()?;
            if Any::encode_from(&child)? != *value {
                return Err(Error::Unsupported);
            }
            visit(
                signed,
                &child,
                s.signature.as_bytes(),
                Some(key),
                depth + 1,
                checks,
            )?;
        }
    }
    Ok(())
}
fn parse(bytes: &[u8], doc: Option<&[u8]>) -> Result<SignedData> {
    if bytes.len() > 68 * 1024 * 1024 || doc.is_some_and(|d| d.len() > 64 * 1024 * 1024) {
        return Err(Error::Unsupported);
    }
    parse_signed_data(bytes)
}

impl PureRust {
    /// Sign and encapsulate the exact document bytes.
    pub fn sign_attached(&self, document: &[u8]) -> Result<Vec<u8>> {
        self.sign_cms(document, CmsProfile::Basic, true)
    }
    /// Check each CMS v1 signature. Call require_valid() before accepting the set.
    pub fn check_signatures(signature: &[u8], original: Option<&[u8]>) -> Result<SignatureSet> {
        examine(&parse(signature, original)?, original)
    }
    /// Append an independent signature over the original document.
    pub fn co_sign(&self, signature: &[u8], original: Option<&[u8]>) -> Result<Vec<u8>> {
        self.append(signature, original, None)
    }
    /// Countersign a top-level signature by SHA-256 of its signature octets.
    pub fn countersign(
        &self,
        signature: &[u8],
        original: Option<&[u8]>,
        target: [u8; 32],
    ) -> Result<Vec<u8>> {
        self.append(signature, original, Some(target))
    }
    fn append(
        &self,
        signature: &[u8],
        original: Option<&[u8]>,
        target: Option<[u8; 32]>,
    ) -> Result<Vec<u8>> {
        let mut signed = parse(signature, original)?;
        let checked = examine(&signed, original)?;
        checked.require_valid()?;
        if checked
            .signatures
            .iter()
            .any(|e| e.parent == target && e.certificate == self.cert)
        {
            return Err(Error::Key);
        }
        let mut signers = signed.signer_infos.0.iter().cloned().collect::<Vec<_>>();
        if let Some(target) = target {
            let parent = signers
                .iter_mut()
                .find(|s| id(s) == target)
                .ok_or(Error::InvalidSignature)?;
            let child = self.sign_info(parent.signature.as_bytes(), CmsProfile::Basic, true)?;
            parent
                .unsigned_attrs
                .get_or_insert_with(Attributes::new)
                .insert(Attribute {
                    oid: COUNTER,
                    values: SetOfVec::from_iter([Any::encode_from(&child)?])?,
                })?;
        } else {
            let extra = self.sign_info(&checked.content, CmsProfile::Basic, false)?;
            if !signed
                .digest_algorithms
                .iter()
                .any(|a| a.oid == extra.digest_alg.oid)
            {
                signed.digest_algorithms.insert(extra.digest_alg.clone())?;
            }
            signers.push(extra);
        }
        signed.signer_infos = SignerInfos(SetOfVec::from_iter(signers)?);
        let certificates = &mut signed.certificates.as_mut().ok_or(Error::Key)?.0;
        let choice = CertificateChoices::Certificate(self.cert.clone());
        if !certificates.iter().any(|c| c == &choice) {
            certificates.insert(choice)?
        }
        let output = ContentInfo {
            content_type: SIGNED_DATA,
            content: Any::encode_from(&signed)?,
        }
        .to_der()?;
        Self::check_signatures(&output, original)?.require_valid()?;
        Ok(output)
    }
}
