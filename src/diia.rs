//! Diia callbacks after HTTP multipart parsing. The caller authenticates the session and pins.
use crate::{Certificate, DigestAlgorithm, Error, Provider, PureRust, Result, keys::KeyStore};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use x509_cert::ext::pkix::KeyUsage;
use zeroize::Zeroizing;

#[cfg(feature = "multi-sharing")]
mod multi;
#[cfg(feature = "multi-sharing")]
pub use multi::MultiSharingRequest;

const MAX_ITEMS: usize = 32;
const MAX_TOTAL: usize = 64 * 1024 * 1024;
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !matches!(s, "." | "..")
        && !s.contains(['/', '\\'])
        && !s.chars().any(char::is_control)
}

/// The original bytes or a raw digest retained when the signing request was created.
pub enum Original<'a> {
    /// The original file bytes.
    File(&'a [u8]),
    /// A digest saved when the request was created, with its algorithm.
    Hash(DigestAlgorithm, &'a [u8]),
}
/// One verified item of a signing callback.
pub struct SignedFile {
    /// File name from the request.
    pub name: String,
    /// Detached DER CMS signature.
    pub signature: Vec<u8>,
}
#[derive(Deserialize)]
struct Callback {
    #[serde(rename = "signedItems")]
    items: Vec<Item>,
}
#[derive(Deserialize)]
struct Item {
    name: String,
    signature: String,
}

/// Verify every signedItems entry under one independently authenticated signing certificate.
/// The supplied names must match the complete original request.
pub fn verify_signing(
    encoded: &str,
    expected: &[(&str, Original<'_>)],
    signer: &Certificate,
) -> Result<Vec<SignedFile>> {
    if encoded.len() > MAX_TOTAL || expected.is_empty() || expected.len() > MAX_ITEMS {
        return Err(Error::InvalidPacket);
    }
    let mut files = BTreeMap::new();
    let mut remaining = MAX_TOTAL;
    for (name, original) in expected {
        if !valid_name(name) || files.insert(*name, original).is_some() {
            return Err(Error::InvalidPacket);
        }
        if let Original::File(bytes) = original {
            remaining = remaining
                .checked_sub(bytes.len())
                .ok_or(Error::InvalidPacket)?;
        }
    }
    if !signer
        .tbs_certificate
        .get::<KeyUsage>()?
        .is_some_and(|(_, u)| u.digital_signature() || u.non_repudiation())
    {
        return Err(Error::Key);
    }
    let verifier = PureRust::verifier(signer.clone())?;
    let raw = STANDARD.decode(encoded).map_err(|_| Error::InvalidPacket)?;
    let callback: Callback = serde_json::from_slice(&raw).map_err(|_| Error::InvalidPacket)?;
    if callback.items.len() != expected.len() {
        return Err(Error::InvalidPacket);
    }
    let mut verified = vec![];
    for item in callback.items {
        let input = files
            .remove(item.name.as_str())
            .ok_or(Error::InvalidPacket)?;
        if item.signature.len() > 6 * 1024 * 1024 {
            return Err(Error::InvalidPacket);
        }
        let sig = STANDARD
            .decode(item.signature)
            .map_err(|_| Error::InvalidPacket)?;
        if sig.first() != Some(&0x30) {
            return Err(Error::InvalidPacket);
        }
        match input {
            Original::File(bytes) => verifier.verify_detached(bytes, &sig)?,
            Original::Hash(alg, digest) => verifier.verify_detached_hash(*alg, digest, &sig)?,
        }
        verified.push(SignedFile {
            name: item.name,
            signature: sig,
        });
    }
    Ok(verified)
}

/// One encrypted document part. Use the logical document type without a trailing [].
pub struct DocumentPart<'a> {
    /// Logical document type, such as `taxpayer-card`.
    pub document_type: &'a str,
    /// File name as listed in the signed metadata.
    pub file_name: &'a str,
    /// Base64 of the encrypted envelope.
    pub encoded: &'a str,
}
/// One decrypted and verified document. Contains personal data.
pub struct SharedDocument {
    /// Logical document type from the signed metadata.
    pub document_type: String,
    /// File name from the signed metadata.
    pub file_name: String,
    pdf: Zeroizing<Vec<u8>>,
    signed: Zeroizing<Vec<u8>>,
    user_signature: Option<Zeroizing<Vec<u8>>>,
}
impl SharedDocument {
    /// Original PDF bytes.
    pub fn pdf(&self) -> &[u8] {
        &self.pdf
    }
    /// Detached user signature for multi-sharing. Absent in classic multipart sharing.
    pub fn user_signature(&self) -> Option<&[u8]> {
        self.user_signature.as_ref().map(|s| s.as_slice())
    }
    /// Attached CMS for classic sharing, detached Diia seal for multi-sharing.
    pub fn signed_cms(&self) -> &[u8] {
        &self.signed
    }
}
/// Verified result of a sharing callback. Contains personal data.
pub struct SharingPacket {
    metadata: Zeroizing<Vec<u8>>,
    signature: Zeroizing<Vec<u8>>,
    /// Every document of the packet. Partial packets are rejected.
    pub documents: Vec<SharedDocument>,
}
impl SharingPacket {
    /// Original bytes of the signed metadata.
    pub fn metadata_json(&self) -> &[u8] {
        &self.metadata
    }
    /// CMS signature of the metadata.
    pub fn signed_metadata(&self) -> &[u8] {
        &self.signature
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    #[serde(default)]
    request_id: String,
    #[cfg(feature = "multi-sharing")]
    #[serde(default)]
    offer_request_id: String,
    document_types: Vec<String>,
    #[serde(deserialize_with = "unique_data")]
    data: BTreeMap<String, Records>,
    #[serde(default)]
    error_documents: Vec<serde_json::Value>,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Records {
    One(Record),
    Many(Vec<Record>),
}
#[derive(Deserialize)]
struct Record {
    #[serde(rename = "fileName")]
    file_name: String,
}
fn unique_data<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, Records>, D::Error> {
    struct Types;
    impl<'de> serde::de::Visitor<'de> for Types {
        type Value = BTreeMap<String, Records>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("document types")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut result = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                if result.len() >= MAX_ITEMS || result.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("ambiguous document list"));
                }
            }
            Ok(result)
        }
    }
    deserializer.deserialize_map(Types)
}

/// Credentials for the classic encrypted multipart sharing profile.
pub struct SharingReceiver<'a> {
    /// Key for decryption.
    pub key: &'a KeyStore,
    /// Your key-agreement certificate that matches `key`.
    pub recipient: &'a Certificate,
    /// Authenticated sender certificates for static key agreement.
    pub originators: &'a [Certificate],
    /// Expected Diia seal certificate.
    pub seal: &'a Certificate,
}
impl SharingReceiver<'_> {
    /// Pass the expected request ID from local state. Metadata links parts by name and type.
    /// A name match alone cannot establish that a PDF was issued for this exact request.
    pub fn open(
        &self,
        expected_id: &str,
        encoded_metadata: &str,
        parts: &[DocumentPart<'_>],
    ) -> Result<SharingPacket> {
        self.receive(expected_id, encoded_metadata, parts)
            .map_err(|_| Error::InvalidPacket)
    }
    fn receive(
        &self,
        expected_id: &str,
        encoded_metadata: &str,
        parts: &[DocumentPart<'_>],
    ) -> Result<SharingPacket> {
        if expected_id.trim().is_empty() || parts.is_empty() || parts.len() > MAX_ITEMS {
            return Err(Error::InvalidPacket);
        }
        let mut budget = MAX_TOTAL
            .checked_sub(encoded_metadata.len())
            .ok_or(Error::InvalidPacket)?;
        for part in parts {
            budget = budget
                .checked_sub(part.encoded.len())
                .ok_or(Error::InvalidPacket)?;
        }
        let decrypt = |encoded: &str| {
            self.key
                .open_signed_part(encoded, self.recipient, self.originators, self.seal)
        };
        let (signature, metadata) = decrypt(encoded_metadata)?;
        if metadata.len() > 4 * 1024 * 1024 {
            return Err(Error::InvalidPacket);
        }
        let m: Metadata = serde_json::from_slice(&metadata).map_err(|_| Error::InvalidPacket)?;
        if m.request_id != expected_id {
            return Err(Error::InvalidPacket);
        }
        let mut names = m.document_names(parts.len())?;
        let mut documents = Vec::new();
        for part in parts {
            let typ = names.remove(part.file_name).ok_or(Error::InvalidPacket)?;
            if typ != part.document_type {
                return Err(Error::InvalidPacket);
            }
            let (signed, pdf) = decrypt(part.encoded)?;
            if !pdf.starts_with(b"%PDF-") {
                return Err(Error::InvalidPacket);
            }
            documents.push(SharedDocument {
                document_type: typ,
                file_name: part.file_name.into(),
                pdf,
                signed,
                user_signature: None,
            });
        }
        Ok(SharingPacket {
            metadata,
            signature,
            documents,
        })
    }
}

impl Metadata {
    fn document_names(self, count: usize) -> Result<BTreeMap<String, String>> {
        let types = self.document_types.iter().collect::<BTreeSet<_>>();
        if !self.error_documents.is_empty()
            || types.len() != self.document_types.len()
            || !types.iter().copied().eq(self.data.keys())
        {
            return Err(Error::InvalidPacket);
        }
        let mut names = BTreeMap::new();
        for (typ, records) in self.data {
            if !valid_name(&typ) {
                return Err(Error::InvalidPacket);
            }
            let items = match records {
                Records::One(r) => vec![r],
                Records::Many(v) => v,
            };
            if items.is_empty() {
                return Err(Error::InvalidPacket);
            }
            for r in items {
                if !valid_name(&r.file_name)
                    || names.len() >= count
                    || names.insert(r.file_name, typ.clone()).is_some()
                {
                    return Err(Error::InvalidPacket);
                }
            }
        }
        if names.len() != count {
            return Err(Error::InvalidPacket);
        }
        Ok(names)
    }
}
