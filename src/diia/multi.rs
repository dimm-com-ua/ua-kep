//! Encrypted multi-sharing callback. No archive entry is written to disk.
use super::*;
use std::io::Read;
use zip::{AesMode, CompressionMethod};

const METADATA: &str = "metadata.json";
const META_SEAL: &str = "metadata.json.p7s";
const MAX_ENTRIES: usize = MAX_ITEMS * 3 + 2;
const SMALL: usize = 4 * 1024 * 1024;
type Buffer = Zeroizing<Vec<u8>>;
type Entries = BTreeMap<String, Buffer>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reference {
    #[serde(default)]
    request_id: String,
    offer_request_id: String,
}

/// A verified offer reference. Obtain the password through the application's
/// authenticated Diia client. The library retains no password or bearer token.
pub struct MultiSharingRequest<'a> {
    request_id: String,
    offer_id: String,
    seal: &'a Certificate,
}
impl<'a> SharingReceiver<'a> {
    /// Both expected identifiers must come from the pending request in local storage.
    pub fn multi_sharing_request(
        &self,
        expected_request: &str,
        expected_offer: &str,
        encode_data: &str,
    ) -> Result<MultiSharingRequest<'a>> {
        if expected_request.trim().is_empty()
            || expected_request.len() > 512
            || !identifier(expected_offer)
            || encode_data.len() > SMALL
        {
            return Err(Error::InvalidPacket);
        }
        let (_, plain) = self
            .key
            .open_signed_part(encode_data, self.recipient, self.originators, self.seal)
            .map_err(|_| Error::InvalidPacket)?;
        let reference: Reference =
            serde_json::from_slice(&plain).map_err(|_| Error::InvalidPacket)?;
        if reference.offer_request_id != expected_offer
            || (!reference.request_id.is_empty() && reference.request_id != expected_request)
        {
            return Err(Error::InvalidPacket);
        }
        Ok(MultiSharingRequest {
            request_id: expected_request.to_owned(),
            offer_id: reference.offer_request_id,
            seal: self.seal,
        })
    }
}

fn identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

impl MultiSharingRequest<'_> {
    /// Offer identifier confirmed by the signed callback.
    pub fn offer_request_id(&self) -> &str {
        &self.offer_id
    }
    /// Relative GET path for the configured Diia environment.
    pub fn password_path(&self) -> String {
        format!("/api/v1/acquirers/offer-request/{}/password", self.offer_id)
    }
    /// Accept the multipart field value after the HTTP layer removes multipart framing.
    pub fn open_base64(
        &self,
        field: &str,
        password: &[u8],
        user: &Certificate,
    ) -> Result<SharingPacket> {
        if field.len() > MAX_TOTAL.div_ceil(3) * 4 {
            return Err(Error::InvalidPacket);
        }
        let zip = STANDARD.decode(field).map_err(|_| Error::InvalidPacket)?;
        self.open(&zip, password, user)
    }
    /// Authenticate and verify all files using the independently trusted seal and user pins.
    pub fn open(
        &self,
        archive: &[u8],
        password: &[u8],
        user: &Certificate,
    ) -> Result<SharingPacket> {
        self.verify(archive, password, user)
            .map_err(|_| Error::InvalidPacket)
    }
    fn verify(&self, archive: &[u8], password: &[u8], user: &Certificate) -> Result<SharingPacket> {
        if user.tbs_certificate.subject_public_key_info
            == self.seal.tbs_certificate.subject_public_key_info
            || !user
                .tbs_certificate
                .get::<KeyUsage>()?
                .is_some_and(|(_, k)| k.digital_signature() || k.non_repudiation())
        {
            return Err(Error::Key);
        }
        let seal = PureRust::verifier(self.seal.clone())?;
        let user = PureRust::verifier(user.clone())?;
        let mut entries = read_archive(archive, password)?;
        let metadata = entries.remove(METADATA).ok_or(Error::InvalidPacket)?;
        let signature = verified_signature(&mut entries, META_SEAL, &metadata, &seal)?;
        let m: Metadata = serde_json::from_slice(&metadata).map_err(|_| Error::InvalidPacket)?;
        if (!m.request_id.is_empty() && m.request_id != self.request_id)
            || (!m.offer_request_id.is_empty() && m.offer_request_id != self.offer_id)
        {
            return Err(Error::InvalidPacket);
        }
        let names = m.document_names(entries.len() / 3)?;
        let mut documents = Vec::with_capacity(names.len());
        for (name, typ) in names {
            let pdf_name = name
                .strip_suffix(".p7s")
                .filter(|n| n.ends_with(".pdf"))
                .ok_or(Error::InvalidPacket)?;
            let pdf = entries.remove(pdf_name).ok_or(Error::InvalidPacket)?;
            if !pdf.starts_with(b"%PDF-") {
                return Err(Error::InvalidPacket);
            }
            let signed = verified_signature(&mut entries, &name, &pdf, &seal)?;
            let personal = verified_signature(&mut entries, &format!("user_{name}"), &pdf, &user)?;
            documents.push(SharedDocument {
                document_type: typ,
                file_name: pdf_name.into(),
                pdf,
                signed,
                user_signature: Some(personal),
            });
        }
        if !entries.is_empty() {
            return Err(Error::InvalidPacket);
        }
        Ok(SharingPacket {
            metadata,
            signature,
            documents,
        })
    }
}

fn verified_signature(
    entries: &mut Entries,
    name: &str,
    data: &[u8],
    verifier: &PureRust,
) -> Result<Buffer> {
    let raw = entries.remove(name).ok_or(Error::InvalidPacket)?;
    let der = if raw.first() == Some(&0x30) {
        raw
    } else {
        let encoded = Zeroizing::new(
            raw.iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect::<Vec<_>>(),
        );
        Zeroizing::new(
            STANDARD
                .decode(encoded.as_slice())
                .map_err(|_| Error::InvalidPacket)?,
        )
    };
    if der.first() != Some(&0x30) {
        return Err(Error::InvalidPacket);
    }
    verifier.verify_detached(data, &der)?;
    Ok(der)
}

fn read_archive(bytes: &[u8], password: &[u8]) -> Result<Entries> {
    if password.is_empty()
        || password.len() > 1024
        || bytes.len() > MAX_TOTAL
        || !bytes.starts_with(b"PK\x03\x04")
    {
        return Err(Error::InvalidPacket);
    }
    // Bound directory allocation before parsing. This profile excludes ZIP64 and comments.
    let end = bytes.last_chunk::<22>().ok_or(Error::InvalidPacket)?;
    let count = u16::from_le_bytes([end[10], end[11]]) as usize;
    let directory = u32::from_le_bytes([end[12], end[13], end[14], end[15]]) as usize;
    if !end.starts_with(b"PK\x05\x06")
        || end[4..8] != [0; 4]
        || end[8..10] != end[10..12]
        || end[20..] != [0; 2]
        || !(5..=MAX_ENTRIES).contains(&count)
        || !(count - 2).is_multiple_of(3)
        || directory > 1024 * 1024
    {
        return Err(Error::InvalidPacket);
    }
    let mut zip = crate::checked_zip(bytes, MAX_ENTRIES)?;
    if zip.len() != count
        || zip.offset() != 0
        || zip.central_directory_start()
            != (bytes.len() - 22)
                .checked_sub(directory)
                .ok_or(Error::InvalidPacket)? as u64
    {
        return Err(Error::InvalidPacket);
    }
    let mut result = Entries::new();
    let mut remaining = MAX_TOTAL as u64;
    for i in 0..count {
        let aes = zip
            .get_aes_verification_key_and_salt(i)?
            .ok_or(Error::InvalidPacket)?;
        if aes.aes_mode != AesMode::Aes256 {
            return Err(Error::InvalidPacket);
        }
        let file = zip.by_index_decrypt(i, password)?;
        let name = std::str::from_utf8(file.name_raw())
            .map_err(|_| Error::InvalidPacket)?
            .to_owned();
        let size = file.size();
        let limit = if name.ends_with(".pdf") {
            16 * 1024 * 1024
        } else if name == METADATA || name.ends_with(".pdf.p7s") || name == META_SEAL {
            SMALL
        } else {
            return Err(Error::InvalidPacket);
        };
        if !file.encrypted()
            || !file.is_file()
            || file.is_symlink()
            || !valid_name(&name)
            || name.contains("..")
            || name.trim() != name
            || size == 0
            || size > remaining
            || size > limit as u64
            || !matches!(
                file.compression(),
                CompressionMethod::Deflated | CompressionMethod::Stored
            )
        {
            return Err(Error::InvalidPacket);
        }
        remaining -= size;
        // Require EOF (including WinZip AES authentication) even at the advertised size.
        let mut content = Zeroizing::new(Vec::with_capacity(size as usize));
        file.take(size + 1).read_to_end(&mut content)?;
        if content.len() as u64 != size || result.insert(name, content).is_some() {
            return Err(Error::InvalidPacket);
        }
    }
    Ok(result)
}
