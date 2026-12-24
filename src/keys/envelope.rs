//! BankID customerCrypto. Authenticate the attached CMS before exposing any plaintext.
use super::*;
use crate::dstu;
use base64::{Engine, engine::general_purpose::STANDARD};
use cms::{
    cert::IssuerAndSerialNumber,
    content_info::{CmsVersion, ContentInfo},
    enveloped_data::{
        EnvelopedData, KeyAgreeRecipientIdentifier as Rid, OriginatorIdentifierOrKey as Origin,
        RecipientInfo,
    },
};
use der::asn1::OctetString;
use gost94::{Digest, Gost94UA};
use subtle::ConstantTimeEq;
use x509_cert::{
    ext::pkix::{KeyUsage, SubjectKeyIdentifier},
    spki::SubjectPublicKeyInfoOwned,
};
const ENVELOPED: Oid = Oid::new_unwrap("1.2.840.113549.1.7.3");
const COFACTOR: Oid = Oid::new_unwrap("1.2.804.2.1.1.1.1.3.4");
const WRAP: Oid = Oid::new_unwrap("1.2.804.2.1.1.1.1.1.1.5");
const LIMIT: usize = 16 * 1024 * 1024;

#[derive(der::Sequence)]
struct SharedInfo {
    key: Algorithm,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    ukm: OctetString,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT")]
    bits: OctetString,
}
#[derive(der::Sequence)]
struct Params {
    iv: OctetString,
    dke: Option<OctetString>,
}
fn matches(id: &IssuerAndSerialNumber, c: &Certificate) -> bool {
    id.issuer == c.tbs_certificate.issuer && id.serial_number == c.tbs_certificate.serial_number
}
fn ski(id: &SubjectKeyIdentifier, c: &Certificate) -> bool {
    c.tbs_certificate
        .get::<SubjectKeyIdentifier>()
        .is_ok_and(|v| v.is_some_and(|(_, s)| s == *id))
}
fn agreement_key(cert: &Certificate) -> Result<&SubjectPublicKeyInfoOwned> {
    let t = &cert.tbs_certificate;
    if !t.get::<KeyUsage>()?.is_some_and(|(_, u)| u.key_agreement())
        || t.subject_public_key_info.algorithm.oid != dstu::LE
    {
        return Err(Error::Key);
    }
    Ok(&t.subject_public_key_info)
}
fn peer(
    origin: &Origin,
    recipient: &SubjectPublicKeyInfoOwned,
    senders: &[Certificate],
) -> Result<dstu::Public> {
    if let Origin::OriginatorKey(ephemeral) = origin {
        if ephemeral.algorithm.oid != dstu::LE
            || ephemeral
                .algorithm
                .parameters
                .as_ref()
                .is_some_and(|p| !p.is_null() && Some(p) != recipient.algorithm.parameters.as_ref())
        {
            return Err(Error::Unsupported);
        }
        return dstu::Public::parse(&SubjectPublicKeyInfoOwned {
            algorithm: recipient.algorithm.clone(),
            subject_public_key: ephemeral.public_key.clone(),
        });
    }
    let mut found = senders.iter().filter(|c| match origin {
        Origin::IssuerAndSerialNumber(id) => matches(id, c),
        Origin::SubjectKeyIdentifier(id) => ski(id, c),
        _ => false,
    });
    let c = found.next().ok_or(Error::Key)?;
    if found.next().is_some() {
        return Err(Error::Key);
    }
    dstu::Public::parse(agreement_key(c)?)
}

fn unwrap_cek(kek: &[u8; 32], wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if wrapped.len() != 44 {
        return Err(Error::Key);
    }
    let mut outer = key6::feedback_decrypt(
        kek,
        [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05],
        wrapped,
        true,
    )?;
    outer.reverse();
    let inner = key6::feedback_decrypt(
        kek,
        outer[..8].try_into().map_err(|_| Error::Key)?,
        &outer[8..],
        true,
    )?;
    let (key, tag) = inner.split_at(32);
    if !bool::from(key6::mac(kek, key)?.ct_eq(tag)) {
        return Err(Error::Key);
    }
    Ok(Zeroizing::new(key.try_into().map_err(|_| Error::Key)?))
}

/// Signed JSON. Contains personal data. No Debug or Serialize implementation.
pub struct BankIdPacket {
    signed: Secret,
    content: Secret,
}
impl BankIdPacket {
    /// Original bytes of the signed JSON object.
    pub fn json(&self) -> &[u8] {
        &self.content
    }
    /// Attached CMS signature that contained the JSON.
    pub fn signed_cms(&self) -> &[u8] {
        &self.signed
    }
}
impl KeyStore {
    /// The signer and static originator certificates must be authenticated independently.
    /// This checks signature integrity against an exact pin, not certificate status.
    pub fn open_bankid(
        &self,
        customer_crypto: &str,
        recipient: &Certificate,
        originators: &[Certificate],
        signer: &Certificate,
    ) -> Result<BankIdPacket> {
        self.signed_packet(customer_crypto, recipient, originators, signer)
            .map_err(|_| Error::InvalidPacket)
    }
    pub(super) fn signed_packet(
        &self,
        encoded: &str,
        recipient: &Certificate,
        originators: &[Certificate],
        signer: &Certificate,
    ) -> Result<BankIdPacket> {
        let (signed, content) = self.open_signed_part(encoded, recipient, originators, signer)?;
        let json: serde_json::Value =
            serde_json::from_slice(&content).map_err(|_| Error::Unsupported)?;
        if !json.is_object() {
            return Err(Error::Unsupported);
        }
        Ok(BankIdPacket { signed, content })
    }
    pub(crate) fn open_signed_part(
        &self,
        encoded: &str,
        recipient: &Certificate,
        originators: &[Certificate],
        signer: &Certificate,
    ) -> Result<(Secret, Secret)> {
        if encoded.len() > LIMIT * 2 {
            return Err(Error::Unsupported);
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| Error::Unsupported)?;
        let signed = self.open_envelope(&bytes, recipient, originators)?;
        if signed.first() != Some(&0x30)
            || !signer
                .tbs_certificate
                .get::<KeyUsage>()?
                .is_some_and(|(_, ku)| ku.digital_signature() || ku.non_repudiation())
        {
            return Err(Error::Key);
        }
        let content = Zeroizing::new(PureRust::verifier(signer.clone())?.verify_attached(&signed)?);
        Ok((signed, content))
    }
    fn open_envelope(
        &self,
        bytes: &[u8],
        recipient: &Certificate,
        originators: &[Certificate],
    ) -> Result<Secret> {
        if bytes.len() > LIMIT || originators.len() > 64 {
            return Err(Error::Unsupported);
        }
        let ci = ContentInfo::from_der(bytes)?;
        if ci.content_type != ENVELOPED {
            return Err(Error::Unsupported);
        }
        let env: EnvelopedData = ci.content.decode_as()?;
        if env.version != CmsVersion::V2
            || env.recip_infos.0.len() > 32
            || env.unprotected_attrs.is_some()
            || Any::encode_from(&env)? != ci.content
        {
            return Err(Error::Unsupported);
        }
        let mut selected = None;
        for entry in env.recip_infos.0.iter() {
            let RecipientInfo::Kari(k) = entry else {
                return Err(Error::Unsupported);
            };
            if k.recipient_enc_keys.len() > 32 {
                return Err(Error::Unsupported);
            }
            for item in &k.recipient_enc_keys {
                let ours = match &item.rid {
                    Rid::IssuerAndSerialNumber(id) => matches(id, recipient),
                    Rid::RKeyId(r) => {
                        r.date.is_none()
                            && r.other.is_none()
                            && ski(&r.subject_key_identifier, recipient)
                    }
                };
                if ours && selected.replace((k, item.enc_key.as_bytes())).is_some() {
                    return Err(Error::Key);
                }
            }
        }
        let (kari, wrapped) = selected.ok_or(Error::Key)?;
        if kari.version != CmsVersion::V3 || kari.key_enc_alg.oid != COFACTOR {
            return Err(Error::Unsupported);
        }
        let wrap: Algorithm = kari
            .key_enc_alg
            .parameters
            .as_ref()
            .ok_or(Error::Unsupported)?
            .decode_as()?;
        if wrap.oid != WRAP || wrap.parameters.as_ref().is_some_and(|a| !a.is_null()) {
            return Err(Error::Unsupported);
        }
        let ukm = kari.ukm.clone().ok_or(Error::Unsupported)?;
        if ukm.as_bytes().len() != 64 {
            return Err(Error::Unsupported);
        }
        let e = env.encrypted_content;
        if !matches!(e.content_type, DATA | crate::SIGNED_DATA)
            || e.content_enc_alg.oid != key6::CFB
        {
            return Err(Error::Unsupported);
        }
        let mode: Params = e
            .content_enc_alg
            .parameters
            .as_ref()
            .ok_or(Error::Unsupported)?
            .decode_as()?;
        if mode
            .dke
            .is_some_and(|d| d.as_bytes() != ua_cryptography_gost::DEFAULT_DKE)
        {
            return Err(Error::Unsupported);
        }
        let iv = mode
            .iv
            .as_bytes()
            .try_into()
            .map_err(|_| Error::Unsupported)?;
        let body = e.encrypted_content.ok_or(Error::Unsupported)?;
        let spki = agreement_key(recipient)?;
        let remote = peer(&kari.originator, spki, originators)?;
        let x = dstu::Public::parse(spki)?.agree(self.dstu_scalar(recipient)?, &remote)?;
        let first = x.iter().position(|b| *b != 0).ok_or(Error::Key)?;
        let info = SharedInfo {
            key: Algorithm {
                oid: WRAP,
                parameters: Some(Any::null()),
            },
            ukm,
            bits: OctetString::new([0u8, 0, 1, 0])?,
        };
        let kek = Zeroizing::new(<[u8; 32]>::from(
            Gost94UA::new()
                .chain_update(&x[first..])
                .chain_update([0, 0, 0, 1])
                .chain_update(info.to_der()?)
                .finalize(),
        ));
        let cek = unwrap_cek(&kek, wrapped)?;
        key6::feedback_decrypt(&cek, iv, body.as_bytes(), true)
    }
}
