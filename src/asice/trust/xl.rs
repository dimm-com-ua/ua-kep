//! RFC 5126 CAdES-X Long Type 1, single signer, SHA-256, same TSA for both tokens.
use super::*;
use cms::signed_data::SignerInfos;
use x509_cert::{
    attr::{Attribute, Attributes},
    crl::CertificateList,
    ext::pkix::name::{GeneralName, GeneralNames},
    serial_number::SerialNumber,
};
use x509_ocsp::{OcspGeneralizedTime, ResponderId};
use x509_tsp::MessageImprint;

const SIG_TS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
const CERT_REFS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.21");
const REV_REFS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.22");
const ESC_TS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.25");

// OtherHashAlgAndValue has the same DER structure as MessageImprint.
#[derive(der::Sequence)]
struct IssuerSerial {
    issuer: GeneralNames,
    serial: SerialNumber,
}
#[derive(der::Sequence)]
struct CertRef {
    hash: MessageImprint,
    issuer_serial: IssuerSerial,
}
#[derive(der::Sequence)]
struct OcspId {
    responder: ResponderId,
    produced: OcspGeneralizedTime,
}
#[derive(der::Sequence)]
struct OcspRef {
    id: OcspId,
    hash: MessageImprint,
}
#[derive(der::Sequence)]
struct OcspRefs {
    responses: Vec<OcspRef>,
}
#[derive(der::Sequence)]
struct CrlRef {
    hash: MessageImprint,
}
#[derive(der::Sequence)]
struct CrlRefs {
    crls: Vec<CrlRef>,
}
#[derive(der::Sequence, Default)]
struct StatusRef {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    crls: Option<CrlRefs>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    ocsp: Option<OcspRefs>,
}

fn attribute(oid: ObjectIdentifier, value: Any) -> Result<Attribute> {
    Ok(Attribute {
        oid,
        values: SetOfVec::from_iter([value])?,
    })
}

fn references(p: &Package, report: &Validation) -> Result<[Attribute; 2]> {
    let mut certificates = Vec::new();
    let mut statuses = Vec::new();
    for pair in report.signer_path.windows(2) {
        let (cert, issuer) = (&pair[0], &pair[1]);
        let tbs = &issuer.tbs_certificate;
        certificates.push(CertRef {
            hash: evidence::imprint(&issuer.to_der()?)?,
            issuer_serial: IssuerSerial {
                issuer: vec![GeneralName::DirectoryName(tbs.issuer.clone())],
                serial: tbs.serial_number.clone(),
            },
        });
        let mut responses = Vec::new();
        for bytes in &p.evidence().ocsp_responses {
            let basic = revocation::basic(bytes)?;
            let data = &basic.tbs_response_data;
            for single in &data.responses {
                if revocation::matches_id(&single.cert_id, issuer, cert)? {
                    responses.push(OcspRef {
                        id: OcspId {
                            responder: data.responder_id.clone(),
                            produced: data.produced_at,
                        },
                        hash: evidence::imprint(&basic.to_der()?)?,
                    });
                    break;
                }
            }
        }
        let mut lists = Vec::new();
        if responses.is_empty() {
            for raw in &report.crls {
                if CertificateList::from_der(raw)?.tbs_cert_list.issuer == tbs.subject {
                    lists.push(CrlRef {
                        hash: evidence::imprint(raw)?,
                    });
                }
            }
            if lists.is_empty() {
                return Err(Error::Trust("missing signer path reference"));
            }
        }
        statuses.push(StatusRef {
            crls: (!lists.is_empty()).then_some(CrlRefs { crls: lists }),
            ocsp: (!responses.is_empty()).then_some(OcspRefs { responses }),
        });
    }
    statuses.push(StatusRef::default()); // trust anchor
    Ok([
        attribute(CERT_REFS, Any::encode_from(&certificates)?)?,
        attribute(REV_REFS, Any::encode_from(&statuses)?)?,
    ])
}

fn one(attrs: &Attributes, oid: ObjectIdentifier) -> Result<&Attribute> {
    let mut it = attrs.iter().filter(|a| a.oid == oid);
    let attr = it.next().ok_or(Error::Trust("missing X-L attribute"))?;
    if it.next().is_some() || attr.values.len() != 1 {
        return Err(Error::Unsupported);
    }
    Ok(attr)
}

fn esc_imprint(signature: &[u8], attrs: &Attributes) -> Result<MessageImprint> {
    let mut data = signature.to_vec();
    for oid in [SIG_TS, CERT_REFS, REV_REFS] {
        // RFC 5126 §6.3.5 omits the outer Attribute SEQUENCE tag and length.
        data.extend_from_slice(Any::encode_from(one(attrs, oid)?)?.value());
    }
    evidence::imprint(&data)
}

impl TrustStore {
    /// Produce X Long Type 1 from a base package. An additional timestamp
    /// covers the signature, first timestamp and both reference attributes.
    pub fn complete_xl(&self, p: &Package, transport: &dyn Transport) -> Result<Package> {
        let lt = self.complete(p, transport)?;
        let report = self.validate(&lt, &[])?;
        let mut cms = inspect(&evidence::legacy_values(&lt)?)?;
        let mut signer = cms.signer_infos.0.get(0).ok_or(Error::Unsupported)?.clone();
        let attrs = signer.unsigned_attrs.as_mut().ok_or(Error::Unsupported)?;
        if attrs.len() != 3 {
            return Err(Error::Unsupported);
        }
        for attr in references(&lt, &report)? {
            attrs.insert(attr)?;
        }
        let mut req = TimeStampReq::from_der(&p.timestamp_request()?)?;
        req.nonce = Some(Uint::new(&rand::random::<[u8; 16]>())?.into());
        req.message_imprint = esc_imprint(signer.signature.as_bytes(), attrs)?;
        let mut ctx = Context::new(self, &lt, Some(transport))?;
        let tsr = ctx.fetch(p.signer(), Service::Timestamp, &req.to_der()?)?;
        let token = Evidence::from_responses(&tsr, vec![], vec![])?
            .timestamp_token
            .ok_or(Error::Unsupported)?;
        let token = Any::from_der(&token)?;
        let (_, tst) = evidence::token_details(&token)?;
        if tst.nonce != req.nonce
            || tst.message_imprint != req.message_imprint
            || tst.gen_time.to_unix_duration().as_secs().abs_diff(ctx.now) > SKEW
        {
            return Err(Error::Trust("X-L timestamp request mismatch"));
        }
        attrs.insert(attribute(ESC_TS, token)?)?;
        cms.signer_infos = SignerInfos(SetOfVec::from_iter([signer])?);
        let signature = ContentInfo {
            content_type: SIGNED_DATA,
            content: Any::encode_from(&cms)?,
        }
        .to_der()?;
        let result = Package::assemble(&p.name, p.data.clone(), p.xml.clone(), signature)?;
        self.validate_xl(&result)?;
        Ok(result)
    }

    /// Offline validation for the exact X Long Type 1 profile emitted here.
    pub fn validate_xl(&self, p: &Package) -> Result<Validation> {
        let report = self.validate(p, &[])?;
        let cms = inspect(p.signature())?;
        let signer = cms.signer_infos.0.get(0).ok_or(Error::Unsupported)?;
        let attrs = signer.unsigned_attrs.as_ref().ok_or(Error::Unsupported)?;
        one(attrs, evidence::CERT_VALUES)?;
        one(attrs, evidence::REV_VALUES)?;
        for expected in references(p, &report)? {
            if one(attrs, expected.oid)? != &expected {
                return Err(Error::Trust("X-L references mismatch"));
            }
        }
        let token = one(attrs, ESC_TS)?
            .values
            .get(0)
            .ok_or(Error::Unsupported)?;
        let (tsa, tst) = evidence::token_details(token)?;
        if tst.message_imprint != esc_imprint(signer.signature.as_bytes(), attrs)?
            || tst.gen_time.to_unix_duration().as_secs() < report.timestamp_unix
            || report.tsa_path.first() != Some(&tsa)
        {
            return Err(Error::Trust("X-L timestamp mismatch"));
        }
        let mut ctx = Context::new(self, p, None)?;
        ctx.material.timestamp_token = Some(token.to_der()?);
        ctx.validate(p.signer())?;
        Ok(report)
    }
}
