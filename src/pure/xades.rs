//! Enveloping XAdES with a Base64 ds:Object and signed qualifying properties.
//! Only the exact canonical layout below is accepted. Never dereference a URI.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XA: &str = "http://uri.etsi.org/01903/v1.3.2#";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const SHA: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const EC256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const EC384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const EC512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
const RSA: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const PSS: &str = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
const LIMIT: usize = 16 * 1024 * 1024;
fn digest(data: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(data))
}

// Inclusive C14N 1.0. Both namespace declarations are explicit on each signed
// subtree. All dynamic values are fixed URIs, validated UTC times or Base64.
fn properties(cert: &[u8], time: der::DateTime) -> String {
    let hash = digest(cert);
    format!(
        concat!(
            r#"<xades:SignedProperties xmlns:ds="{}" xmlns:xades="{}" Id="props">"#,
            "<xades:SignedSignatureProperties><xades:SigningTime>{}</xades:SigningTime>",
            "<xades:SigningCertificateV2><xades:Cert><xades:CertDigest>",
            r#"<ds:DigestMethod Algorithm="{}"></ds:DigestMethod><ds:DigestValue>{}</ds:DigestValue>"#,
            "</xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties>",
            r##"<xades:SignedDataObjectProperties><xades:DataObjectFormat ObjectReference="#ref">"##,
            "<xades:MimeType>application/octet-stream</xades:MimeType></xades:DataObjectFormat>",
            "</xades:SignedDataObjectProperties></xades:SignedProperties>"
        ),
        DS, XA, time, SHA, hash
    )
}
fn info(data: &[u8], props: &str, method: &str) -> String {
    format!(
        concat!(
            r#"<ds:SignedInfo xmlns:ds="{}" xmlns:xades="{}"><ds:CanonicalizationMethod Algorithm="{}"></ds:CanonicalizationMethod>"#,
            r##"<ds:SignatureMethod Algorithm="{}"></ds:SignatureMethod><ds:Reference Id="ref" URI="#payload">"##,
            r#"<ds:Transforms><ds:Transform Algorithm="{}base64"></ds:Transform></ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="{}"></ds:DigestMethod><ds:DigestValue>{}</ds:DigestValue></ds:Reference>"#,
            r##"<ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#props">"##,
            r#"<ds:Transforms><ds:Transform Algorithm="{}"></ds:Transform></ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="{}"></ds:DigestMethod><ds:DigestValue>{}</ds:DigestValue></ds:Reference></ds:SignedInfo>"#
        ),
        DS,
        XA,
        C14N,
        method,
        DS,
        SHA,
        digest(data),
        C14N,
        SHA,
        digest(props.as_bytes())
    )
}
fn envelope(data: &[u8], cert: &[u8], props: &str, si: &str, sig: &[u8]) -> Vec<u8> {
    format!(concat!(
    r#"<ds:Signature xmlns:ds="{}" xmlns:xades="{}" Id="sig">{}<ds:SignatureValue>{}</ds:SignatureValue>"#,
    "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
    r#"<ds:Object Id="payload">{}</ds:Object>"#,
    r##"<ds:Object><xades:QualifyingProperties Target="#sig">{}</xades:QualifyingProperties></ds:Object></ds:Signature>"##),
    DS,XA,si,STANDARD.encode(sig),STANDARD.encode(cert),STANDARD.encode(data),props).into_bytes()
}

/// Sign arbitrary binary data. The embedded time is a claim by the signer.
pub fn sign(data: &[u8], signer: &PureRust) -> Result<Vec<u8>> {
    if data.len() > LIMIT {
        return Err(Error::Unsupported);
    }
    let cert = signer.cert.to_der()?;
    if cert.len() > 65536 {
        return Err(Error::Unsupported);
    }
    let props = properties(
        &cert,
        der::DateTime::from_system_time(std::time::SystemTime::now())?,
    );
    let key = signer.key.as_ref().ok_or(Error::NoKey)?;
    let method = match key {
        PrivateKey::External(k) => match k.algorithm {
            SigningAlgorithm::EcdsaP256 => EC256,
            SigningAlgorithm::EcdsaP384 => EC384,
            SigningAlgorithm::EcdsaP521 => EC512,
            SigningAlgorithm::RsaPkcs1Sha256 => RSA,
            SigningAlgorithm::RsaPssSha256 => PSS,
            _ => return Err(Error::Unsupported),
        },
        PrivateKey::P256(_) => EC256,
        PrivateKey::P384(_) => EC384,
        PrivateKey::P521(_) => EC512,
        PrivateKey::Rsa(_, scheme, DigestAlgorithm::Sha256) => {
            if *scheme == RsaScheme::Pss {
                PSS
            } else {
                RSA
            }
        }
        _ => return Err(Error::Unsupported),
    };
    let si = info(data, &props, method);
    let b = si.as_bytes();
    let sig = match key {
        PrivateKey::External(k) => k.sign_checked(&signer.public, b, true)?,
        PrivateKey::P256(k) => Signer::<Signature>::try_sign(k, b)
            .map_err(|_| Error::Key)?
            .to_bytes()
            .to_vec(),
        PrivateKey::P384(k) => Signer::<p384::ecdsa::Signature>::try_sign(k, b)
            .map_err(|_| Error::Key)?
            .to_bytes()
            .to_vec(),
        PrivateKey::P521(k) => Signer::<p521::ecdsa::Signature>::try_sign(k, b)
            .map_err(|_| Error::Key)?
            .to_bytes()
            .to_vec(),
        PrivateKey::Rsa(k, s, h) => s.sign(k, *h, b)?,
        #[cfg(feature = "dstu-sign")]
        _ => return Err(Error::Unsupported),
    };
    Ok(envelope(data, &cert, &props, &si, &sig))
}

pub(crate) fn recognizes(xml: &[u8]) -> bool {
    xml.starts_with(b"<ds:Signature ")
        && xml[..xml.len().min(512)]
            .windows(XA.len())
            .any(|w| w == XA.as_bytes())
}

/// Verify the signed payload, properties and certificate binding. No PKI trust decision.
pub fn verify(xml: &[u8]) -> Result<VerifiedContent> {
    if xml.len() > 23 * 1024 * 1024 || !recognizes(xml) {
        return Err(Error::Unsupported);
    }
    let doc = roxmltree::Document::parse_with_options(
        std::str::from_utf8(xml).map_err(|_| Error::Unsupported)?,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 96,
            ..Default::default()
        },
    )
    .map_err(|_| Error::Unsupported)?;
    let find = |ns: &str, name: &str| {
        doc.descendants()
            .find(|n| n.has_tag_name((ns, name)))
            .ok_or(Error::Unsupported)
    };
    let decode = |name: &str, limit: usize| {
        let text = find(DS, name)?.text().unwrap_or("");
        if text.len() > limit.div_ceil(3) * 4 {
            return Err(Error::Unsupported);
        }
        STANDARD.decode(text).map_err(|_| Error::InvalidSignature)
    };
    let data = decode("Object", LIMIT)?;
    if data.len() > LIMIT {
        return Err(Error::Unsupported);
    }
    let cert = decode("X509Certificate", 65536)?;
    let signature = decode("SignatureValue", 2048)?;
    let time = find(XA, "SigningTime")?
        .text()
        .ok_or(Error::Unsupported)?
        .parse::<der::DateTime>()?;
    let method = find(DS, "SignatureMethod")?
        .attribute("Algorithm")
        .ok_or(Error::Unsupported)?;
    let verifier = PureRust::verifier(Certificate::from_der(&cert)?)?;
    let (hash, oid) = match (&verifier.public, method) {
        (PublicKey::P256(_), EC256) => (DigestAlgorithm::Sha256, ECDSA),
        (PublicKey::P384(_), EC384) => (DigestAlgorithm::Sha384, ECDSA384),
        (PublicKey::P521(_), EC512) => (DigestAlgorithm::Sha512, ECDSA512),
        (PublicKey::Rsa(_), RSA) => (
            DigestAlgorithm::Sha256,
            RsaScheme::Pkcs1v15.identifier(DigestAlgorithm::Sha256)?.oid,
        ),
        (PublicKey::Rsa(_), PSS) => (DigestAlgorithm::Sha256, rsa_cms::PSS),
        _ => return Err(Error::Unsupported),
    };
    let props = properties(&cert, time);
    let si = info(&data, &props, method);
    // Exact reconstruction rejects extra IDs, unsigned siblings, reordered
    // transforms, namespace changes and references outside this envelope.
    let canonical = envelope(&data, &cert, &props, &si, &signature);
    // C14N expands empty elements. Only expand the fixed algorithm nodes
    // identified by the parser, never arbitrary text or payload bytes.
    let mut input = 0;
    let mut expected = canonical.as_slice();
    for node in doc.descendants().filter(|n| {
        n.is_element()
            && n.tag_name().namespace() == Some(DS)
            && matches!(
                n.tag_name().name(),
                "CanonicalizationMethod" | "SignatureMethod" | "Transform" | "DigestMethod"
            )
    }) {
        let span = node.range();
        if xml[span.clone()].ends_with(b"/>") {
            let close = format!("></ds:{}>", node.tag_name().name());
            expected = expected
                .strip_prefix(&xml[input..span.end - 2])
                .and_then(|s| s.strip_prefix(close.as_bytes()))
                .ok_or(Error::InvalidSignature)?;
            input = span.end;
        }
    }
    if expected != &xml[input..] {
        return Err(Error::InvalidSignature);
    }
    let b = si.as_bytes();
    match &verifier.public {
        PublicKey::P256(k) => k
            .verify(
                b,
                &Signature::from_slice(&signature).map_err(|_| Error::InvalidSignature)?,
            )
            .map_err(|_| Error::InvalidSignature)?,
        PublicKey::P384(k) => k
            .verify(
                b,
                &p384::ecdsa::Signature::from_slice(&signature)
                    .map_err(|_| Error::InvalidSignature)?,
            )
            .map_err(|_| Error::InvalidSignature)?,
        PublicKey::P521(k) => k
            .verify(
                b,
                &p521::ecdsa::Signature::from_slice(&signature)
                    .map_err(|_| Error::InvalidSignature)?,
            )
            .map_err(|_| Error::InvalidSignature)?,
        PublicKey::Rsa(k) => rsa_cms::verify_bytes(k, method == PSS, hash, b, &signature)?,
        _ => return Err(Error::Unsupported),
    }
    Ok(VerifiedContent {
        content: data,
        certificate: verifier.cert,
        digest: hash,
        signature_oid: oid.to_string(),
    })
}
