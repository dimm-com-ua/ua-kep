//! Synchronous Cloud Signature Consortium v1 signatures/signHash client.
use crate::{Certificate, DigestSigner, Error, PureRust, Result, SigningAlgorithm as Alg};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Obtain fresh authorization for each digest. Never log these values.
pub struct Authorization {
    /// OAuth bearer token.
    pub bearer: Zeroizing<String>,
    /// Signature activation data, when the service requires it.
    pub sad: Option<Zeroizing<String>>,
}

#[derive(Serialize)]
struct Request<'a> {
    #[serde(rename = "credentialID")]
    credential: &'a str,
    #[serde(rename = "SAD", skip_serializing_if = "Option::is_none")]
    sad: Option<&'a str>,
    hash: [String; 1],
    #[serde(rename = "hashAlgo")]
    hash_algorithm: String,
    #[serde(rename = "signAlgo")]
    signature_algorithm: String,
}
#[derive(Deserialize)]
struct Response {
    signatures: [String; 1],
    error: Option<String>,
}

struct Client<F> {
    agent: ureq::Agent,
    endpoint: String,
    credential: String,
    authorize: F,
}

/// Bind an HTTPS signHash endpoint and credential. The callback receives the
/// exact digest for credential authorization. ECDSA responses must be DER.
pub fn csc_v1<F>(
    endpoint: &str,
    credential: &str,
    certificate: Certificate,
    algorithm: Alg,
    authorize: F,
) -> Result<PureRust>
where
    F: Fn(Alg, &[u8]) -> Result<Authorization> + Send + Sync + 'static,
{
    let uri = endpoint
        .parse::<ureq::http::Uri>()
        .map_err(|_| Error::Unsupported)?;
    if uri.scheme_str() != Some("https")
        || uri.host().is_none()
        || uri.authority().is_none_or(|a| a.as_str().contains('@'))
        || uri.query().is_some()
        || endpoint.contains('#')
        || !uri.path().ends_with("/signatures/signHash")
        || credential.trim().is_empty()
        || credential.len() > 1024
        || !matches!(
            algorithm,
            Alg::EcdsaP256 | Alg::EcdsaP384 | Alg::EcdsaP521 | Alg::RsaPkcs1Sha256
        )
    {
        return Err(Error::Unsupported);
    }
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    PureRust::external_signer(
        certificate,
        algorithm,
        Client {
            agent,
            endpoint: endpoint.into(),
            credential: credential.into(),
            authorize,
        },
    )
}

fn response(algorithm: Alg, bytes: &[u8]) -> Result<Vec<u8>> {
    let reply: Response = serde_json::from_slice(bytes).map_err(|_| Error::ExternalProvider)?;
    if reply.error.is_some() {
        return Err(Error::ExternalProvider);
    }
    let data = STANDARD
        .decode(&reply.signatures[0])
        .map_err(|_| Error::ExternalProvider)?;
    match algorithm {
        Alg::EcdsaP256 => p256::ecdsa::Signature::from_der(&data)
            .map(|s| s.to_bytes().to_vec())
            .map_err(|_| Error::InvalidSignature),
        Alg::EcdsaP384 => p384::ecdsa::Signature::from_der(&data)
            .map(|s| s.to_bytes().to_vec())
            .map_err(|_| Error::InvalidSignature),
        Alg::EcdsaP521 => p521::ecdsa::Signature::from_der(&data)
            .map(|s| s.to_bytes().to_vec())
            .map_err(|_| Error::InvalidSignature),
        Alg::RsaPkcs1Sha256 => Ok(data),
        _ => Err(Error::Unsupported),
    }
}

impl<F> DigestSigner for Client<F>
where
    F: Fn(Alg, &[u8]) -> Result<Authorization> + Send + Sync,
{
    fn sign_digest(&self, algorithm: Alg, digest: &[u8]) -> Result<Vec<u8>> {
        let auth = (self.authorize)(algorithm, digest)?;
        if auth.bearer.is_empty()
            || !auth.bearer.bytes().all(|b| b.is_ascii_graphic())
            || auth.sad.as_ref().is_some_and(|s| s.is_empty())
        {
            return Err(Error::Authorization);
        }
        let request = Request {
            credential: &self.credential,
            sad: auth.sad.as_ref().map(|s| s.as_str()),
            hash: [STANDARD.encode(digest)],
            hash_algorithm: algorithm.digest().oid().to_string(),
            signature_algorithm: algorithm.identifier()?.oid.to_string(),
        };
        let body =
            Zeroizing::new(serde_json::to_vec(&request).map_err(|_| Error::ExternalProvider)?);
        let bearer = Zeroizing::new(format!("Bearer {}", auth.bearer.as_str()));
        let mut header =
            ureq::http::HeaderValue::from_str(&bearer).map_err(|_| Error::Authorization)?;
        header.set_sensitive(true);
        let mut reply = self
            .agent
            .post(self.endpoint.as_str())
            .header("Authorization", header)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .send(body.as_slice())
            .map_err(|_| Error::ExternalProvider)?;
        if reply.status() != 200 {
            return Err(Error::ExternalProvider);
        }
        let bytes = reply
            .body_mut()
            .with_config()
            .limit(16384)
            .read_to_vec()
            .map_err(|_| Error::ExternalProvider)?;
        response(algorithm, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Decode, Provider};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner},
        pkcs8::DecodePrivateKey,
    };
    fn mock(
        req: ureq::http::Request<ureq::SendBody>,
        _: ureq::middleware::MiddlewareNext,
    ) -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        assert_eq!(req.method(), "POST");
        assert_eq!(req.headers()["Authorization"], "Bearer synthetic");
        let value: serde_json::Value =
            serde_json::from_reader(req.into_body().into_reader()).unwrap();
        assert_eq!(value["credentialID"], "demo");
        assert_eq!(value["SAD"], "once");
        assert_eq!(value["hashAlgo"], "2.16.840.1.101.3.4.2.1");
        assert_eq!(value["signAlgo"], "1.2.840.10045.4.3.2");
        assert_eq!(value.as_object().unwrap().len(), 5);
        let hash = STANDARD.decode(value["hash"][0].as_str().unwrap()).unwrap();
        assert_eq!(hash.len(), 32);
        let key =
            SigningKey::from_pkcs8_der(include_bytes!("../tests/data/test-only.pk8")).unwrap();
        let sig: Signature = key.sign_prehash(&hash).unwrap();
        let result = serde_json::json!({"signatures":[STANDARD.encode(sig.to_der().as_bytes())]});
        Ok(ureq::http::Response::new(
            ureq::Body::builder().data(result.to_string()),
        ))
    }
    fn cert() -> Certificate {
        Certificate::from_der(include_bytes!("../tests/data/test.cer")).unwrap()
    }
    #[test]
    fn csc_mock() {
        let client = Client {
            agent: ureq::Agent::config_builder()
                .middleware(mock)
                .build()
                .into(),
            credential: "demo".into(),
            endpoint: "https://test.invalid/csc/v1/signatures/signHash".into(),
            authorize: |_: Alg, _: &[u8]| {
                Ok(Authorization {
                    bearer: Zeroizing::new("synthetic".into()),
                    sad: Some(Zeroizing::new("once".into())),
                })
            },
        };
        let signer = PureRust::external_signer(cert(), Alg::EcdsaP256, client).unwrap();
        let sig = signer.sign_detached(b"local").unwrap();
        signer.verify_detached(b"local", &sig).unwrap();
    }
    #[test]
    fn csc_rejects_bad_configuration_and_replies() {
        for endpoint in [
            "http://test.invalid/signatures/signHash",
            "https://user@test.invalid/signatures/signHash",
            "https://test.invalid/signatures/signHash?token=x",
        ] {
            assert!(
                csc_v1(
                    endpoint,
                    "id",
                    cert(),
                    Alg::EcdsaP256,
                    |_, _| unreachable!()
                )
                .is_err()
            )
        }
        let signer = csc_v1(
            "https://test.invalid/signatures/signHash",
            "id",
            cert(),
            Alg::EcdsaP256,
            |_, _| Err(Error::Authorization),
        )
        .unwrap();
        assert!(matches!(
            signer.sign_detached(b"test"),
            Err(Error::Authorization)
        ));
        for text in [
            r#"{"signatures":[]}"#,
            r#"{"signatures":["a","b"]}"#,
            r#"{"signatures":["AA=="],"error":"denied"}"#,
        ] {
            assert!(response(Alg::RsaPkcs1Sha256, text.as_bytes()).is_err())
        }
    }
}
