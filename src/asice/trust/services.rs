use super::*;
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, CrlDistributionPoints, SubjectInfoAccessSyntax,
    name::{DistributionPointName, GeneralName},
};

/// Kind of network request a [`Transport`] may be asked to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Service {
    /// Download issuer certificates.
    Issuer,
    /// Request an RFC 3161 timestamp.
    Timestamp,
    /// Query certificate status.
    Ocsp,
    /// Download a revocation list.
    Crl,
}

/// An implementation must authorize the exact endpoint before sending any bytes.
/// The URL comes from an untrusted certificate, never from a trust configuration.
pub trait Transport {
    /// Send `request` (empty for downloads) and return the response body.
    fn fetch(&self, service: Service, uri: &str, request: &[u8]) -> Result<Vec<u8>>;
}

fn location(cert: &Certificate, service: Service) -> Result<String> {
    let t = &cert.tbs_certificate;
    if service == Service::Crl {
        if let Some((_, points)) = t.get::<CrlDistributionPoints>()? {
            for dp in points.0 {
                if dp.reasons.is_some() || dp.crl_issuer.is_some() {
                    continue;
                }
                if let Some(DistributionPointName::FullName(names)) = dp.distribution_point {
                    for name in names {
                        if let GeneralName::UniformResourceIdentifier(uri) = name {
                            return Ok(uri.as_str().to_owned());
                        }
                    }
                }
            }
        }
        return Err(Error::Trust("no full CRL endpoint"));
    }
    let oid = match service {
        Service::Issuer => "1.3.6.1.5.5.7.48.2",
        Service::Ocsp => "1.3.6.1.5.5.7.48.1",
        Service::Timestamp => "1.3.6.1.5.5.7.48.3",
        Service::Crl => return Err(Error::Unsupported),
    };
    let mut locations = t
        .get::<AuthorityInfoAccessSyntax>()?
        .map(|(_, a)| a.0)
        .unwrap_or_default();
    if service == Service::Timestamp
        && let Some((_, a)) = t.get::<SubjectInfoAccessSyntax>()?
    {
        locations.extend(a.0);
    }
    for entry in locations {
        if entry.access_method.to_string() == oid
            && let GeneralName::UniformResourceIdentifier(uri) = entry.access_location
        {
            return Ok(uri.as_str().to_owned());
        }
    }
    Err(Error::Trust("missing service endpoint"))
}

fn response_limit(kind: Service) -> usize {
    if kind == Service::Crl {
        10 * 1024 * 1024
    } else {
        super::super::MAX_SIG
    }
}

impl Context<'_> {
    pub(super) fn fetch(&mut self, c: &Certificate, kind: Service, body: &[u8]) -> Result<Vec<u8>> {
        let client = self
            .transport
            .ok_or(Error::Trust("missing offline validation material"))?;
        self.budget = self
            .budget
            .checked_sub(1)
            .ok_or(Error::Trust("request limit"))?;
        let uri = location(c, kind).or_else(|err| {
            self.store
                .directory
                .for_certificate(c)
                .and_then(|ca| ca.endpoint(kind))
                .ok_or(err)
        })?;
        let result = client.fetch(kind, &uri, body)?;
        if result.is_empty() || result.len() > response_limit(kind) {
            return Err(Error::Trust("service response size"));
        }
        Ok(result)
    }
}

/// Blocking HTTPS transport with an explicit list of allowed endpoints.
#[cfg(feature = "online")]
pub struct Https {
    agent: ureq::Agent,
    routes: Vec<(Service, String, String)>,
}
#[cfg(feature = "online")]
impl Https {
    /// Maps exact certificate URIs (including legacy http names) to trusted HTTPS URLs.
    pub fn new(routes: Vec<(Service, String, String)>) -> Result<Self> {
        if routes
            .iter()
            .any(|(_, _, url)| !url.starts_with("https://") || url.contains(['@', '#']))
        {
            return Err(Error::Trust("expected HTTPS service URL"));
        }
        let agent = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(std::time::Duration::from_secs(15)))
            .build()
            .into();
        Ok(Self { agent, routes })
    }
}
#[cfg(feature = "online")]
impl Transport for Https {
    fn fetch(&self, kind: Service, uri: &str, body: &[u8]) -> Result<Vec<u8>> {
        let (_, _, target) = self
            .routes
            .iter()
            .find(|(s, u, _)| *s == kind && u == uri)
            .ok_or(Error::Trust("service URI not allowed"))?;
        let mut response = match kind {
            Service::Issuer | Service::Crl => self.agent.get(target).call(),
            Service::Timestamp => self
                .agent
                .post(target)
                .header("Content-Type", "application/timestamp-query")
                .header("Accept", "application/timestamp-reply")
                .send(body),
            Service::Ocsp => self
                .agent
                .post(target)
                .header("Content-Type", "application/ocsp-request")
                .header("Accept", "application/ocsp-response")
                .send(body),
        }
        .map_err(|_| Error::Trust("HTTPS request failed"))?;
        if response.status() != 200 {
            return Err(Error::Trust("unexpected service status"));
        }
        response
            .body_mut()
            .with_config()
            .limit(response_limit(kind) as u64)
            .read_to_vec()
            .map_err(|_| Error::Trust("service response too large or incomplete"))
    }
}

#[cfg(feature = "online")]
impl Https {
    /// Explicit opt-in for the Ukrainian Diia ECDSA profile. No wildcard hosts.
    pub fn diia() -> Result<Self> {
        let mut routes = Vec::new();
        for (kind, location) in [
            (
                Service::Issuer,
                "czo.gov.ua/download/certificates/CACertificates.p7b",
            ),
            (
                Service::Issuer,
                "ca.diia.gov.ua/uploads/certificates/diia_ecdsa.p7b",
            ),
            (Service::Timestamp, "ca.diia.gov.ua/services/tsp/ecdsa/"),
            (Service::Ocsp, "ca.diia.gov.ua/services/ocsp/"),
            (Service::Ocsp, "czo.gov.ua/services/ocsp/"),
            (
                Service::Crl,
                "czo.gov.ua/download/crls/CA-ECDSA-2020-Full.crl",
            ),
            (
                Service::Crl,
                "czo.gov.ua/download/crls/CA-ECDSA-2025-Full.crl",
            ),
        ] {
            for scheme in ["http", "https"] {
                routes.push((
                    kind,
                    format!("{scheme}://{location}"),
                    format!("https://{location}"),
                ));
            }
        }
        Self::new(routes)
    }
}

#[cfg(feature = "online")]
impl Https {
    /// Exact Ukrainian State Tax Service and CZO endpoints, plus Diia ECDSA.
    pub fn ukraine() -> Result<Self> {
        let mut client = Self::diia()?;
        for (kind, path) in [
            (Service::Timestamp, "ca.tax.gov.ua/services/tsp/"),
            (Service::Timestamp, "ca.tax.gov.ua/services/tsp/ecdsa/"),
            (Service::Ocsp, "ca.tax.gov.ua/services/ocsp/"),
            (Service::Crl, "czo.gov.ua/download/crls/CZO-2020-Full.crl"),
            (Service::Crl, "czo.gov.ua/download/crls/CZO-2025-Full.crl"),
            (Service::Crl, "czo.gov.ua/download/crls/CZO-2026-Full.crl"),
            (
                Service::Crl,
                "ca.tax.gov.ua/download/crls/CA-84AF2128-Full.crl",
            ),
            (
                Service::Crl,
                "ca.tax.gov.ua/download/crls/CA-BC080BB1-Full.crl",
            ),
            (
                Service::Issuer,
                "ca.tax.gov.ua/download/certificates/allacskidd-2025.p7b",
            ),
            (
                Service::Issuer,
                "ca.tax.gov.ua/download/certificates/catax-2026.p7b",
            ),
        ] {
            for scheme in ["http", "https"] {
                client.routes.push((
                    kind,
                    format!("{scheme}://{path}"),
                    format!("https://{path}"),
                ));
            }
        }
        Ok(client)
    }
}
