//! CZO/IIT CA settings and local issuer certificates.
use super::*;
use serde::Deserialize;
use std::{collections::HashSet, io::Read, path::Path};
use zip::CompressionMethod;

const MAX_JSON: usize = 1024 * 1024;
const MAX_ZIP: usize = 16 * 1024 * 1024;

/// One provider entry of the `CAs.json` directory. Routing hints only.
#[derive(Debug, Deserialize)]
pub struct Authority {
    /// Common names of the issuing certificates.
    #[serde(rename = "issuerCNs")]
    pub issuer_cns: Vec<String>,
    /// State registry code of the provider.
    #[serde(rename = "codeEDRPOU", default)]
    pub edrpou: Option<String>,
    /// Main host of the provider.
    pub address: String,
    /// Host of the CMP certificate lookup service.
    #[serde(rename = "cmpAddress", default)]
    pub cmp_address: Option<String>,
    /// The `directAccess` value of the directory.
    #[serde(rename = "directAccess", default)]
    pub direct_access: Option<bool>,
    /// The `cmpCompatibility` value of the directory.
    #[serde(rename = "cmpCompatibility", default)]
    pub cmp_compatibility: Option<u32>,
    /// The `qscdSNInCert` value of the directory.
    #[serde(rename = "qscdSNInCert", default)]
    pub qscd_sn_in_cert: Option<bool>,
    /// The `certsInKey` value of the directory.
    #[serde(rename = "certsInKey", default)]
    pub certs_in_key: Option<bool>,
    /// Host or URL of the OCSP service.
    #[serde(rename = "ocspAccessPointAddress", default)]
    pub ocsp_address: Option<String>,
    /// Port of the OCSP service.
    #[serde(rename = "ocspAccessPointPort", default, deserialize_with = "port")]
    pub ocsp_port: Option<u16>,
    /// Host or URL of the timestamp service.
    #[serde(rename = "tspAddress", default)]
    pub tsp_address: Option<String>,
    /// Port of the timestamp service.
    #[serde(rename = "tspAddressPort", default, deserialize_with = "port")]
    pub tsp_port: Option<u16>,
}

fn port<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u16>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Number {
        Text(String),
        Integer(u16),
    }
    match Option::<Number>::deserialize(d)? {
        None => Ok(None),
        Some(Number::Text(s)) if s.is_empty() => Ok(None),
        Some(value) => {
            let number = match value {
                Number::Integer(n) => n,
                Number::Text(s) => s.parse().map_err(serde::de::Error::custom)?,
            };
            if number == 0 {
                return Err(serde::de::Error::custom("invalid port"));
            }
            Ok(Some(number))
        }
    }
}

impl Authority {
    /// Return the directory URI for a missing certificate endpoint. This does
    /// not authorize a network request. The transport still enforces its routes.
    pub fn endpoint(&self, service: Service) -> Option<String> {
        let (address, port, default_path) = match service {
            Service::Ocsp => (
                self.ocsp_address.as_deref()?,
                self.ocsp_port,
                "/services/ocsp/",
            ),
            Service::Timestamp => (
                self.tsp_address.as_deref()?,
                self.tsp_port,
                "/services/tsp/ecdsa/",
            ),
            _ => return None,
        };
        let address = address.trim();
        let (scheme, rest) = address
            .split_once("://")
            .unwrap_or((if port == Some(443) { "https" } else { "http" }, address));
        let (host, path) = rest
            .split_once('/')
            .map_or((rest, default_path), |(h, _)| (h, &rest[h.len()..]));
        if !matches!(scheme, "http" | "https")
            || host.is_empty()
            || !host
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || b".-".contains(&v))
            || !path
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || b"/_.-~".contains(&v))
            || path.split('/').any(|s| s == "..")
        {
            return None;
        }
        let suffix = match (scheme, port) {
            (_, None) | ("http", Some(80)) | ("https", Some(443)) => String::new(),
            (_, Some(n)) => format!(":{n}"),
        };
        Some(format!("{scheme}://{host}{suffix}{path}"))
    }
}

/// Provider directory parsed from `CAs.json`. It never grants trust.
#[derive(Debug, Default)]
pub struct CaDirectory(Vec<Authority>);
impl CaDirectory {
    /// Read `CAs.json` from disk, up to 1 MiB.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::from_json(&read(path.as_ref(), MAX_JSON)?)
    }
    /// Parse `CAs.json`. Empty and ambiguous directories are rejected.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_JSON {
            return Err(Error::Trust("CAs.json exceeds 1 MiB"));
        }
        let entries: Vec<Authority> =
            serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
                .map_err(|_| Error::Trust("invalid CAs.json"))?;
        let mut names = HashSet::new();
        if entries.is_empty()
            || entries.len() > 4096
            || entries.iter().any(|a| {
                a.address.trim().is_empty()
                    || a.issuer_cns.is_empty()
                    || a.issuer_cns
                        .iter()
                        .any(|s| s.trim().is_empty() || !names.insert(s.trim()))
            })
        {
            return Err(Error::Trust("empty or ambiguous CA directory"));
        }
        Ok(Self(entries))
    }
    /// All providers in file order.
    pub fn entries(&self) -> &[Authority] {
        &self.0
    }
    /// Find a provider by the common name of an issuing certificate.
    pub fn by_issuer(&self, cn: &str) -> Option<&Authority> {
        self.0
            .iter()
            .find(|a| a.issuer_cns.iter().any(|name| name.trim() == cn.trim()))
    }
    /// Find a provider by its state registry code.
    pub fn by_edrpou(&self, code: &str) -> Option<&Authority> {
        self.0.iter().find(|a| a.edrpou.as_deref() == Some(code))
    }
    /// Find the provider that issued a certificate, by issuer common name.
    pub fn for_certificate(&self, cert: &Certificate) -> Option<&Authority> {
        self.by_issuer(Self::issuer_cn(cert)?)
    }
    /// A routing hint only. It must never grant trust to a certificate.
    pub fn issuer_cn(cert: &Certificate) -> Option<&str> {
        let mut names = cert
            .tbs_certificate
            .issuer
            .0
            .iter()
            .flat_map(|rdn| rdn.0.iter())
            .filter(|attr| attr.oid == ObjectIdentifier::new_unwrap("2.5.4.3"));
        let cn = &names.next()?.value;
        if names.next().is_some() {
            return None;
        }
        use der::{Tag, Tagged};
        if !matches!(cn.tag(), Tag::Utf8String | Tag::PrintableString) {
            return None;
        }
        let name = std::str::from_utf8(cn.value()).ok()?.trim();
        (!name.is_empty() && !name.chars().any(char::is_control)).then_some(name)
    }
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Trust("CA file size limit"));
    }
    Ok(bytes)
}

impl TrustStore {
    /// Load `CAs.json` and `CACertificates.zip`, trusting only the pinned roots.
    pub fn from_files(
        cas: impl AsRef<Path>,
        zip: impl AsRef<Path>,
        pins: &[[u8; 32]],
    ) -> Result<Self> {
        Self::from_bytes(
            &read(cas.as_ref(), MAX_JSON)?,
            &read(zip.as_ref(), MAX_ZIP)?,
            pins,
        )
    }
    /// Same as [`TrustStore::from_files`] for resources in memory.
    pub fn from_bytes(cas: &[u8], bundle: &[u8], pins: &[[u8; 32]]) -> Result<Self> {
        let directory = CaDirectory::from_json(cas)?;
        Ok(Self::pinned(bundle, pins)?.with_directory(directory))
    }
    /// Attach a provider directory for endpoint lookups.
    pub fn with_directory(mut self, directory: CaDirectory) -> Self {
        self.directory = directory;
        self
    }
    /// The attached provider directory, empty by default.
    pub fn directory(&self) -> &CaDirectory {
        &self.directory
    }
    /// Untrusted issuer candidates loaded with the store.
    pub fn local_certificates(&self) -> &[Certificate] {
        &self.local
    }
    /// Add untrusted candidates when roots are provisioned separately.
    pub fn with_certificate_zip(mut self, bytes: &[u8]) -> Result<Self> {
        self.local = archive(bytes)?;
        Ok(self)
    }
}

pub(super) fn archive(bytes: &[u8]) -> Result<Vec<Certificate>> {
    if bytes.len() > MAX_ZIP {
        return Err(Error::Trust("certificate ZIP exceeds 16 MiB"));
    }
    let mut zip = crate::checked_zip(bytes, 4096)?;
    let mut remaining = 32 * 1024 * 1024u64;
    let mut result = Vec::new();
    for i in 0..zip.len() {
        let file = zip.by_index(i)?;
        if file.is_symlink() || file.encrypted() || file.enclosed_name().is_none() {
            return Err(Error::Trust("unsafe certificate ZIP entry"));
        }
        if file.is_dir() {
            continue;
        }
        if !matches!(
            file.compression(),
            CompressionMethod::Stored | CompressionMethod::Deflated
        ) || ![b".cer", b".crt", b".der"].iter().any(|ext| {
            file.name_raw()
                .last_chunk::<4>()
                .is_some_and(|v| v.eq_ignore_ascii_case(*ext))
        }) {
            return Err(Error::Trust("unexpected certificate ZIP entry"));
        }
        let size = file.size();
        if size == 0 || size > 256 * 1024 || size > remaining {
            return Err(Error::Trust("certificate ZIP size limit"));
        }
        remaining -= size;
        let mut der = Vec::new();
        file.take(size + 1).read_to_end(&mut der)?;
        if der.len() != size as usize {
            return Err(Error::Trust("certificate length mismatch"));
        }
        result.push(Certificate::from_der(&der)?);
    }
    if result.is_empty() {
        return Err(Error::Trust("empty certificate archive"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases_ports_and_duplicates() {
        let json=br#"[{"address":"example.org","issuerCNs":["A","B"],"codeEDRPOU":"00001234","ocspAccessPointAddress":"ocsp.example.org/status","ocspAccessPointPort":43222,"tspAddress":"example.org","tspAddressPort":"443"}]"#;
        let dir = CaDirectory::from_json(json).unwrap();
        let entry = dir.by_issuer("B").unwrap();
        assert_eq!(
            entry.endpoint(Service::Ocsp).as_deref(),
            Some("http://ocsp.example.org:43222/status")
        );
        assert_eq!(
            dir.by_edrpou("00001234")
                .unwrap()
                .endpoint(Service::Timestamp)
                .as_deref(),
            Some("https://example.org/services/tsp/ecdsa/")
        );
        assert!(CaDirectory::from_json(br#"[{"address":"a","issuerCNs":["A","A"]}]"#).is_err());
        assert!(CaDirectory::from_json(b"[]").is_err());
    }

    #[test]
    fn archive_is_not_a_trust_decision() {
        use std::io::Write;
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file("test.cer", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer
            .write_all(include_bytes!("../../../tests/data/test.cer"))
            .unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        assert_eq!(archive(&bytes).unwrap().len(), 1);
        assert!(TrustStore::pinned(&bytes, &[]).is_err());
        assert!(TrustStore::pinned(&bytes, &[[0; 32]]).is_err());
    }
}
