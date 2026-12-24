//! Out-of-band authenticated ETSI national lists. This is not an XMLDSig verifier.
use super::*;
use crate::report::Qualification;
use base64::{Engine, engine::general_purpose::STANDARD};
use roxmltree::Node;
use sha2::{Digest, Sha256};

const NS: &str = "http://uri.etsi.org/02231/v2#";
fn one<'a>(parent: Node<'a, 'a>, name: &str) -> Result<Node<'a, 'a>> {
    let mut nodes = parent.children().filter(|n| n.has_tag_name((NS, name)));
    let n = nodes.next().ok_or(Error::Trust("missing list field"))?;
    if nodes.next().is_some() {
        return Err(Error::Trust("duplicate list field"));
    }
    Ok(n)
}
fn text<'a>(parent: Node<'a, 'a>, name: &str) -> Result<&'a str> {
    let n = one(parent, name)?;
    if n.children().count() != 1 {
        return Err(Error::Trust("ambiguous list field"));
    }
    n.text()
        .map(str::trim)
        .ok_or(Error::Trust("empty list field"))
}
fn date(n: Node<'_, '_>, name: &str) -> Result<u64> {
    Ok(text(n, name)?
        .parse::<der::DateTime>()?
        .unix_duration()
        .as_secs())
}

struct Entry {
    start: u64,
    end: u64,
    ids: Vec<[u8; 32]>,
    eligible: bool,
}
/// Exact XML snapshot. No service entry automatically becomes a trust anchor.
pub struct TrustedList {
    territory: String,
    sequence: u64,
    issued: u64,
    expires: u64,
    entries: Vec<Entry>,
    certs: Vec<Certificate>,
}
impl TrustedList {
    /// Two-letter scheme territory.
    pub fn territory(&self) -> &str {
        &self.territory
    }
    /// Sequence number. Persist it as the minimum for the next refresh.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    /// Issue time in Unix seconds.
    pub fn issued_at(&self) -> u64 {
        self.issued
    }
    /// Expiry time in Unix seconds.
    pub fn next_update(&self) -> u64 {
        self.expires
    }
    /// Issuer candidates found in the list, never trust anchors.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certs
    }
    /// Supply a digest authenticated independently of the XML and a persisted sequence floor.
    pub fn pinned(xml: &[u8], pin: [u8; 32], territory: &str, min_sequence: u64) -> Result<Self> {
        Self::parse_at(xml, pin, territory, min_sequence, now()?)
    }
    fn parse_at(
        xml: &[u8],
        pin: [u8; 32],
        territory: &str,
        floor: u64,
        clock: u64,
    ) -> Result<Self> {
        if xml.len() > 16 * 1024 * 1024 || Sha256::digest(xml)[..] != pin {
            return Err(Error::Trust("trusted list size or SHA-256 pin"));
        }
        let doc = roxmltree::Document::parse_with_options(
            std::str::from_utf8(xml).map_err(|_| Error::Unsupported)?,
            roxmltree::ParsingOptions {
                nodes_limit: 400_000,
                ..Default::default()
            },
        )
        .map_err(|_| Error::Trust("invalid list XML"))?;
        let root = doc.root_element();
        if !root.has_tag_name((NS, "TrustServiceStatusList")) {
            return Err(Error::Unsupported);
        }
        let scheme = one(root, "SchemeInformation")?;
        let ua = territory == "UA";
        let kind = if ua {
            "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/UAlist"
        } else {
            "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric"
        };
        if territory.len() != 2
            || !territory.bytes().all(|c| c.is_ascii_uppercase())
            || text(scheme, "SchemeTerritory")? != territory
            || text(scheme, "TSLType")? != kind
            || !matches!(text(scheme, "TSLVersionIdentifier")?, "5" | "6")
        {
            return Err(Error::Trust("list territory or profile"));
        }
        let sequence = text(scheme, "TSLSequenceNumber")?
            .parse::<u64>()
            .map_err(|_| Error::Unsupported)?;
        let issued = date(scheme, "ListIssueDateTime")?;
        let expires = date(one(scheme, "NextUpdate")?, "dateTime")?;
        if sequence < floor || issued > clock || expires <= clock {
            return Err(Error::Trust("obsolete or future list"));
        }
        let mut list = Self {
            territory: territory.into(),
            issued,
            expires,
            sequence,
            entries: vec![],
            certs: vec![],
        };
        let mut unique = std::collections::HashSet::new();
        for provider in one(root, "TrustServiceProviderList")?
            .children()
            .filter(|n| n.has_tag_name((NS, "TrustServiceProvider")))
        {
            for service in one(provider, "TSPServices")?
                .children()
                .filter(|n| n.has_tag_name((NS, "TSPService")))
            {
                let history = service
                    .children()
                    .filter(|n| n.has_tag_name((NS, "ServiceHistory")))
                    .flat_map(|n| n.children())
                    .filter(|n| n.has_tag_name((NS, "ServiceHistoryInstance")));
                let mut end = expires;
                for info in std::iter::once(one(service, "ServiceInformation")?).chain(history) {
                    let start = date(info, "StatusStartingTime")?;
                    if start == end && end < expires {
                        // Some national lists contain conflicting simultaneous transitions.
                        // The whole ambiguous interval must remain ineligible.
                        if let Some(previous) = list.entries.last_mut() {
                            previous.eligible = false;
                        }
                    } else if start >= end {
                        return Err(Error::Trust("invalid service timeline"));
                    }
                    let typ = text(info, "ServiceTypeIdentifier")?;
                    let status = text(info, "ServiceStatus")?;
                    let granted = if ua {
                        matches!(
                            typ,
                            "http://czo.gov.ua/TrstSvc/Svctype/CA/QC"
                                | "http://czo.gov.ua/TrstSvc/Svctype/National-CA/QC"
                        ) && status == "http://czo.gov.ua/TrstSvc/TrustedList/Svcstatus/granted"
                    } else {
                        typ == "http://uri.etsi.org/TrstSvc/Svctype/CA/QC"
                            && status == "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
                    };
                    let mut ids = vec![];
                    for id in one(info, "ServiceDigitalIdentity")?
                        .children()
                        .filter(|n| n.has_tag_name((NS, "DigitalId")))
                    {
                        if !id
                            .children()
                            .any(|n| n.has_tag_name((NS, "X509Certificate")))
                        {
                            continue;
                        }
                        let encoded = text(id, "X509Certificate")?
                            .split_ascii_whitespace()
                            .collect::<String>();
                        let raw = STANDARD
                            .decode(encoded)
                            .map_err(|_| Error::Trust("list certificate encoding"))?;
                        let hash: [u8; 32] = Sha256::digest(&raw).into();
                        ids.push(hash);
                        if unique.insert(hash) {
                            if unique.len() > 4096 {
                                return Err(Error::Trust("list certificate limit"));
                            }
                            // Legacy encodings remain unusable as certificate candidates.
                            if let Ok(c) = Certificate::from_der(&raw) {
                                list.certs.push(c)
                            }
                        }
                    }
                    list.entries.push(Entry {
                        start,
                        end,
                        ids,
                        eligible: granted && signature_scope(info),
                    });
                    end = start;
                }
            }
        }
        if list.certs.is_empty() {
            return Err(Error::Trust("no usable list certificates"));
        }
        Ok(list)
    }
    fn matches(&self, id: &[u8; 32], at: u64) -> impl Iterator<Item = bool> + '_ {
        let id = *id;
        self.entries
            .iter()
            .filter(move |e| e.start <= at && at < e.end && e.ids.contains(&id))
            .map(|e| e.eligible)
    }
}

// Unsupported qualification criteria, including ETSI overrides, cannot grant a positive result.
fn signature_scope(info: Node<'_, '_>) -> bool {
    let Ok(exts) = one(info, "ServiceInformationExtensions") else {
        return false;
    };
    let mut signatures = false;
    for ext in exts.children().filter(Node::is_element) {
        if !ext.has_tag_name((NS, "Extension"))
            || ext.children().filter(Node::is_element).count() != 1
        {
            return false;
        }
        let Ok(extra) = one(ext, "AdditionalServiceInformation") else {
            return false;
        };
        match text(extra, "URI") {
            Ok("http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures") => {
                signatures = true
            }
            Ok("http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSeals") => (),
            _ => return false,
        }
    }
    signatures
}

#[derive(der::Sequence)]
struct Statement {
    oid: ObjectIdentifier,
    info: Option<Any>,
}
fn qc(leaf: &Certificate) -> Result<bool> {
    let mut ext = leaf
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.3"));
    let Some(first) = ext.next() else {
        return Ok(false);
    };
    if ext.next().is_some() {
        return Ok(false);
    }
    let statements = Vec::<Statement>::from_der(first.extn_value.as_bytes())?;
    let mut flags = 0;
    for s in statements {
        let bit = match s.oid.to_string().as_str() {
            "0.4.0.1862.1.1" if s.info.is_none() => 1,
            "0.4.0.1862.1.4" if s.info.is_none() => 2,
            "0.4.0.1862.1.6"
                if s.info.as_ref().is_some_and(|a| {
                    a.decode_as::<Vec<ObjectIdentifier>>()
                        .is_ok_and(|v| v == [ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.1")])
                }) =>
            {
                4
            }
            "0.4.0.1862.1.2" | "0.4.0.1862.1.3" | "0.4.0.1862.1.5" | "0.4.0.1862.1.7" => continue,
            _ => return Ok(false),
        };
        if flags & bit != 0 {
            return Ok(false);
        }
        flags |= bit;
    }
    Ok(flags == 7)
}
impl TrustStore {
    /// Add a list as issuer candidates and qualification evidence only.
    pub fn with_trusted_list(mut self, list: TrustedList) -> Result<Self> {
        if self.lists.len() >= 32 || list.expires <= now()? {
            return Err(Error::Trust("expired or excess list"));
        }
        self.local.extend(list.certs.iter().cloned());
        self.lists.push(list);
        Ok(self)
    }
    pub(super) fn qualification(
        &self,
        chain: &[Certificate],
        at: u64,
        clock: u64,
    ) -> Qualification {
        let [leaf, issuer, ..] = chain else {
            return Qualification::NoListedIssuer;
        };
        if self.lists.is_empty() {
            return Qualification::NoList;
        }
        if self
            .lists
            .iter()
            .any(|l| l.expires <= clock || l.issued > clock)
        {
            return Qualification::StaleList;
        }
        let Ok(raw) = issuer.to_der() else {
            return Qualification::NoListedIssuer;
        };
        let id: [u8; 32] = Sha256::digest(raw).into();
        let issued = leaf
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs();
        let mut selected = None;
        for t in [issued, at] {
            let mut hits = self
                .lists
                .iter()
                .enumerate()
                .flat_map(|(i, l)| l.matches(&id, t).map(move |ok| (i, ok)));
            let Some((idx, true)) = hits.next() else {
                return Qualification::NoListedIssuer;
            };
            if hits.next().is_some() || selected.is_some_and(|i| i != idx) {
                return Qualification::AmbiguousService;
            }
            selected = Some(idx);
        }
        if !qc(leaf).unwrap_or(false) {
            return Qualification::InsufficientStatements;
        }
        Qualification::QualifiedProfile
    }
}
