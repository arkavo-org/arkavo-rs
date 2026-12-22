//! An additional Merkle Tree Certificate (MTC, draft-ietf-plants-merkle-tree-certs)
//! on the TLS listeners. See docs/tls.md "Merkle Tree Certificate".
//!
//! A standalone MTC is an X.509-encoded certificate with an ML-DSA subject key.
//! Serving one needs no MTC-specific TLS code: the server sends the DER and signs
//! CertificateVerify with the ML-DSA key. Checking the proof inside it is the
//! relying party's work (arkavo-rs#215).
//!
//! No public client trusts an MTC issuer yet, so the MTC is never the default.
//! [`MtcResolver`] answers with it only when the ClientHello both offers the
//! key's signature scheme and names the MTC's issuer in `certificate_authorities`
//! (RFC 8446 §4.2.4); every other client gets the classical chain.
//!
//! An MTC lives seven days or less, so [`MtcStore`] re-reads the pair while arks
//! runs and keeps the last good pair when the files are bad.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use der::asn1::{GeneralizedTime, UtcTime};
use der::{DateTime, Decode, Reader, SliceReader, Tag};
use nanotdf::{error, info};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::tls_ml_dsa::{KeyTypes, MlDsa};
use super::tls_profile::{self, crypto};
use crypto::rustls::pki_types::pem::PemObject;
use crypto::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use crypto::rustls::server::{ClientHello, ResolvesServerCert};
use crypto::rustls::sign::CertifiedKey;
use crypto::rustls::{DistinguishedName, Error, InconsistentKeys, SignatureScheme};

/// How often the pair is re-read.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(30);

/// `TLS_MTC_CERT_PATH`, `TLS_MTC_KEY_PATH` and `TLS_MTC_KEY_TYPES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtcPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// The ML-DSA parameter sets the key may have, at startup and on reload.
    pub key_types: KeyTypes,
}

impl MtcPaths {
    /// Reads the three variables; see [`MtcPaths::from_values`].
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_values(
            std::env::var("TLS_MTC_CERT_PATH").ok().as_deref(),
            std::env::var("TLS_MTC_KEY_PATH").ok().as_deref(),
            std::env::var("TLS_MTC_KEY_TYPES").ok().as_deref(),
        )
    }

    /// Both paths set, or neither (an empty value counts as unset); one alone is
    /// refused. A bad `TLS_MTC_KEY_TYPES` is refused even without the paths.
    pub fn from_values(
        cert: Option<&str>,
        key: Option<&str>,
        key_types: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let key_types = KeyTypes::parse(key_types)?;
        let set = |v: Option<&str>| v.filter(|s| !s.is_empty()).map(PathBuf::from);
        match (set(cert), set(key)) {
            (None, None) => Ok(None),
            (Some(cert), Some(key)) => Ok(Some(Self {
                cert,
                key,
                key_types,
            })),
            (Some(_), None) => Err("TLS_MTC_CERT_PATH is set but TLS_MTC_KEY_PATH is not".into()),
            (None, Some(_)) => Err("TLS_MTC_KEY_PATH is set but TLS_MTC_CERT_PATH is not".into()),
        }
    }
}

/// One validated certificate and key.
pub struct Mtc {
    certified: Arc<CertifiedKey>,
    /// The issuer Name as `certificate_authorities` carries it (the whole DER
    /// SEQUENCE).
    issuer: DistinguishedName,
    not_after: DateTime,
    /// The scheme the key signs the handshake with.
    scheme: SignatureScheme,
    /// SHA-256 over both files, to tell a replaced pair. Never logged.
    digest: [u8; 32],
}

impl std::fmt::Debug for Mtc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mtc")
            .field("issuer", &self.issuer_text())
            .field("not_after", &self.not_after.to_string())
            .finish_non_exhaustive()
    }
}

impl Mtc {
    /// Validates a pair as PEM: the certificate file (a leading
    /// `CERTIFICATE PROPERTIES` block is skipped) must hold at least one
    /// certificate, the key must be a PKCS#8 ML-DSA key of a set in `key_types`,
    /// in the seed or seed-and-expanded form (RFC 9881 §6; expanded-only is
    /// refused), and the key's public key must be the leaf's SubjectPublicKeyInfo.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8], key_types: &KeyTypes) -> Result<Self, String> {
        let chain = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("TLS_MTC_CERT_PATH is not PEM: {e}"))?;
        let leaf = chain
            .first()
            .ok_or("TLS_MTC_CERT_PATH holds no certificate")?;
        let (issuer, not_after) = issuer_and_not_after(leaf)
            .map_err(|e| format!("TLS_MTC_CERT_PATH: the first certificate does not parse: {e}"))?;

        let key = PrivatePkcs8KeyDer::from_pem_slice(key_pem)
            .map_err(|e| format!("TLS_MTC_KEY_PATH is not a PEM PKCS#8 private key: {e}"))?;
        let key = key.secret_pkcs8_der();
        let set = MlDsa::of_pkcs8(key).ok_or("TLS_MTC_KEY_PATH is not an ML-DSA key")?;
        if !key_types.allows(set) {
            return Err(format!(
                "TLS_MTC_KEY_PATH is an {} key and TLS_MTC_KEY_TYPES allows {key_types}",
                set.name()
            ));
        }
        let key = set
            .signing_key(key)
            .map_err(|e| format!("TLS_MTC_KEY_PATH: {} key: {e}", set.name()))?;
        let certified = CertifiedKey::new(chain, key);
        certified.keys_match().map_err(|e| match e {
            Error::InconsistentKeys(InconsistentKeys::KeyMismatch) => {
                "TLS_MTC_KEY_PATH is not the key of the certificate in TLS_MTC_CERT_PATH"
                    .to_string()
            }
            e => format!("TLS_MTC_CERT_PATH: {e}"),
        })?;

        Ok(Self {
            certified: Arc::new(certified),
            issuer: DistinguishedName::from(issuer),
            not_after,
            scheme: set.scheme(),
            digest: pair_digest(cert_pem, key_pem),
        })
    }

    /// The certificate chain and signing key.
    pub fn certified(&self) -> &Arc<CertifiedKey> {
        &self.certified
    }

    /// The issuer Name as a relying party names it in `certificate_authorities`.
    #[cfg(test)]
    pub fn issuer(&self) -> &DistinguishedName {
        &self.issuer
    }

    /// The issuer for a log line, e.g. `CN=Example Issuer`.
    pub fn issuer_text(&self) -> String {
        name_text(self.issuer.as_ref())
    }

    /// `notAfter`, in seconds since the Unix epoch.
    pub fn not_after_unix(&self) -> u64 {
        self.not_after.unix_duration().as_secs()
    }

    /// The selection rule. `now` is seconds since the Unix epoch.
    ///
    /// The MTC is sent only when the client offers the key's scheme, names this issuer
    /// in `certificate_authorities`, and the certificate has not expired. Offering
    /// ML-DSA alone says nothing about trusting an MTC issuer.
    pub fn selected_by(
        &self,
        schemes: &[SignatureScheme],
        authorities: Option<&[DistinguishedName]>,
        now: u64,
    ) -> bool {
        schemes.contains(&self.scheme)
            && authorities.is_some_and(|names| {
                names
                    .iter()
                    .any(|name| name.as_ref() == self.issuer.as_ref())
            })
            && now <= self.not_after_unix()
    }

    fn describe(&self) -> String {
        format!(
            "issuer [{}], notAfter {}, scheme {:?}",
            self.issuer_text(),
            self.not_after,
            self.scheme
        )
    }
}

fn pair_digest(cert_pem: &[u8], key_pem: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update((cert_pem.len() as u64).to_be_bytes());
    h.update(cert_pem);
    h.update(key_pem);
    h.finalize().into()
}

/// The issuer Name (the whole TLV) and `notAfter` of a DER certificate
/// (RFC 5280 §4.1). Nothing else is checked here: rustls parses the certificate
/// again when the key is matched to it.
fn issuer_and_not_after(cert: &[u8]) -> Result<(Vec<u8>, DateTime), der::Error> {
    fn time(r: &mut SliceReader<'_>) -> Result<DateTime, der::Error> {
        let since_epoch = match Tag::peek(r)? {
            Tag::UtcTime => UtcTime::decode(r)?.to_unix_duration(),
            _ => GeneralizedTime::decode(r)?.to_unix_duration(),
        };
        DateTime::from_unix_duration(since_epoch)
    }
    fn skip_rest(r: &mut SliceReader<'_>) -> Result<(), der::Error> {
        r.read_slice(r.remaining_len()).map(|_| ())
    }

    let mut reader = SliceReader::new(cert)?;
    let out = reader.sequence(|certificate| {
        let out = certificate.sequence(|tbs| {
            if Tag::peek(tbs)?.is_context_specific() {
                tbs.tlv_bytes()?; // version
            }
            tbs.tlv_bytes()?; // serialNumber
            tbs.tlv_bytes()?; // signature
            if Tag::peek(tbs)? != Tag::Sequence {
                return Err(Tag::Sequence.value_error().into());
            }
            let issuer = tbs.tlv_bytes()?.to_vec();
            let not_after = tbs.sequence(|validity| {
                time(validity)?;
                time(validity)
            })?;
            skip_rest(tbs)?;
            Ok::<_, der::Error>((issuer, not_after))
        })?;
        skip_rest(certificate)?;
        Ok::<_, der::Error>(out)
    })?;
    reader.finish()?;
    Ok(out)
}

/// A DER Name as text for a log line: `CN=..., O=...`, a dotted OID for an
/// attribute type without a short name here, and `#<hex>` for a value that is
/// not a string. A Name that does not parse is shown whole as `#<hex>`.
fn name_text(name: &[u8]) -> String {
    fn attributes(name: &[u8]) -> Result<Vec<String>, der::Error> {
        let mut out = Vec::new();
        let mut reader = SliceReader::new(name)?;
        reader.sequence(|rdns| {
            while !rdns.is_finished() {
                let rdn = rdns.tlv_bytes()?;
                let mut rdn = SliceReader::new(rdn)?;
                let header = der::Header::decode(&mut rdn)?;
                header.tag().assert_eq(Tag::Set)?;
                while !rdn.is_finished() {
                    rdn.sequence(|attribute| {
                        let header = der::Header::decode(attribute)?;
                        header.tag().assert_eq(Tag::ObjectIdentifier)?;
                        let oid = attribute.read_slice(header.length())?;
                        let header = der::Header::decode(attribute)?;
                        let value = attribute.read_slice(header.length())?;
                        let text = match header.tag() {
                            Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
                                String::from_utf8_lossy(value)
                                    .chars()
                                    .map(|c| if c.is_control() { '?' } else { c })
                                    .collect()
                            }
                            _ => format!("#{}", hex::encode(value)),
                        };
                        out.push(format!("{}={text}", attribute_name(oid)));
                        Ok::<_, der::Error>(())
                    })?;
                }
            }
            Ok::<_, der::Error>(())
        })?;
        Ok(out)
    }
    match attributes(name) {
        Ok(parts) => parts.join(", "),
        Err(_) => format!("#{}", hex::encode(name)),
    }
}

/// A short name for the common attribute types, else the dotted OID.
fn attribute_name(oid: &[u8]) -> String {
    match oid {
        [0x55, 0x04, 0x03] => return "CN".into(),
        [0x55, 0x04, 0x06] => return "C".into(),
        [0x55, 0x04, 0x0a] => return "O".into(),
        [0x55, 0x04, 0x0b] => return "OU".into(),
        _ => {}
    }
    let mut arcs: Vec<u128> = Vec::new();
    let mut arc: u128 = 0;
    for byte in oid {
        arc = (arc << 7) | u128::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (arc / 40).min(2);
                arcs.push(first);
                arcs.push(arc - first * 40);
            } else {
                arcs.push(arc);
            }
            arc = 0;
        }
        if arc >> 100 != 0 {
            return format!("#{}", hex::encode(oid));
        }
    }
    arcs.iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What one [`MtcStore::reload`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reload {
    /// The files are the pair being served.
    Unchanged,
    /// A new valid pair replaced the old one.
    Replaced,
    /// The files could not be read or did not validate; the old pair is kept.
    Rejected(String),
}

/// The pair being served, shared by the TCP and HTTP/3 listeners, and the files
/// it is re-read from.
pub struct MtcStore {
    paths: MtcPaths,
    current: RwLock<Arc<Mtc>>,
    /// The last rejection, so one bad state is logged once, not on every poll.
    last_rejection: Mutex<Option<String>>,
    expiry_logged: AtomicBool,
}

impl std::fmt::Debug for MtcStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtcStore")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl MtcStore {
    /// Loads the pair at startup (and `--preflight`); any fault is an error.
    pub fn load(paths: MtcPaths) -> Result<Arc<Self>, String> {
        let (cert, key) = read_pair(&paths)?;
        let mtc = Mtc::from_pem(&cert, &key, &paths.key_types)?;
        info!(
            "TLS: Merkle Tree Certificate loaded from {}: {}; sent only to a client that \
             offers the scheme and names the issuer in certificate_authorities",
            paths.cert.display(),
            mtc.describe()
        );
        let store = Arc::new(Self {
            paths,
            current: RwLock::new(Arc::new(mtc)),
            last_rejection: Mutex::new(None),
            expiry_logged: AtomicBool::new(false),
        });
        store.log_if_expired(unix_now());
        Ok(store)
    }

    /// The pair being served.
    pub fn current(&self) -> Arc<Mtc> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Re-reads the files. A changed pair that validates replaces the current
    /// one at once; anything else leaves the current pair in place and is logged
    /// as an error once per distinct fault (a certificate replaced before its
    /// key is the usual one, and clears on the next poll).
    pub fn reload(&self) -> Reload {
        let outcome = self.reload_inner();
        let mut last = self
            .last_rejection
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match &outcome {
            Reload::Rejected(why) => {
                if last.as_deref() != Some(why.as_str()) {
                    error!(
                        "TLS: Merkle Tree Certificate reload refused, still serving the \
                         previous pair ({}): {why}",
                        self.current().describe()
                    );
                    *last = Some(why.clone());
                }
            }
            Reload::Replaced | Reload::Unchanged => *last = None,
        }
        drop(last);
        self.log_if_expired(unix_now());
        outcome
    }

    fn reload_inner(&self) -> Reload {
        let (cert, key) = match read_pair(&self.paths) {
            Ok(pair) => pair,
            Err(e) => return Reload::Rejected(e),
        };
        if pair_digest(&cert, &key) == self.current().digest {
            return Reload::Unchanged;
        }
        match Mtc::from_pem(&cert, &key, &self.paths.key_types) {
            Ok(mtc) => {
                info!("TLS: Merkle Tree Certificate reloaded: {}", mtc.describe());
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(mtc);
                self.expiry_logged.store(false, Ordering::Relaxed);
                Reload::Replaced
            }
            Err(e) => Reload::Rejected(e),
        }
    }

    /// An expired MTC is not sent (clients get the classical chain); say so once.
    fn log_if_expired(&self, now: u64) {
        let mtc = self.current();
        if now > mtc.not_after_unix() && !self.expiry_logged.swap(true, Ordering::Relaxed) {
            error!(
                "TLS: the Merkle Tree Certificate has expired ({}); clients get the \
                 classical chain until a new pair is in place",
                mtc.describe()
            );
        }
    }

    /// Polls the files every [`RELOAD_INTERVAL`] for as long as the process runs.
    pub fn spawn_reload(self: &Arc<Self>) {
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(RELOAD_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await; // the first tick is immediate; startup just loaded
            loop {
                tick.tick().await;
                let store = Arc::clone(&store);
                if tokio::task::spawn_blocking(move || store.reload())
                    .await
                    .is_err()
                {
                    error!("TLS: Merkle Tree Certificate reload task failed");
                }
            }
        });
    }
}

fn read_pair(paths: &MtcPaths) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let cert = std::fs::read(&paths.cert)
        .map_err(|e| format!("TLS_MTC_CERT_PATH {}: {e}", paths.cert.display()))?;
    let key = std::fs::read(&paths.key)
        .map(Zeroizing::new)
        .map_err(|e| format!("TLS_MTC_KEY_PATH {}: {e}", paths.key.display()))?;
    Ok((cert, key))
}

/// Chooses between the classical chain and the MTC for each handshake; one
/// instance's store is shared by the TCP and HTTP/3 configs.
pub struct MtcResolver {
    classical: Arc<CertifiedKey>,
    store: Arc<MtcStore>,
}

impl std::fmt::Debug for MtcResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtcResolver")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl tls_profile::AdditionalCertificate for MtcStore {
    fn resolver(self: Arc<Self>, classical: Arc<CertifiedKey>) -> Arc<dyn ResolvesServerCert> {
        Arc::new(MtcResolver {
            classical,
            store: self,
        })
    }
}

impl ResolvesServerCert for MtcResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let mtc = self.store.current();
        if mtc.selected_by(
            hello.signature_schemes(),
            hello.certificate_authorities(),
            unix_now(),
        ) {
            Some(Arc::clone(mtc.certified()))
        } else {
            Some(Arc::clone(&self.classical))
        }
    }
}

#[cfg(test)]
mod tests {
    //! The server side cannot tell an MTC from any other certificate with an
    //! ML-DSA subject key, so these tests stand one in with an ordinary X.509
    //! leaf holding an ML-DSA key, issued by a test CA. Checking a real MTC's
    //! proof is the client's work (arkavo-rs#215) and is not exercised here.

    use super::*;
    use base64::Engine;
    use crypto::rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use crypto::rustls::crypto::{
        CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature,
    };
    use crypto::rustls::pki_types::{PrivateKeyDer, ServerName, UnixTime, alg_id};
    use crypto::rustls::{self, ClientConfig, DigitallySignedStruct, ServerConfig};
    use crypto::{SignatureAlgorithm, rcgen as rcgen14, test_support};
    use tls_profile::AdditionalCertificate;

    fn pem(label: &str, der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    /// The MTC stand-in: an ML-DSA-87 leaf from a fresh test CA.
    struct Pair {
        cert_pem: String,
        key_pem: String,
        leaf: Vec<u8>,
        /// The CA's subject as rustls's own root store reports it, i.e. what a
        /// relying party's `root_hint_subjects` would send. Deliberately not
        /// taken from `Mtc::issuer`, so the two encodings are compared.
        hint: Vec<DistinguishedName>,
    }

    fn pair() -> Pair {
        let pki = test_support::pki(
            SignatureAlgorithm::EcdsaP384Sha384,
            SignatureAlgorithm::MlDsa87,
        )
        .unwrap();
        let leaf = pki.chain[0].to_vec();
        Pair {
            cert_pem: pem("CERTIFICATE", &leaf),
            key_pem: pem("PRIVATE KEY", &pki.key.to_pkcs8_der().unwrap()),
            leaf,
            hint: pki.roots.subjects(),
        }
    }

    /// The same stand-in with an ML-DSA-44 or ML-DSA-65 key, which `test_support`
    /// does not make. The key is PKCS#8 in the seed form, as certark writes it.
    fn small_pair(set: MlDsa) -> Pair {
        let algorithm = match set {
            MlDsa::L44 => &rcgen14::PKCS_ML_DSA_44,
            MlDsa::L65 => &rcgen14::PKCS_ML_DSA_65,
            MlDsa::L87 => unreachable!("pair()"),
        };
        let ca_key = rcgen14::KeyPair::generate().unwrap();
        let mut ca = rcgen14::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.distinguished_name
            .push(rcgen14::DnType::CommonName, format!("{} CA", set.name()));
        ca.is_ca = rcgen14::IsCa::Ca(rcgen14::BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let key = rcgen14::KeyPair::generate_for(algorithm).unwrap();
        let leaf = rcgen14::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&key, &rcgen14::Issuer::new(ca, ca_key))
            .unwrap();
        Pair {
            cert_pem: leaf.pem(),
            key_pem: key.serialize_pem(),
            leaf: leaf.der().to_vec(),
            hint: roots.subjects(),
        }
    }

    /// `TLS_MTC_KEY_TYPES` as an operator writes it.
    fn key_types(value: &str) -> KeyTypes {
        KeyTypes::parse(Some(value)).unwrap()
    }

    fn load(cert_pem: &str, key_pem: &str) -> Result<Mtc, String> {
        Mtc::from_pem(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            &KeyTypes::default(),
        )
    }

    /// The classical P-256 chain and key the listener serves by default.
    fn classical() -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        Vec<u8>,
    ) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
        (vec![cert.clone()], key, cert.to_vec())
    }

    fn store(name: &str, pair: &Pair) -> (Arc<MtcStore>, MtcPaths, PathBuf) {
        store_allowing(name, pair, KeyTypes::default())
    }

    fn store_allowing(
        name: &str,
        pair: &Pair,
        key_types: KeyTypes,
    ) -> (Arc<MtcStore>, MtcPaths, PathBuf) {
        let dir = std::env::temp_dir().join(format!("arks_mtc_{}_{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = MtcPaths {
            cert: dir.join("mtc.pem"),
            key: dir.join("mtc.key"),
            key_types,
        };
        std::fs::write(&paths.cert, &pair.cert_pem).unwrap();
        std::fs::write(&paths.key, &pair.key_pem).unwrap();
        (MtcStore::load(paths.clone()).unwrap(), paths, dir)
    }

    /// The scheme of [`pair`]'s key.
    const SCHEME: SignatureScheme = SignatureScheme::ML_DSA_87;

    const CLASSICAL_SCHEMES: &[SignatureScheme] = &[
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::RSA_PSS_SHA256,
    ];

    fn with_ml_dsa() -> Vec<SignatureScheme> {
        let mut schemes = vec![SCHEME];
        schemes.extend_from_slice(CLASSICAL_SCHEMES);
        schemes
    }

    /// A relying party for the tests: it offers `schemes`, sends `hints` in
    /// `certificate_authorities`, accepts whatever leaf arrives without building
    /// a path (it remembers the leaf), and checks the handshake signature for
    /// real against that leaf's key.
    #[derive(Debug)]
    struct Client {
        provider: Arc<CryptoProvider>,
        schemes: Vec<SignatureScheme>,
        hints: Option<Vec<DistinguishedName>>,
        leaf: Mutex<Option<Vec<u8>>>,
    }

    impl ServerCertVerifier for Client {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            *self.leaf.lock().unwrap() = Some(end_entity.to_vec());
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2 in an MTC test".into()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &all_ml_dsa(&self.provider))
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.schemes.clone()
        }

        fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
            self.hints.as_deref()
        }
    }

    /// The provider's handshake verifiers plus ML-DSA-44 and ML-DSA-65, which it
    /// carries for certificate signatures and does not map to a scheme.
    fn all_ml_dsa(provider: &CryptoProvider) -> WebPkiSupportedAlgorithms {
        let WebPkiSupportedAlgorithms { all, mapping } = provider.signature_verification_algorithms;
        let mut mapping = mapping.to_vec();
        for (scheme, id) in [
            (SignatureScheme::ML_DSA_44, alg_id::ML_DSA_44),
            (SignatureScheme::ML_DSA_65, alg_id::ML_DSA_65),
        ] {
            let verifier = *all.iter().find(|a| a.public_key_alg_id() == id).unwrap();
            mapping.push((scheme, Box::leak(Box::new([verifier]))));
        }
        WebPkiSupportedAlgorithms {
            all,
            mapping: Box::leak(mapping.into_boxed_slice()),
        }
    }

    /// Runs a handshake against `server`; the leaf the client was sent and the
    /// scheme the server signed the handshake with.
    fn handshake(
        server: &ServerConfig,
        schemes: &[SignatureScheme],
        hints: Option<&[DistinguishedName]>,
    ) -> Result<(Vec<u8>, SignatureScheme), String> {
        let provider = tls_profile::crypto_provider(false).unwrap();
        let client = Arc::new(Client {
            provider: provider.clone(),
            schemes: schemes.to_vec(),
            hints: hints.map(<[DistinguishedName]>::to_vec),
            leaf: Mutex::new(None),
        });
        let (verifier, seen) = test_support::recording(client.clone());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = server.alpn_protocols.clone();
        let ([_, _, _, scheme], _) = test_support::drive(config, server.clone(), &seen)?;
        let leaf = client.leaf.lock().unwrap().clone().ok_or("no leaf")?;
        Ok((leaf, SignatureScheme::from(scheme)))
    }

    fn tcp_config(mtc: Option<&Arc<MtcStore>>) -> (ServerConfig, Vec<u8>) {
        let (chain, key, leaf) = classical();
        let config =
            tls_profile::server_config(chain, key, false, mtc.map(|m| m.clone() as _)).unwrap();
        (config, leaf)
    }

    #[test]
    fn a_classical_only_client_gets_the_classical_chain() {
        let mtc = pair();
        let (store, _, dir) = store("classical_only", &mtc);
        // With no MTC configured (the `with_single_cert` path) and with one.
        for configured in [None, Some(&store)] {
            let (server, classical_leaf) = tcp_config(configured);
            // Even a client that names the issuer: without the scheme it could
            // not check the handshake signature.
            for hints in [None, Some(mtc.hint.as_slice())] {
                let (leaf, scheme) = handshake(&server, CLASSICAL_SCHEMES, hints).unwrap();
                assert_eq!(leaf, classical_leaf);
                assert_eq!(scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offering_ml_dsa_without_naming_the_issuer_gets_the_classical_chain() {
        let mtc = pair();
        let (store, _, dir) = store("no_hint", &mtc);
        let (server, classical_leaf) = tcp_config(Some(&store));
        let other = pair(); // a different CA key, the same subject name
        let unrelated = [DistinguishedName::in_sequence(&[
            0x31, 0x0e, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x05, b'o', b't', b'h',
            b'e', b'r',
        ])];
        assert_ne!(unrelated[0].as_ref(), other.hint[0].as_ref());
        for hints in [None, Some(unrelated.as_slice())] {
            let (leaf, scheme) = handshake(&server, &with_ml_dsa(), hints).unwrap();
            assert_eq!(leaf, classical_leaf);
            assert_eq!(scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
        }
        // With no MTC configured the hint changes nothing.
        let (server, classical_leaf) = tcp_config(None);
        let (leaf, _) = handshake(&server, &with_ml_dsa(), Some(&mtc.hint)).unwrap();
        assert_eq!(leaf, classical_leaf);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offering_ml_dsa_and_naming_the_issuer_gets_the_mtc() {
        let mtc = pair();
        let (store, _, dir) = store("hint", &mtc);
        // The issuer arks read from the certificate is byte for byte what
        // rustls's root store sends as the hint.
        assert_eq!(store.current().issuer().as_ref(), mtc.hint[0].as_ref());
        for allow_tls12 in [false, true] {
            let (chain, key, _) = classical();
            let server =
                tls_profile::server_config(chain, key, allow_tls12, Some(store.clone() as _))
                    .unwrap();
            let (leaf, scheme) = handshake(&server, &with_ml_dsa(), Some(&mtc.hint)).unwrap();
            assert_eq!(leaf, mtc.leaf);
            assert_eq!(scheme, SCHEME);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ml_dsa_44_and_65_are_refused_unless_key_types_names_them() {
        for set in [MlDsa::L44, MlDsa::L65] {
            let mtc = small_pair(set);
            let e = load(&mtc.cert_pem, &mtc.key_pem).unwrap_err();
            assert_eq!(
                e,
                format!(
                    "TLS_MTC_KEY_PATH is an {} key and TLS_MTC_KEY_TYPES allows ml-dsa-87",
                    set.name()
                )
            );
            let allowed = key_types(set.name());
            let loaded =
                Mtc::from_pem(mtc.cert_pem.as_bytes(), mtc.key_pem.as_bytes(), &allowed).unwrap();
            assert!(loaded.describe().contains(&format!("{:?}", set.scheme())));
            // Another key of the same set is still not the certificate's.
            let e = Mtc::from_pem(
                mtc.cert_pem.as_bytes(),
                small_pair(set).key_pem.as_bytes(),
                &allowed,
            )
            .unwrap_err();
            assert!(e.contains("is not the key of the certificate"), "{e}");
        }
        // Naming one set refuses the others, ML-DSA-87 included.
        let mtc = pair();
        assert!(
            Mtc::from_pem(
                mtc.cert_pem.as_bytes(),
                mtc.key_pem.as_bytes(),
                &key_types("ml-dsa-44")
            )
            .is_err()
        );
    }

    /// The acceptance of arkavo-rs#214: the listener's own config, FIPS check
    /// included, serves the leaf and signs CertificateVerify with its scheme.
    #[test]
    fn a_listener_serves_an_ml_dsa_44_or_65_leaf() {
        for set in [MlDsa::L44, MlDsa::L65] {
            let mtc = small_pair(set);
            let (store, _, dir) = store_allowing(set.name(), &mtc, key_types(set.name()));
            let (server, classical_leaf) = tcp_config(Some(&store));
            crypto::fips::assert_fips_server_config(&server).unwrap();

            let mut schemes = vec![set.scheme()];
            schemes.extend_from_slice(CLASSICAL_SCHEMES);
            let (leaf, scheme) = handshake(&server, &schemes, Some(&mtc.hint)).unwrap();
            assert_eq!((leaf, scheme), (mtc.leaf.clone(), set.scheme()));

            // Another ML-DSA set, or no hint: the classical chain.
            for (schemes, hints) in [(with_ml_dsa(), Some(mtc.hint.as_slice())), (schemes, None)] {
                let (leaf, scheme) = handshake(&server, &schemes, hints).unwrap();
                assert_eq!(leaf, classical_leaf);
                assert_eq!(scheme, SignatureScheme::ECDSA_NISTP256_SHA256);
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// The certificate's key type can change at renewal, within the list only.
    #[test]
    fn reload_holds_the_key_types() {
        let first = pair();
        let (store, paths, dir) =
            store_allowing("key_types", &first, key_types("ml-dsa-87,ml-dsa-44"));
        let (server, _) = tcp_config(Some(&store));
        let put = |pair: &Pair| {
            std::fs::write(&paths.cert, &pair.cert_pem).unwrap();
            std::fs::write(&paths.key, &pair.key_pem).unwrap();
        };
        let refused = small_pair(MlDsa::L65);
        put(&refused);
        let Reload::Rejected(why) = store.reload() else {
            panic!("ML-DSA-65 is not in the list");
        };
        assert!(why.contains("TLS_MTC_KEY_TYPES allows ml-dsa-87,ml-dsa-44"));
        let (leaf, _) = handshake(&server, &with_ml_dsa(), Some(&first.hint)).unwrap();
        assert_eq!(leaf, first.leaf);

        let second = small_pair(MlDsa::L44);
        put(&second);
        assert_eq!(store.reload(), Reload::Replaced);
        let schemes = [SCHEME, SignatureScheme::ML_DSA_44];
        let (leaf, scheme) = handshake(&server, &schemes, Some(&second.hint)).unwrap();
        assert_eq!(
            (leaf, scheme),
            (second.leaf.clone(), SignatureScheme::ML_DSA_44)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(feature = "http3")]
    #[test]
    fn the_http3_config_serves_the_same_store() {
        let first = pair();
        let (store, paths, dir) = store("h3", &first);
        let (tcp, _) = tcp_config(Some(&store));
        let (chain, key, classical_leaf) = classical();
        let h3 = tls_profile::h3_server_config(chain, key, Some(store.clone() as _)).unwrap();
        assert_eq!(h3.alpn_protocols, vec![b"h3".to_vec()]);

        let (leaf, _) = handshake(&h3, CLASSICAL_SCHEMES, None).unwrap();
        assert_eq!(leaf, classical_leaf);
        let (leaf, _) = handshake(&h3, &with_ml_dsa(), None).unwrap();
        assert_eq!(leaf, classical_leaf);
        let (leaf, scheme) = handshake(&h3, &with_ml_dsa(), Some(&first.hint)).unwrap();
        assert_eq!((leaf, scheme), (first.leaf.clone(), SCHEME));

        // One reload reaches both configs: they hold the same store.
        let second = pair();
        std::fs::write(&paths.cert, &second.cert_pem).unwrap();
        std::fs::write(&paths.key, &second.key_pem).unwrap();
        assert_eq!(store.reload(), Reload::Replaced);
        for server in [&tcp, &h3] {
            let (leaf, scheme) = handshake(server, &with_ml_dsa(), Some(&second.hint)).unwrap();
            assert_eq!((leaf, scheme), (second.leaf.clone(), SCHEME));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reload_takes_a_replaced_pair_and_keeps_the_old_one_on_a_bad_file() {
        let first = pair();
        let (store, paths, dir) = store("reload", &first);
        let (server, _) = tcp_config(Some(&store));
        let served =
            |hint: &[DistinguishedName]| handshake(&server, &with_ml_dsa(), Some(hint)).unwrap().0;
        assert_eq!(store.reload(), Reload::Unchanged);
        assert_eq!(served(&first.hint), first.leaf);

        // Mid-rotation: the new certificate is in place, its key is not yet.
        let second = pair();
        std::fs::write(&paths.cert, &second.cert_pem).unwrap();
        let Reload::Rejected(why) = store.reload() else {
            panic!("a certificate without its key must be refused");
        };
        assert!(why.contains("is not the key of the certificate"));
        assert_eq!(store.reload(), Reload::Rejected(why));
        assert_eq!(served(&first.hint), first.leaf);

        // The key arrives: an already built listener config serves the new pair.
        std::fs::write(&paths.key, &second.key_pem).unwrap();
        assert_eq!(store.reload(), Reload::Replaced);
        assert_eq!(store.reload(), Reload::Unchanged);
        assert_eq!(served(&second.hint), second.leaf);

        // Garbage, then a missing file: the last good pair stays.
        std::fs::write(&paths.cert, "not a certificate").unwrap();
        assert!(matches!(store.reload(), Reload::Rejected(_)));
        std::fs::remove_file(&paths.key).unwrap();
        let Reload::Rejected(why) = store.reload() else {
            panic!("a missing key file must be refused");
        };
        assert!(why.starts_with("TLS_MTC_KEY_PATH"));
        assert_eq!(served(&second.hint), second.leaf);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_key_that_is_not_the_certificates_is_refused() {
        let (a, b) = (pair(), pair());
        let e = load(&a.cert_pem, &b.key_pem).unwrap_err();
        assert!(e.contains("is not the key of the certificate"), "{e}");
        assert!(load(&a.cert_pem, &a.key_pem).is_ok());

        // And at startup, from files.
        let dir = std::env::temp_dir().join(format!("arks_mtc_{}_mismatch", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = MtcPaths {
            cert: dir.join("mtc.pem"),
            key: dir.join("mtc.key"),
            key_types: KeyTypes::default(),
        };
        std::fs::write(&paths.cert, &a.cert_pem).unwrap();
        std::fs::write(&paths.key, &b.key_pem).unwrap();
        assert!(MtcStore::load(paths).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_key_that_is_not_ml_dsa_is_refused() {
        // A consistent pair, but P-256: the pair is for an ML-DSA certificate.
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let e = load(&ck.cert.pem(), &ck.key_pair.serialize_pem()).unwrap_err();
        assert!(e.contains("is not an ML-DSA key"), "{e}");

        let good = pair();
        let e = load("", &good.key_pem).unwrap_err();
        assert!(e.contains("holds no certificate"), "{e}");
        let e = load(&good.cert_pem, "").unwrap_err();
        assert!(e.contains("TLS_MTC_KEY_PATH"), "{e}");
    }

    #[test]
    fn the_two_paths_are_set_together_or_not_at_all() {
        assert_eq!(MtcPaths::from_values(None, None, None), Ok(None));
        assert_eq!(
            MtcPaths::from_values(Some(""), Some(""), Some("")),
            Ok(None)
        );
        assert_eq!(
            MtcPaths::from_values(
                Some("/srv/arks-test/mtc.pem"),
                Some("/srv/arks-test/mtc.key"),
                Some("ml-dsa-44"),
            ),
            Ok(Some(MtcPaths {
                cert: "/srv/arks-test/mtc.pem".into(),
                key: "/srv/arks-test/mtc.key".into(),
                key_types: key_types("ml-dsa-44"),
            }))
        );
        // A bad list stops startup even when no certificate is configured.
        let e = MtcPaths::from_values(None, None, Some("ml-dsa")).unwrap_err();
        assert!(e.contains("TLS_MTC_KEY_TYPES"), "{e}");
        let e = MtcPaths::from_values(Some("/srv/arks-test/mtc.pem"), None, None).unwrap_err();
        assert!(e.contains("TLS_MTC_KEY_PATH is not"), "{e}");
        let e = MtcPaths::from_values(Some(""), Some("/srv/arks-test/mtc.key"), None).unwrap_err();
        assert!(e.contains("TLS_MTC_CERT_PATH is not"), "{e}");
    }

    /// ACME may deliver the certificate as
    /// `application/pem-certificate-chain-with-properties`
    /// (draft-ietf-tls-trust-anchor-ids §6.1): a `CERTIFICATE PROPERTIES` block
    /// first, then the certificates. The block here is a well-formed
    /// CertificatePropertyList with one made-up `trust_anchor_id`; arks does not
    /// read it.
    #[test]
    fn a_leading_certificate_properties_block_is_skipped() {
        let mtc = pair();
        let trust_anchor_id = [0x81, 0xfd, 0x59, 0x01]; // relative OID 32473.1
        let mut properties = vec![0, 8, 0, 0, 0, 4];
        properties.extend_from_slice(&trust_anchor_id);
        let file = format!(
            "{}{}",
            pem("CERTIFICATE PROPERTIES", &properties),
            mtc.cert_pem
        );

        // The loader the classical certificate uses, on a file.
        let path = std::env::temp_dir().join(format!("arks_mtc_{}_props.pem", std::process::id()));
        std::fs::write(&path, &file).unwrap();
        let from_file: Vec<_> = CertificateDer::pem_file_iter(&path)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(from_file.len(), 1);
        assert_eq!(from_file[0].as_ref(), mtc.leaf.as_slice());

        // And the MTC loader.
        let loaded = load(&file, &mtc.key_pem).unwrap();
        assert_eq!(loaded.certified().cert.len(), 1);
        assert_eq!(loaded.certified().cert[0].as_ref(), mtc.leaf.as_slice());
    }

    #[test]
    fn an_expired_mtc_is_not_selected() {
        let mtc = pair();
        let loaded = load(&mtc.cert_pem, &mtc.key_pem).unwrap();
        let end = loaded.not_after_unix();
        let hint = Some(mtc.hint.as_slice());
        assert!(loaded.selected_by(&[SCHEME], hint, end));
        assert!(!loaded.selected_by(&[SCHEME], hint, end + 1));
        assert!(!loaded.selected_by(&[SCHEME], None, end));
        assert!(!loaded.selected_by(&[SCHEME], Some(&[]), end));
        assert!(!loaded.selected_by(CLASSICAL_SCHEMES, hint, end));
    }

    #[test]
    fn issuer_and_not_after_are_read_from_the_certificate() {
        // UTCTime (before 2050) and a multi-attribute issuer.
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CountryName, "US");
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Example Org");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Example Issuer");
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        let cert = params.self_signed(&key).unwrap();
        let (issuer, not_after) = issuer_and_not_after(cert.der()).unwrap();
        assert_eq!(not_after.unix_duration().as_secs(), 1_893_456_000);
        assert_eq!(not_after.to_string(), "2030-01-01T00:00:00Z");
        assert_eq!(name_text(&issuer), "C=US, O=Example Org, CN=Example Issuer");

        // GeneralizedTime (rcgen's default notAfter is the year 4096).
        let mtc = pair();
        let loaded = load(&mtc.cert_pem, &mtc.key_pem).unwrap();
        assert_eq!(loaded.issuer_text(), "CN=crypto-profile test CA");
        assert!(loaded.not_after.to_string().starts_with("4096-"));

        // An attribute type without a short name, a non-string value, and junk.
        let name = [
            0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x04,
            0x02, 0x01, 0x02,
        ];
        assert_eq!(name_text(&name), "1.3.6.1.4.1=#0102");
        assert_eq!(name_text(&[0xff, 0x00]), "#ff00");
        assert!(issuer_and_not_after(b"not DER").is_err());
        assert!(issuer_and_not_after(&cert.der()[..cert.der().len() - 1]).is_err());
    }

    #[test]
    fn debug_output_is_short_and_names_no_key_material() {
        let mtc = pair();
        let (store, _, dir) = store("debug", &mtc);
        let resolver = store.clone().resolver(store.current().certified().clone());
        let text = format!("{resolver:?} {store:?} {:?}", store.current());
        assert!(!text.contains("BEGIN"), "{text}");
        assert!(text.len() < 2000, "{text}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
