// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

use keep_core::relay::is_internal_ip;

use crate::error::{FrostNetError, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Budget for a probe that goes through a proxy, where building a Tor circuit
/// and then handshaking over it routinely costs more than a direct dial. Ten
/// seconds is a normal cold-circuit time, so reusing [`CONNECT_TIMEOUT`] here
/// would make turning the proxy on look like the relay is down, and the
/// cheapest way out of that for a user is to turn the proxy back off, which is
/// the exposure this is supposed to prevent. Bounded well under the 90s desktop
/// allows a proxied session so a dead proxy still fails rather than hangs.
const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

pub type SpkiHash = [u8; 32];

/// Upper bound on accepted pins per host. A handful covers current + staged
/// backup keys (RFC 7469); anything larger is treated as corruption.
pub const MAX_PINS_PER_HOST: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct CertificatePinSet {
    /// One or more accepted SPKI hashes per hostname. Multiple pins let an
    /// operator stage a backup pin (RFC 7469) before rotating a relay's
    /// certificate, so both the current and next key verify during the
    /// overlap instead of a rotation hard-failing every connection.
    pins: HashMap<String, Vec<SpkiHash>>,
}

/// The key a pin is stored under: `hostname` without one trailing dot. A
/// relay URL may name the absolute form (`relay.example.com.`), which
/// `url::host_str` keeps but the TLS server name drops, so both spellings of a
/// host must find the same pins.
fn pin_key(hostname: &str) -> &str {
    hostname.strip_suffix('.').unwrap_or(hostname)
}

impl CertificatePinSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an accepted pin for `hostname`. Additive and de-duplicated: an
    /// existing pin for the host is retained (so a rotation can pre-stage the
    /// next key alongside the current one), and adding the same hash twice is
    /// a no-op. Capped at `MAX_PINS_PER_HOST`; further pins for a full host are
    /// ignored so the bounded invariant holds for every caller, not just loads.
    pub fn add_pin(&mut self, hostname: String, hash: SpkiHash) {
        let entry = self.pins.entry(pin_key(&hostname).to_string()).or_default();
        if entry.len() < MAX_PINS_PER_HOST && !entry.contains(&hash) {
            entry.push(hash);
        }
    }

    /// All accepted pins for `hostname` (empty slice if none).
    pub fn get_pins(&self, hostname: &str) -> &[SpkiHash] {
        self.pins.get(pin_key(hostname)).map_or(&[], Vec::as_slice)
    }

    /// Whether `hostname` has at least one pin (used to gate TOFU).
    pub fn is_pinned(&self, hostname: &str) -> bool {
        self.pins
            .get(pin_key(hostname))
            .is_some_and(|v| !v.is_empty())
    }

    pub fn remove_pin(&mut self, hostname: &str) -> Option<Vec<SpkiHash>> {
        self.pins.remove(pin_key(hostname))
    }

    /// Remove a single `hash` from `hostname`, leaving the host's other pins in
    /// place (unlike [`remove_pin`], which drops the whole host). If it was the
    /// last pin, the host entry is dropped so [`is_pinned`] reports it unpinned.
    /// Returns whether a pin was removed. Used to retire a rotated-out key while
    /// keeping the current one active.
    pub fn remove_specific_pin(&mut self, hostname: &str, hash: &SpkiHash) -> bool {
        let hostname = pin_key(hostname);
        let Some(entry) = self.pins.get_mut(hostname) else {
            return false;
        };
        let before = entry.len();
        entry.retain(|h| h != hash);
        let removed = entry.len() != before;
        if entry.is_empty() {
            self.pins.remove(hostname);
        }
        removed
    }

    pub fn pins(&self) -> &HashMap<String, Vec<SpkiHash>> {
        &self.pins
    }

    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    /// Serializable view of the pin set: host -> lowercase hex SPKI hashes.
    /// Deterministic ordering via `BTreeMap` so persisted files are stable.
    pub fn to_hex_map(&self) -> BTreeMap<String, Vec<String>> {
        self.pins
            .iter()
            .map(|(host, hashes)| (host.clone(), hashes.iter().map(hex::encode).collect()))
            .collect()
    }

    /// Parse a persisted cert-pin JSON object, accepting both the legacy
    /// single-hash-per-host format and the current per-host list format.
    ///
    /// Returns the decoded pin set plus a list of `"host: reason"` strings for
    /// entries that could not be decoded. Callers that want fail-closed loading
    /// should reject when the malformed list is non-empty. Failing closed on an
    /// empty pin list prevents an empty-array downgrade from silently clearing a
    /// host's pins.
    pub fn from_json_bytes(
        bytes: &[u8],
    ) -> std::result::Result<(Self, Vec<String>), serde_json::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum StoredPins {
            Single(String),
            Multiple(Vec<String>),
        }
        let map: HashMap<String, StoredPins> = serde_json::from_slice(bytes)?;
        let mut set = Self::new();
        let mut malformed = Vec::new();
        for (hostname, stored) in map {
            let hashes = match stored {
                StoredPins::Single(s) => vec![s],
                StoredPins::Multiple(v) => v,
            };
            for (i, hash_hex) in hashes.iter().enumerate() {
                if i >= MAX_PINS_PER_HOST {
                    malformed.push(format!("{hostname}: too many pins ({})", hashes.len()));
                    break;
                }
                match hex::decode(hash_hex) {
                    Ok(raw) => match <[u8; 32]>::try_from(raw) {
                        // `host` and `host.` load under one key, so together
                        // they can pass the cap that each one alone is under.
                        Ok(hash) => {
                            let held = set.get_pins(&hostname);
                            if held.len() >= MAX_PINS_PER_HOST && !held.contains(&hash) {
                                malformed.push(format!("{hostname}: too many pins"));
                            } else {
                                set.add_pin(hostname.clone(), hash);
                            }
                        }
                        Err(raw) => {
                            malformed.push(format!("{hostname}: invalid length {}", raw.len()))
                        }
                    },
                    Err(e) => malformed.push(format!("{hostname}: hex decode failed: {e}")),
                }
            }
            if hashes.is_empty() {
                malformed.push(format!("{hostname}: empty pin list"));
            }
        }
        Ok((set, malformed))
    }
}

/// Constant-time membership test: does `observed` equal any hash in `expected`?
///
/// Folds every comparison without short-circuiting so the match position does
/// not leak through timing. Do not replace with `==` / `.iter().any()`.
pub(crate) fn pins_match(observed: &SpkiHash, expected: &[SpkiHash]) -> bool {
    let mut matched = subtle::Choice::from(0u8);
    for pin in expected {
        matched |= observed.ct_eq(pin);
    }
    bool::from(matched)
}

/// Canonicalize a host to the exact key [`verify_relay_certificate`] pins under:
/// `url::Url::host_str` for a `wss` URL (ASCII/IDNA-lowercased host with the
/// scheme, port, path, and any trailing dot stripped). Accepts a bare host
/// (`relay.example.com`) or a full `wss://`/`ws://` URL. Returns `None` when it
/// cannot be parsed to a host. Pin staging and removal MUST route the operator's
/// input through this, or a pin stored under a non-canonical host (`Relay.EXAMPLE`,
/// `host:443`, `wss://host/`) silently never applies at verification time.
pub fn normalize_pin_hostname(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("wss://{trimmed}")
    };
    let host = pin_key(url::Url::parse(&candidate).ok()?.host_str()?).to_string();
    (!host.is_empty()).then_some(host)
}

/// A failed TLS handshake: a certificate or protocol rejection by rustls,
/// which a retry will not fix, or the connection dropping mid-handshake,
/// which counts as the relay being unreachable.
fn handshake_error(hostname: &str, e: std::io::Error) -> FrostNetError {
    let msg = format!("TLS handshake with {hostname}: {e}");
    let rejected = e
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some());
    if rejected {
        FrostNetError::Transport(msg)
    } else {
        FrostNetError::RelayUnreachable(msg)
    }
}

/// `require_pinned` is the deployment's strict-mode policy, supplied per call by
/// the caller (from config) rather than stored on the pin set: strict is a
/// policy, not pin data, so it can never be silently dropped by a pin-set
/// reload. When true, a host with no pre-provisioned pin is REJECTED instead of
/// trusted-on-first-use, closing the first-connection MitM window; when false,
/// an un-pinned host is trusted-on-first-use (the observed hash is surfaced to
/// pin). A high-assurance deployment provisions relay pins out-of-band and
/// passes `true`, mirroring the opt-in strict attestation (`--expected-pcr`).
///
/// `proxy` MUST carry the same SOCKS address the live relay sockets use. The
/// probe is a second TCP connection to the relay, so a probe that dials direct
/// while the data socket is proxied still reveals the host address to the relay
/// and to anyone watching the link, and it does so on every connect attempt.
pub async fn verify_relay_certificate(
    relay_url: &str,
    pins: &CertificatePinSet,
    require_pinned: bool,
    proxy: Option<SocketAddr>,
) -> Result<(SpkiHash, Option<(String, SpkiHash)>)> {
    let url = url::Url::parse(relay_url)
        .map_err(|e| FrostNetError::Transport(format!("Invalid relay URL: {e}")))?;

    if url.scheme() != "wss" {
        return Err(FrostNetError::Transport(format!(
            "Expected wss:// scheme, got {}://",
            url.scheme()
        )));
    }

    let hostname = url
        .host_str()
        .ok_or_else(|| FrostNetError::Transport("Missing hostname".into()))?
        .to_string();

    let port = url.port_or_known_default().unwrap_or(443);
    let addr = format!("{hostname}:{port}");

    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder_with_provider(crate::resolve_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| FrostNetError::Transport(format!("TLS config: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));
    let bare_host = hostname
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(&hostname);
    let server_name = ServerName::try_from(bare_host)
        .map_err(|_| FrostNetError::Transport(format!("Invalid server name: {hostname}")))?
        .to_owned();

    // Both the dial and the handshake below cross the proxy, so both take the
    // proxied budget.
    let connect_timeout = if proxy.is_some() {
        PROXY_CONNECT_TIMEOUT
    } else {
        CONNECT_TIMEOUT
    };

    let tcp_stream = match proxy {
        // Hand the relay name to the proxy rather than resolving it here: a
        // local lookup would leak the relay being contacted even though the
        // connection itself is proxied, which is the whole point of routing
        // through Tor. That also means `is_internal_ip` can only screen an IP
        // literal, since no name is resolved on this side; a hostname reaches
        // whatever the proxy reaches. The dial is the one the live relay
        // sockets use, so both send and screen a host the same way. The
        // literal is always screened, as the direct probe below screens
        // every address it resolves.
        Some(socks) => tokio::time::timeout(
            connect_timeout,
            crate::pinned_transport::socks_dial(socks, &hostname, port, true),
        )
        .await
        .map_err(|_| FrostNetError::Timeout(format!("SOCKS connect to {addr} via {socks}")))??,
        None => {
            let resolve_addr = addr.clone();
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                CONNECT_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    use std::net::ToSocketAddrs;
                    resolve_addr
                        .to_socket_addrs()
                        .map(|iter| iter.collect::<Vec<SocketAddr>>())
                }),
            )
            .await
            .map_err(|_| FrostNetError::Timeout(format!("DNS resolve {addr}")))?
            .map_err(|e| FrostNetError::Transport(format!("DNS resolve {addr}: {e}")))?
            // A resolver that is not up yet returns an error, which std does not
            // tell apart from NXDOMAIN, so both count as unreachable.
            .map_err(|e| FrostNetError::RelayUnreachable(format!("DNS resolve {addr}: {e}")))?;
            if addrs.is_empty() {
                return Err(FrostNetError::Transport(format!("No addresses for {addr}")));
            }

            let safe_addrs: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|a| !is_internal_ip(&a.ip()))
                .collect();
            if safe_addrs.is_empty() {
                return Err(FrostNetError::Transport(format!(
                    "Relay {hostname} resolves to internal addresses only"
                )));
            }

            tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&safe_addrs[..]))
                .await
                .map_err(|_| FrostNetError::Timeout(format!("TCP connect to {addr}")))?
                .map_err(|e| {
                    FrostNetError::RelayUnreachable(format!("TCP connect to {addr}: {e}"))
                })?
        }
    };

    let tls_stream =
        tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp_stream))
            .await
            .map_err(|_| FrostNetError::Timeout(format!("TLS handshake with {hostname}")))?
            .map_err(|e| handshake_error(&hostname, e))?;

    let (_, server_conn) = tls_stream.get_ref();
    let leaf_cert = server_conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| FrostNetError::Transport(format!("No certificates from {hostname}")))?;

    let spki_bytes = extract_spki_from_der(leaf_cert.as_ref()).ok_or_else(|| {
        FrostNetError::Transport(format!("Failed to parse certificate from {hostname}"))
    })?;

    let spki_hash = hash_spki(&spki_bytes);

    evaluate_pin(
        &hostname,
        spki_hash,
        pins.get_pins(&hostname),
        require_pinned,
    )
}

/// Decide the pin outcome for an observed SPKI hash: reject a mismatch, honor
/// trust-on-first-use for an un-pinned host (unless `require_pinned` strict mode
/// rejects it), or accept a match. Pure so the TOFU/strict/match logic is unit
/// tested without a live TLS handshake.
pub(crate) fn evaluate_pin(
    hostname: &str,
    spki_hash: SpkiHash,
    expected: &[SpkiHash],
    require_pinned: bool,
) -> Result<(SpkiHash, Option<(String, SpkiHash)>)> {
    // Named the way the pin set keys it, so a pin learned here and the host
    // in an error match the holds and releases callers keep by that name.
    let hostname = pin_key(hostname);
    if expected.is_empty() {
        if require_pinned {
            // Strict mode: refuse to trust an un-pre-provisioned host, closing
            // the first-connection MitM window that plain TOFU leaves open. A
            // distinct error (not a mismatch) lets callers tell "no pin yet,
            // provision one" apart from "the pinned key changed".
            return Err(FrostNetError::CertificatePinMissing {
                hostname: hostname.to_string(),
            });
        }
        // Trust-on-first-use: no pin yet, surface the observed hash to pin.
        return Ok((spki_hash, Some((hostname.to_string(), spki_hash))));
    }
    // Accept if the observed hash matches ANY pinned key (current or a staged
    // backup), using a constant-time fold that does not leak the match position.
    if !pins_match(&spki_hash, expected) {
        return Err(FrostNetError::CertificatePinMismatch {
            hostname: hostname.to_string(),
            expected: "***".into(),
            actual: hex::encode(spki_hash),
        });
    }
    Ok((spki_hash, None))
}

pub(crate) fn hash_spki(spki_der: &[u8]) -> SpkiHash {
    Sha256::digest(spki_der).into()
}

/// Extract the DER-encoded SubjectPublicKeyInfo from an X.509 certificate, for SPKI pinning. Parses with
/// the vetted `x509-cert` ASN.1 decoder rather than a positional field walk: the old hand-rolled parser
/// assumed SPKI was always the 6th TBSCertificate element, so a valid cert with unusual optional fields
/// (or a maliciously crafted one) could yield the wrong bytes and pin against the wrong key. Re-encoding
/// the parsed SPKI to canonical DER also matches the standard SPKI-pin definition (a hash over the DER
/// SubjectPublicKeyInfo); for the DER certs TLS delivers this is byte-identical to the field as received.
pub(crate) fn extract_spki_from_der(cert_der: &[u8]) -> Option<Vec<u8>> {
    let cert = Certificate::from_der(cert_der).ok()?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rustls_rejection_is_refused_and_a_dropped_handshake_is_unreachable() {
        let rejected = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
        );
        assert!(matches!(
            handshake_error("relay.example", rejected),
            FrostNetError::Transport(_)
        ));
        let dropped = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert!(matches!(
            handshake_error("relay.example", dropped),
            FrostNetError::RelayUnreachable(_)
        ));
    }

    #[test]
    fn a_direct_probe_dials_an_ipv6_literal() {
        crate::install_default_crypto_provider();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(verify_relay_certificate(
                "wss://[::1]:4443",
                &CertificatePinSet::new(),
                false,
                None,
            ))
            .unwrap_err()
            .to_string();
        assert!(err.contains("internal addresses only"), "{err}");
    }

    // --- keep-y8v: opt-in strict mode closes the first-use TOFU MitM window ---

    #[test]
    fn a_learned_pin_and_its_errors_name_the_host_without_a_trailing_dot() {
        let (_, to_pin) = evaluate_pin("relay.example.com.", [7u8; 32], &[], false).unwrap();
        assert_eq!(to_pin, Some(("relay.example.com".to_string(), [7u8; 32])));
        let missing = evaluate_pin("relay.example.com.", [7u8; 32], &[], true).unwrap_err();
        assert!(
            matches!(&missing, FrostNetError::CertificatePinMissing { hostname } if hostname == "relay.example.com"),
            "{missing:?}"
        );
        let mismatch =
            evaluate_pin("relay.example.com.", [7u8; 32], &[[8u8; 32]], false).unwrap_err();
        assert!(
            matches!(&mismatch, FrostNetError::CertificatePinMismatch { hostname, .. } if hostname == "relay.example.com"),
            "{mismatch:?}"
        );
    }

    #[test]
    fn tofu_default_pins_unknown_host_on_first_use() {
        let host = "relay.example.com";
        let observed = [7u8; 32];
        // Non-strict (default): no pin yet -> surface the observed hash to pin (TOFU).
        let (hash, to_pin) = evaluate_pin(host, observed, &[], false).unwrap();
        assert_eq!(hash, observed);
        assert_eq!(to_pin, Some((host.to_string(), observed)));
    }

    #[test]
    fn strict_mode_rejects_unpinned_host() {
        // Strict: an un-pre-provisioned host is rejected, not trusted-on-first-use.
        let err = evaluate_pin("relay.example.com", [7u8; 32], &[], true).unwrap_err();
        assert!(matches!(err, FrostNetError::CertificatePinMissing { .. }));
    }

    #[test]
    fn strict_mode_accepts_matching_provisioned_pin() {
        let pin = [9u8; 32];
        // Strict + the observed cert matches a provisioned pin -> accepted, no new pin.
        let (hash, to_pin) = evaluate_pin("relay.example.com", pin, &[pin], true).unwrap();
        assert_eq!(hash, pin);
        assert_eq!(to_pin, None);
    }

    #[test]
    fn mismatch_rejected_in_both_modes() {
        let provisioned = [1u8; 32];
        let observed = [2u8; 32];
        for strict in [false, true] {
            let err =
                evaluate_pin("relay.example.com", observed, &[provisioned], strict).unwrap_err();
            assert!(matches!(err, FrostNetError::CertificatePinMismatch { .. }));
        }
    }

    #[test]
    fn test_pin_set_operations() {
        let mut pins = CertificatePinSet::new();
        assert!(pins.is_empty());

        let hash = [42u8; 32];
        pins.add_pin("relay.example.com".into(), hash);
        assert!(pins.is_pinned("relay.example.com"));
        assert_eq!(pins.get_pins("relay.example.com"), &[hash]);
        assert!(!pins.is_empty());

        let removed = pins.remove_pin("relay.example.com");
        assert_eq!(removed, Some(vec![hash]));
        assert!(pins.is_empty());
    }

    #[test]
    fn test_multi_pin_for_rotation() {
        // A host can hold a current pin plus a staged backup; adding is
        // additive and de-duplicated, and both are accepted.
        let mut pins = CertificatePinSet::new();
        let current = [1u8; 32];
        let backup = [2u8; 32];
        pins.add_pin("relay.example.com".into(), current);
        pins.add_pin("relay.example.com".into(), backup);
        pins.add_pin("relay.example.com".into(), current); // dedup, no-op
        assert_eq!(pins.get_pins("relay.example.com"), &[current, backup]);
        assert!(pins.get_pins("other.example.com").is_empty());
        assert!(!pins.is_pinned("other.example.com"));
    }

    #[test]
    fn test_normalize_pin_hostname_matches_verify_key() {
        // Bare host, case, port, scheme, path all canonicalize to url::Url::host_str.
        assert_eq!(
            normalize_pin_hostname("relay.example.com").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(
            normalize_pin_hostname("Relay.Example.COM").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(
            normalize_pin_hostname("relay.example.com:443").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(
            normalize_pin_hostname("wss://relay.example.com/").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(
            normalize_pin_hostname("  relay.example.com  ").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(
            normalize_pin_hostname("wss://relay.example.com./").as_deref(),
            Some("relay.example.com")
        );
        assert_eq!(normalize_pin_hostname(""), None);
        assert_eq!(normalize_pin_hostname("wss://"), None);
        assert_eq!(normalize_pin_hostname("."), None);
    }

    #[test]
    fn both_spellings_over_the_cap_together_are_malformed() {
        let hashes =
            |from: u8| -> Vec<String> { (from..from + 5).map(|b| hex::encode([b; 32])).collect() };
        let json = serde_json::json!({
            "relay.example.com": hashes(1),
            "relay.example.com.": hashes(10),
        });
        let (set, malformed) =
            CertificatePinSet::from_json_bytes(json.to_string().as_bytes()).unwrap();
        assert_eq!(set.get_pins("relay.example.com").len(), MAX_PINS_PER_HOST);
        assert_eq!(malformed.len(), 2, "{malformed:?}");
    }

    // A relay URL keeps a trailing dot in `url::host_str`, which keys the probe
    // and the stored pins, while the TLS server name the live verifier keys by
    // drops it. Each spelling has to find, and remove, the same pins.
    #[test]
    fn a_trailing_dot_names_the_same_pins() {
        let hash = [7u8; 32];
        let mut pins = CertificatePinSet::new();
        pins.add_pin("relay.example.com.".into(), hash);
        assert_eq!(pins.get_pins("relay.example.com"), &[hash]);
        assert!(pins.is_pinned("relay.example.com"));
        assert!(pins.is_pinned("relay.example.com."));
        assert_eq!(
            pins.pins().keys().collect::<Vec<_>>(),
            ["relay.example.com"]
        );

        let mut loaded = CertificatePinSet::from_json_bytes(
            br#"{"relay.example.com.": ["0707070707070707070707070707070707070707070707070707070707070707"]}"#,
        )
        .unwrap()
        .0;
        assert_eq!(loaded.get_pins("relay.example.com"), &[hash]);
        assert!(loaded.remove_specific_pin("relay.example.com", &hash));
        assert!(!loaded.is_pinned("relay.example.com."));

        pins.add_pin("relay.example.com".into(), [8u8; 32]);
        assert_eq!(pins.get_pins("relay.example.com.").len(), 2);
        assert!(pins.remove_pin("relay.example.com.").is_some());
        assert!(!pins.is_pinned("relay.example.com"));
    }

    #[test]
    fn test_remove_specific_pin_retires_one_key() {
        let mut pins = CertificatePinSet::new();
        let current = [1u8; 32];
        let backup = [2u8; 32];
        pins.add_pin("relay.example.com".into(), current);
        pins.add_pin("relay.example.com".into(), backup);

        // Retire the rotated-out key; the host stays pinned on the remaining one.
        assert!(pins.remove_specific_pin("relay.example.com", &current));
        assert_eq!(pins.get_pins("relay.example.com"), &[backup]);
        assert!(pins.is_pinned("relay.example.com"));

        // Removing an absent pin is a no-op returning false.
        assert!(!pins.remove_specific_pin("relay.example.com", &current));
        assert!(!pins.remove_specific_pin("nohost.example.com", &backup));

        // Removing the last pin drops the host so it reads as unpinned.
        assert!(pins.remove_specific_pin("relay.example.com", &backup));
        assert!(!pins.is_pinned("relay.example.com"));
        assert!(pins.get_pins("relay.example.com").is_empty());
    }

    #[test]
    fn test_add_pin_enforces_max_per_host() {
        let mut pins = CertificatePinSet::new();
        for i in 0..(MAX_PINS_PER_HOST as u8 + 3) {
            pins.add_pin("relay.example.com".into(), [i; 32]);
        }
        assert_eq!(pins.get_pins("relay.example.com").len(), MAX_PINS_PER_HOST);
    }

    #[test]
    fn test_pins_match_first_pin() {
        let observed = [7u8; 32];
        assert!(pins_match(&observed, &[[7u8; 32], [8u8; 32]]));
    }

    #[test]
    fn test_pins_match_backup_pin() {
        let observed = [8u8; 32];
        assert!(pins_match(&observed, &[[7u8; 32], [8u8; 32]]));
    }

    #[test]
    fn test_pins_match_rejects_unknown() {
        let observed = [9u8; 32];
        assert!(!pins_match(&observed, &[[7u8; 32], [8u8; 32]]));
    }

    #[test]
    fn test_pins_match_empty_expected() {
        assert!(!pins_match(&[7u8; 32], &[]));
    }

    #[test]
    fn test_from_json_legacy_single_string() {
        let hex = hex::encode([0x42u8; 32]);
        let json = format!(r#"{{"relay.example.com":"{hex}"}}"#);
        let (pins, malformed) = CertificatePinSet::from_json_bytes(json.as_bytes()).unwrap();
        assert!(malformed.is_empty());
        assert_eq!(pins.get_pins("relay.example.com"), &[[0x42u8; 32]]);
    }

    #[test]
    fn test_from_json_list_format() {
        let a = hex::encode([0x11u8; 32]);
        let b = hex::encode([0x22u8; 32]);
        let json = format!(r#"{{"relay.example.com":["{a}","{b}"]}}"#);
        let (pins, malformed) = CertificatePinSet::from_json_bytes(json.as_bytes()).unwrap();
        assert!(malformed.is_empty());
        assert_eq!(
            pins.get_pins("relay.example.com"),
            &[[0x11u8; 32], [0x22u8; 32]]
        );
    }

    #[test]
    fn test_from_json_empty_array_is_malformed() {
        let json = r#"{"relay.example.com":[]}"#;
        let (pins, malformed) = CertificatePinSet::from_json_bytes(json.as_bytes()).unwrap();
        assert!(!pins.is_pinned("relay.example.com"));
        assert!(malformed.iter().any(|m| m.contains("empty pin list")));
    }

    #[test]
    fn test_from_json_over_cap_is_malformed() {
        let pins_hex: Vec<String> = (0..MAX_PINS_PER_HOST + 2)
            .map(|i| hex::encode([i as u8; 32]))
            .collect();
        let json = serde_json::json!({ "relay.example.com": pins_hex }).to_string();
        let (pins, malformed) = CertificatePinSet::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(pins.get_pins("relay.example.com").len(), MAX_PINS_PER_HOST);
        assert!(malformed.iter().any(|m| m.contains("too many pins")));
    }

    #[test]
    fn test_from_json_malformed_hex_and_length() {
        let valid = hex::encode([0x42u8; 32]);
        let json = format!(
            r#"{{"bad.example.com":"nothex","short.example.com":"aabb","good.example.com":"{valid}"}}"#
        );
        let (pins, malformed) = CertificatePinSet::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(pins.get_pins("good.example.com"), &[[0x42u8; 32]]);
        assert!(!pins.is_pinned("bad.example.com"));
        assert!(!pins.is_pinned("short.example.com"));
        assert!(malformed.iter().any(|m| m.contains("hex decode failed")));
        assert!(malformed.iter().any(|m| m.contains("invalid length")));
    }

    #[test]
    fn test_to_hex_map_roundtrip() {
        let mut pins = CertificatePinSet::new();
        pins.add_pin("relay.example.com".into(), [0x01u8; 32]);
        pins.add_pin("relay.example.com".into(), [0x02u8; 32]);
        let json = serde_json::to_vec(&pins.to_hex_map()).unwrap();
        let (restored, malformed) = CertificatePinSet::from_json_bytes(&json).unwrap();
        assert!(malformed.is_empty());
        assert_eq!(
            restored.get_pins("relay.example.com"),
            &[[0x01u8; 32], [0x02u8; 32]]
        );
    }

    // A P-256 self-signed cert (openssl), as raw DER. Shared by the extraction
    // tests below.
    fn valid_cert_der() -> Vec<u8> {
        use base64::Engine;
        const CERT_B64: &str = "MIIBfTCCASOgAwIBAgIUHTPZUgNrUaDV8WbwKjVdqApCNHIwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJa2VlcC10ZXN0MB4XDTI2MDcwOTE2NDEzM1oXDTI2MDcxMDE2NDEzM1owFDESMBAGA1UEAwwJa2VlcC10ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEu4Nc5266JcHihyRoqfVvBOX2YfSvZ0CcpeJb8EilRnjI7YMdV7tU4pQpaBJmTJ8Om1mQ1d+HmrCwaKYTxlwzQ6NTMFEwHQYDVR0OBBYEFHjQXcwFh3SfDQ63QlR2m/p3n87kMB8GA1UdIwQYMBaAFHjQXcwFh3SfDQ63QlR2m/p3n87kMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgX734WY/RX390XIofsLw7i+xRvyZF0rYRQq/GD75jW4oCIQCyz+TfYUL8/GDcGDC+pWG961UgUjp5rGG3UiCjepovyA==";
        base64::engine::general_purpose::STANDARD
            .decode(CERT_B64)
            .unwrap()
    }

    #[test]
    fn extract_spki_matches_standard_spki_pin() {
        // SPKI_PIN_HEX is openssl's INDEPENDENT SHA-256 of the DER SubjectPublicKeyInfo -- the
        // standard SPKI pin -- so this proves x509-cert extraction yields the right bytes
        // (byte-identical, for a DER cert, to the field as received on the wire).
        const SPKI_PIN_HEX: &str =
            "3468fefa122e3f6ca0ce5eb07906e2f062a7d4cda0f5f32177094b329a5eb0e6";
        let spki =
            extract_spki_from_der(&valid_cert_der()).expect("valid cert should yield an SPKI");
        assert_eq!(hex::encode(hash_spki(&spki)), SPKI_PIN_HEX);
    }

    #[test]
    fn extract_spki_fails_closed_on_malformed_der() {
        // Garbage, empty, and truncated input must yield None so the caller fails
        // closed (refuses the connection), never a wrong SPKI hashed into a pin.
        assert!(extract_spki_from_der(b"not a certificate at all").is_none());
        assert!(extract_spki_from_der(&[]).is_none());
        let der = valid_cert_der();
        assert!(
            extract_spki_from_der(&der[..der.len() / 2]).is_none(),
            "a truncated certificate must not parse"
        );
    }

    #[test]
    fn extract_spki_rejects_trailing_data() {
        // The x509-cert decoder rejects bytes after the certificate, whereas the
        // replaced positional walk sliced the SPKI element and silently ignored
        // any trailing data. A cert with appended garbage must fail closed.
        let mut der = valid_cert_der();
        der.extend_from_slice(&[0xAA; 8]);
        assert!(extract_spki_from_der(&der).is_none());
    }
}
