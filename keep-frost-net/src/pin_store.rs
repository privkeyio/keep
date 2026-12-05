// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::cert_pin::{
    normalize_pin_hostname, verify_relay_certificate, CertificatePinSet, SpkiHash,
};
use crate::error::{FrostNetError, Result};
use crate::pinned_transport::TlsPinning;

const FILE_NAME: &str = "cert-pins.json";

/// Longest host name a pin can be keyed by (RFC 1035).
const MAX_PIN_HOST_LEN: usize = 253;

/// Longest [`RelayPinStore::probe_skips`] waits on any one relay, from DNS
/// through the TLS handshake, so a service's startup stays bounded however
/// many relays are down.
pub const TOLERANT_PROBE_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

type Verdict = Result<(SpkiHash, Option<(String, SpkiHash)>)>;

/// A relay [`RelayPinStore::probe_skips`] did not pin or confirm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeSkip {
    /// The relay could not be connected to, or did not answer within the
    /// budget. Its pin, if any, is unchanged and the live handshake still
    /// enforces it. A later probe may reach it.
    Unreachable { relay: String, error: String },
    /// The relay was reached but the probe refused it: the TLS handshake
    /// failed (an expired, self-signed or wrong-name certificate), its name
    /// resolves to internal addresses only, or its certificate does not
    /// parse. Its pin, if any, is unchanged. Retrying alone does not fix it.
    Refused { relay: String, error: String },
    /// The relay presented a certificate that does not match its pin.
    PinMismatch { relay: String, hostname: String },
    /// Strict pinning is on and the relay's host has no pin, so it was not
    /// dialed. Only an operator trusting a key for the host makes it usable.
    Unpinned { relay: String, hostname: String },
}

impl ProbeSkip {
    pub fn relay(&self) -> &str {
        match self {
            Self::Unreachable { relay, .. }
            | Self::Refused { relay, .. }
            | Self::PinMismatch { relay, .. }
            | Self::Unpinned { relay, .. } => relay,
        }
    }

    /// Whether a later probe may pass without anyone changing the relay or
    /// its pin.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Unreachable { .. })
    }
}

impl std::fmt::Display for ProbeSkip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable { relay, error } => write!(f, "{relay} unreachable: {error}"),
            Self::Refused { relay, error } => write!(f, "{relay} refused: {error}"),
            Self::PinMismatch { relay, .. } => {
                write!(f, "{relay} certificate does not match its pin")
            }
            Self::Unpinned { relay, hostname } => {
                write!(f, "{relay} has no pin for {hostname} under strict pinning")
            }
        }
    }
}

/// On-disk SPKI pin set for a process that has a data directory and no
/// settings UI. The live handshake reads this set and never writes it; the
/// probe below is what records a trust-on-first-use pin.
pub struct RelayPinStore {
    path: PathBuf,
    /// Locked by the live handshake on every connection, so it is held only
    /// to clone or swap the set, never across file IO.
    pins: Arc<Mutex<CertificatePinSet>>,
    /// Held by every writer from its snapshot through its save and swap, so
    /// writers run one at a time and each starts from the last one's result.
    writer: Mutex<()>,
    require_pinned: bool,
}

impl RelayPinStore {
    /// Load `cert-pins.json` from `dir`. A missing file is a first run. A
    /// file that cannot be read, or that contains a pin that cannot be
    /// decoded, is refused: dropping it would let the next connection pin
    /// whatever certificate is presented.
    pub fn open(dir: &Path, require_pinned: bool) -> Result<Self> {
        let path = dir.join(FILE_NAME);
        let pins = match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => CertificatePinSet::new(),
            Err(e) => {
                return Err(FrostNetError::Transport(format!(
                    "certificate pin store {}: {e}",
                    path.display()
                )))
            }
            Ok(bytes) => {
                let (pins, malformed) =
                    CertificatePinSet::from_json_bytes(&bytes).map_err(|e| {
                        FrostNetError::Transport(format!(
                            "certificate pin store {}: {e}",
                            path.display()
                        ))
                    })?;
                if !malformed.is_empty() {
                    return Err(FrostNetError::Transport(format!(
                        "certificate pin store {} is corrupt ({})",
                        path.display(),
                        malformed.join("; ")
                    )));
                }
                pins
            }
        };
        Ok(Self {
            path,
            pins: Arc::new(Mutex::new(pins)),
            writer: Mutex::new(()),
            require_pinned,
        })
    }

    /// The handle the live relay socket enforces. It shares this set, so a
    /// pin the probe just recorded is the one the handshake checks.
    pub fn pinning(&self) -> TlsPinning {
        TlsPinning::new(self.pins.clone(), self.require_pinned)
    }

    pub fn is_pinned(&self, hostname: &str) -> Result<bool> {
        Ok(self.lock()?.is_pinned(hostname))
    }

    pub fn require_pinned(&self) -> bool {
        self.require_pinned
    }

    pub fn pins_for(&self, hostname: &str) -> Result<Vec<SpkiHash>> {
        Ok(self.lock()?.get_pins(hostname).to_vec())
    }

    /// The SPKI hash `relay` presents now, after the same webpki validation
    /// the probe does. It is neither checked against nor recorded in this
    /// store, so an operator can see a rotated key before trusting it.
    pub async fn observe(&self, relay: &str, proxy: Option<SocketAddr>) -> Result<SpkiHash> {
        self.observe_with(relay, move |relay, pins| async move {
            verify_relay_certificate(&relay, &pins, false, proxy).await
        })
        .await
    }

    async fn observe_with<F, Fut>(&self, relay: &str, verify: F) -> Result<SpkiHash>
    where
        F: FnOnce(String, CertificatePinSet) -> Fut,
        Fut: std::future::Future<Output = Verdict>,
    {
        crate::install_default_crypto_provider();
        wss_pin_host(relay)?;
        let probe = verify(relay.to_string(), CertificatePinSet::new());
        let (hash, _) = tokio::time::timeout(TOLERANT_PROBE_BUDGET, probe)
            .await
            .map_err(|_| FrostNetError::Timeout("certificate probe budget".into()))??;
        Ok(hash)
    }

    /// Trust only `hash` for `hostname` from now on, in place of every pin it
    /// had, and return the pins it replaced. For an operator who confirmed a
    /// relay's new key out of band. `hostname` must be keyed the way pins are
    /// and `hash` must be 64 lowercase hex characters.
    pub fn replace_pin(&self, hostname: &str, hash: &str) -> Result<Vec<SpkiHash>> {
        let hostname = pin_host(hostname)?;
        let hash = parse_spki_hash(hash)?;
        self.edit(|pins| {
            let old = pins.remove_pin(hostname).unwrap_or_default();
            pins.add_pin(hostname.to_string(), hash);
            Some(old)
        })
        .map(Option::unwrap_or_default)
    }

    /// Drop every pin for `hostname` and return them. The live handshake never
    /// records a pin, so the host stays unpinned until a probe
    /// ([`probe_skips`](Self::probe_skips) or a restart's startup probe) pins
    /// it on first use. Refused under strict pinning, which would refuse the
    /// host from then on; [`replace_pin`](Self::replace_pin) is the path there.
    pub fn clear_pin(&self, hostname: &str) -> Result<Vec<SpkiHash>> {
        let hostname = pin_host(hostname)?;
        if self.require_pinned {
            return Err(FrostNetError::Transport(format!(
                "strict pinning refuses to clear the pin for {hostname}; replace it instead"
            )));
        }
        self.edit(|pins| Some(pins.remove_pin(hostname).unwrap_or_default()))
            .map(Option::unwrap_or_default)
    }

    // Every change to the shared set goes through here under `writer`, so
    // the set cannot change between the snapshot and the swap: swapping in
    // the saved copy is the same as applying the change to the live set. A
    // failed save returns before the swap and changes nothing, and the next
    // writer snapshots after this swap, so its save keeps this edit. The pin
    // lock is held only to clone and to swap, never across the file IO.
    fn edit<T>(
        &self,
        change: impl FnOnce(&mut CertificatePinSet) -> Option<T>,
    ) -> Result<Option<T>> {
        let _writer = self
            .writer
            .lock()
            .map_err(|_| FrostNetError::Transport("certificate pin writer lock poisoned".into()))?;
        let mut next = self.lock()?.clone();
        let Some(out) = change(&mut next) else {
            return Ok(None);
        };
        self.save(&next)?;
        *self.lock()? = next;
        Ok(Some(out))
    }

    /// Learn or enforce a pin for every `wss://` relay, and persist any pin
    /// learned for the first time. A cleartext relay is skipped unless strict
    /// pinning is on, in which case it is refused before anything is dialed.
    /// The first relay that fails stops the probe.
    pub async fn probe(&self, relays: &[String], proxy: Option<SocketAddr>) -> Result<()> {
        self.check_relays(relays)?;
        self.check_pinned(relays)?;
        for relay in relays.iter().filter(|r| r.starts_with("wss://")) {
            let snapshot = self.lock()?.clone();
            let (hash, learned) =
                verify_relay_certificate(relay, &snapshot, self.require_pinned, proxy).await?;
            if let Some(hostname) = self.record(learned)? {
                return Err(FrostNetError::CertificatePinMismatch {
                    hostname,
                    expected: "the pin on record".into(),
                    actual: hex::encode(hash),
                });
            }
        }
        Ok(())
    }

    /// Like [`probe`](Self::probe), for a long-running service that must not
    /// stop because one relay is down. Relays are probed concurrently, each
    /// within [`TOLERANT_PROBE_BUDGET`]. A relay that cannot be reached, or
    /// whose TLS handshake is refused, is skipped, and the live pinned
    /// handshake still enforces its pin when it connects later. A relay whose
    /// certificate does not match its pin is returned so the caller can
    /// refuse it. Under strict pinning a relay with
    /// no pin is skipped without being dialed. Still fatal are a URL the probe
    /// refuses, a cleartext relay under strict pinning, a pin store that
    /// cannot be saved, and every relay failing. A cleartext relay,
    /// allowed only while strict pinning is off, is not probed and counts as
    /// usable.
    pub async fn probe_tolerant(
        &self,
        relays: &[String],
        proxy: Option<SocketAddr>,
    ) -> Result<Vec<ProbeSkip>> {
        let require_pinned = self.require_pinned;
        self.probe_tolerant_with(relays, move |relay, snapshot| async move {
            verify_relay_certificate(&relay, &snapshot, require_pinned, proxy).await
        })
        .await
    }

    /// Like [`probe_tolerant`](Self::probe_tolerant), but returns the skipped
    /// relays even when every relay was skipped, so the caller can tell relays
    /// that are only down, which a later retry may reach, from relays that
    /// were refused or whose certificate no longer matches its pin, which need
    /// an operator.
    pub async fn probe_skips(
        &self,
        relays: &[String],
        proxy: Option<SocketAddr>,
    ) -> Result<Vec<ProbeSkip>> {
        let require_pinned = self.require_pinned;
        self.probe_each(relays, &move |relay, snapshot| async move {
            verify_relay_certificate(&relay, &snapshot, require_pinned, proxy).await
        })
        .await
    }

    /// Probe relays [`probe_skips`](Self::probe_skips) skipped as unreachable
    /// or refused until each one passes, so a relay that was down at startup
    /// gets its first-use pin from a verified probe once it is back. A
    /// refused relay is probed again too, since a renewed certificate fixes
    /// an expired one. The live handshake shares this pin set, so it enforces
    /// the pin from then on. A relay whose certificate does not match its pin
    /// is dropped. Returns once no relay is left, or with the error that makes
    /// another round pointless.
    pub async fn pin_when_reachable(
        &self,
        relays: Vec<String>,
        proxy: Option<SocketAddr>,
        interval: std::time::Duration,
    ) -> Result<()> {
        let require_pinned = self.require_pinned;
        self.pin_when_reachable_with(relays, interval, move |relay, snapshot| async move {
            verify_relay_certificate(&relay, &snapshot, require_pinned, proxy).await
        })
        .await
    }

    async fn pin_when_reachable_with<F, Fut>(
        &self,
        mut relays: Vec<String>,
        interval: std::time::Duration,
        verify: F,
    ) -> Result<()>
    where
        F: Fn(String, CertificatePinSet) -> Fut,
        Fut: std::future::Future<Output = Verdict> + Send + 'static,
    {
        while !relays.is_empty() {
            tokio::time::sleep(interval).await;
            relays = self
                .probe_each(&relays, &verify)
                .await?
                .into_iter()
                .filter_map(|skip| match skip {
                    ProbeSkip::Unreachable { relay, .. } | ProbeSkip::Refused { relay, .. } => {
                        Some(relay)
                    }
                    ProbeSkip::PinMismatch { .. } | ProbeSkip::Unpinned { .. } => None,
                })
                .collect();
        }
        Ok(())
    }

    async fn probe_tolerant_with<F, Fut>(
        &self,
        relays: &[String],
        verify: F,
    ) -> Result<Vec<ProbeSkip>>
    where
        F: Fn(String, CertificatePinSet) -> Fut,
        Fut: std::future::Future<Output = Verdict> + Send + 'static,
    {
        let skipped = self.probe_each(relays, &verify).await?;
        if !relays.is_empty() && skipped.len() == relays.len() {
            let reasons: Vec<String> = skipped.iter().map(ProbeSkip::to_string).collect();
            return Err(FrostNetError::Transport(format!(
                "no relay passed the certificate probe ({})",
                reasons.join("; ")
            )));
        }
        Ok(skipped)
    }

    async fn probe_each<F, Fut>(&self, relays: &[String], verify: &F) -> Result<Vec<ProbeSkip>>
    where
        F: Fn(String, CertificatePinSet) -> Fut,
        Fut: std::future::Future<Output = Verdict> + Send + 'static,
    {
        self.check_relays(relays)?;
        let snapshot = self.lock()?.clone();
        let mut probes = tokio::task::JoinSet::new();
        let mut verdicts = Vec::new();
        for (i, relay) in relays.iter().enumerate() {
            if relay.starts_with("wss://") {
                if let Some(hostname) = self.unpinned_host(&snapshot, relay)? {
                    verdicts.push((i, Err(FrostNetError::CertificatePinMissing { hostname })));
                    continue;
                }
                let probe = verify(relay.clone(), snapshot.clone());
                probes.spawn(async move {
                    let verdict = tokio::time::timeout(TOLERANT_PROBE_BUDGET, probe)
                        .await
                        .unwrap_or_else(|_| {
                            Err(FrostNetError::Timeout("certificate probe budget".into()))
                        });
                    (i, verdict)
                });
            }
        }
        while let Some(joined) = probes.join_next().await {
            verdicts.push(
                joined.map_err(|e| {
                    FrostNetError::Transport(format!("certificate probe task: {e}"))
                })?,
            );
        }
        verdicts.sort_by_key(|(i, _)| *i);
        let mut skipped = Vec::new();
        for (i, verdict) in verdicts {
            let relay = &relays[i];
            let verdict = match verdict {
                Ok((hash, learned)) => match self.record(learned)? {
                    Some(hostname) => Err(FrostNetError::CertificatePinMismatch {
                        hostname,
                        expected: "the key another probe of this host pinned".into(),
                        actual: hex::encode(hash),
                    }),
                    None => Ok(()),
                },
                Err(e) => Err(e),
            };
            match verdict {
                Ok(()) => {}
                Err(FrostNetError::CertificatePinMismatch { hostname, .. }) => {
                    tracing::error!(relay = %relay, hostname = %hostname, "relay certificate does not match its pin, refusing the relay");
                    skipped.push(ProbeSkip::PinMismatch {
                        relay: relay.clone(),
                        hostname,
                    });
                }
                Err(FrostNetError::CertificatePinMissing { hostname }) => {
                    tracing::error!(relay = %relay, hostname = %hostname, "strict pinning and the relay has no pin, skipping it");
                    skipped.push(ProbeSkip::Unpinned {
                        relay: relay.clone(),
                        hostname,
                    });
                }
                Err(e @ (FrostNetError::RelayUnreachable(_) | FrostNetError::Timeout(_))) => {
                    tracing::warn!(relay = %relay, error = %e, "relay unreachable for the certificate probe, skipping it");
                    skipped.push(ProbeSkip::Unreachable {
                        relay: relay.clone(),
                        error: e.to_string(),
                    });
                }
                Err(e @ FrostNetError::Transport(_)) => {
                    tracing::error!(relay = %relay, error = %e, "relay refused by the certificate probe, skipping it");
                    skipped.push(ProbeSkip::Refused {
                        relay: relay.clone(),
                        error: e.to_string(),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(skipped)
    }

    // Every relay the probe dials is checked before any is: it connects and
    // saves a pin, so a URL whose userinfo hides another host would reach
    // that host first. Internal hosts stay allowed for an operator's own
    // relay, and a direct dial still refuses an internal address.
    fn check_relays(&self, relays: &[String]) -> Result<()> {
        crate::install_default_crypto_provider();
        for relay in relays {
            if relay.starts_with("wss://") {
                wss_pin_host(relay)?;
            } else if self.require_pinned {
                return Err(FrostNetError::Transport(format!(
                    "strict pinning refuses non-wss relay {relay}"
                )));
            }
        }
        Ok(())
    }

    // Checked before dialing so strict pinning refuses an unpinned relay
    // even when it cannot be reached.
    fn check_pinned(&self, relays: &[String]) -> Result<()> {
        let pins = self.lock()?;
        for relay in relays {
            if let Some(hostname) = self.unpinned_host(&pins, relay)? {
                return Err(FrostNetError::CertificatePinMissing { hostname });
            }
        }
        Ok(())
    }

    /// The pin host of `relay` when strict pinning is on and `pins` has no
    /// pin for it. Only for a relay `check_relays` accepted.
    fn unpinned_host(&self, pins: &CertificatePinSet, relay: &str) -> Result<Option<String>> {
        if !self.require_pinned {
            return Ok(None);
        }
        let host = wss_pin_host(relay)?;
        Ok((!pins.is_pinned(&host)).then_some(host))
    }

    /// Save a first-use pin. Returns the hostname when another probe of the
    /// same host already pinned a different key, which the caller treats as a
    /// mismatch: the probes compare against one snapshot taken before either
    /// pinned it.
    fn record(&self, learned: Option<(String, SpkiHash)>) -> Result<Option<String>> {
        let Some((hostname, hash)) = learned else {
            return Ok(None);
        };
        let mut mismatch = false;
        let recorded = self.edit(|pins| {
            if pins.is_pinned(&hostname) {
                mismatch = !pins.get_pins(&hostname).contains(&hash);
                return None;
            }
            pins.add_pin(hostname.clone(), hash);
            Some(())
        })?;
        if recorded.is_some() {
            tracing::info!(hostname = %hostname, "recorded relay certificate pin");
        }
        Ok(mismatch.then_some(hostname))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, CertificatePinSet>> {
        self.pins
            .lock()
            .map_err(|_| FrostNetError::Transport("certificate pin lock poisoned".into()))
    }

    fn save(&self, pins: &CertificatePinSet) -> Result<()> {
        if let Some(reasons) = corruption(&self.path)? {
            return Err(FrostNetError::Transport(format!(
                "refusing to overwrite corrupt certificate pin store ({})",
                reasons.join("; ")
            )));
        }
        let json = serde_json::to_string_pretty(&pins.to_hex_map())
            .map_err(|e| FrostNetError::Transport(format!("serialize certificate pins: {e}")))?;
        write_private(&self.path, json.as_bytes())
    }
}

/// The host `relay`'s pin is keyed by, for a `wss://` relay that passes the
/// URL check the probe applies before dialing, or `None` for any other relay.
pub fn pin_host_of(relay: &str) -> Option<String> {
    wss_pin_host(relay).ok()
}

fn wss_pin_host(relay: &str) -> Result<String> {
    if !relay.starts_with("wss://") {
        return Err(FrostNetError::Transport(format!(
            "{relay} is not a wss relay, so it has no certificate to check"
        )));
    }
    keep_core::relay::validate_relay_url_allow_internal(relay)
        .map_err(|e| FrostNetError::Transport(format!("Rejected relay URL {relay}: {e}")))?;
    normalize_pin_hostname(relay)
        .ok_or_else(|| FrostNetError::Transport(format!("Rejected relay URL {relay}: no host")))
}

fn pin_host(hostname: &str) -> Result<&str> {
    if hostname.len() > MAX_PIN_HOST_LEN {
        return Err(FrostNetError::Transport(format!(
            "a host name longer than {MAX_PIN_HOST_LEN} bytes is not a host name as pins are keyed"
        )));
    }
    match normalize_pin_hostname(hostname) {
        Some(key) if key == hostname => Ok(hostname),
        _ => Err(FrostNetError::Transport(format!(
            "{hostname:?} is not a host name as pins are keyed"
        ))),
    }
}

/// Parse an SPKI pin as pins are written: 64 lowercase hex characters.
pub fn parse_spki_hash(hash: &str) -> Result<SpkiHash> {
    let mut out = [0u8; 32];
    if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(FrostNetError::Transport(
            "an SPKI pin is 64 lowercase hex characters".into(),
        ));
    }
    hex::decode_to_slice(hash, &mut out)
        .map_err(|e| FrostNetError::Transport(format!("SPKI pin: {e}")))?;
    Ok(out)
}

/// `KEEP_STRICT_CERT_PINNING=1` or `true` turns strict pinning on for a
/// process that has no settings screen.
pub fn env_requests_strict_pinning() -> bool {
    value_requests_strict(std::env::var("KEEP_STRICT_CERT_PINNING").ok().as_deref())
}

fn value_requests_strict(value: Option<&str>) -> bool {
    matches!(value, Some("1") | Some("true") | Some("TRUE"))
}

fn corruption(path: &Path) -> Result<Option<Vec<String>>> {
    match std::fs::read(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FrostNetError::Transport(format!(
            "certificate pin store {}: {e}",
            path.display()
        ))),
        Ok(bytes) => match CertificatePinSet::from_json_bytes(&bytes) {
            Ok((_, malformed)) if malformed.is_empty() => Ok(None),
            Ok((_, malformed)) => Ok(Some(malformed)),
            Err(e) => Ok(Some(vec![format!("parse error: {e}")])),
        },
    }
}

// Writes a temp file in the same directory, created exclusively (so a file or
// symlink planted at its name is never followed or reused) and private from
// the start, then renames it over `path` and syncs the directory so the
// rename itself survives a crash.
pub(crate) fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    replace_private(path, data)?;
    // The rename already replaced the file, so this save has happened:
    // failing it now would leave the live set behind the file, and the next
    // save would silently undo this change. Only durability across a crash is
    // at stake, so warn and report success.
    if let Err(e) = keep_core::fsync_dir(path) {
        tracing::warn!(path = %path.display(), error = %e, "could not sync the directory after saving");
    }
    Ok(())
}

/// [`write_private`] for a caller that must not go on unless the new file
/// survives a crash: a directory that cannot be synced is an error.
pub(crate) fn write_private_durable(path: &Path, data: &[u8]) -> Result<()> {
    replace_private(path, data)?;
    keep_core::fsync_dir(path).map_err(|e| {
        FrostNetError::Transport(format!("sync the directory of {}: {e}", path.display()))
    })
}

fn replace_private(path: &Path, data: &[u8]) -> Result<()> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(
        ".{name}.{}.{nonce}.{:x}.tmp",
        std::process::id(),
        ::rand::random::<u64>()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| FrostNetError::Transport(format!("write {}: {e}", tmp.display())))?;
    let written = file
        .write_all(data)
        .map_err(|e| FrostNetError::Transport(format!("write {}: {e}", tmp.display())))
        .and_then(|()| {
            file.sync_all()
                .map_err(|e| FrostNetError::Transport(format!("sync {}: {e}", tmp.display())))
        })
        .and_then(|()| {
            std::fs::rename(&tmp, path)
                .map_err(|e| FrostNetError::Transport(format!("replace {}: {e}", path.display())))
        });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn a_missing_store_opens_empty() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        assert!(!store.is_pinned("relay.example.com").unwrap());
        assert!(!store.pinning().require_pinned());
    }

    #[test]
    fn a_recorded_pin_survives_reopen_and_strict_mode_is_on_the_handle() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        store
            .edit(|pins| {
                pins.add_pin("relay.example.com".into(), [9u8; 32]);
                Some(())
            })
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(FILE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let again = RelayPinStore::open(dir.path(), true).unwrap();
        assert!(again.is_pinned("relay.example.com").unwrap());
        assert!(again.pinning().require_pinned());
    }

    #[test]
    fn a_corrupt_store_refuses_to_open() {
        let dir = dir();
        std::fs::write(dir.path().join(FILE_NAME), b"not json").unwrap();
        assert!(RelayPinStore::open(dir.path(), false).is_err());
    }

    #[test]
    fn a_malformed_pin_refuses_to_open() {
        let dir = dir();
        std::fs::write(dir.path().join(FILE_NAME), br#"{"relay.example.com":"zz"}"#).unwrap();
        let Err(err) = RelayPinStore::open(dir.path(), false) else {
            panic!("corrupt pin store opened");
        };
        assert!(err.to_string().contains("corrupt"), "{err}");
    }

    #[tokio::test]
    async fn a_relay_with_userinfo_is_refused_before_it_is_dialed_or_pinned() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let relays = vec![
            "wss://relay.example.com".to_string(),
            "wss://relay.damus.io@evil.example".to_string(),
        ];
        let err = store
            .probe(&relays, Some(listener.local_addr().unwrap()))
            .await
            .expect_err("a relay URL with userinfo must be refused");
        assert!(err.to_string().contains("Rejected relay URL"), "{err}");
        assert_eq!(
            listener.accept().map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::WouldBlock),
            "the probe must not reach the proxy for the host the userinfo hides"
        );
        assert!(!store.is_pinned("evil.example").unwrap());
    }

    #[tokio::test]
    async fn strict_pinning_refuses_a_cleartext_relay_before_dialing() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), true).unwrap();
        let err = store
            .probe(&["ws://127.0.0.1:1".into()], None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("non-wss"), "{err}");
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[tokio::test]
    async fn strict_pinning_refuses_a_cleartext_relay_before_dialing_an_earlier_one() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), true).unwrap();
        let relays = vec![
            "wss://relay.example.com?token=abc".to_string(),
            "ws://relay.example.com".to_string(),
        ];
        let err = store
            .probe(&relays, Some(listener.local_addr().unwrap()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("non-wss"), "{err}");
        assert_eq!(
            listener.accept().map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::WouldBlock)
        );
    }

    // Stands in for the TLS probe: a CA-valid relay cannot be served locally.
    // `good` learns a pin on first use, `bad` presents a key that does not
    // match its pin, `expired` fails the TLS handshake, and anything else
    // cannot be reached.
    fn fake(relay: String, pins: CertificatePinSet) -> std::future::Ready<Verdict> {
        let host = url::Url::parse(&relay)
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();
        std::future::ready(match host.as_str() {
            "good.example.com" => {
                let learned = (!pins.is_pinned(&host)).then(|| (host.clone(), [1u8; 32]));
                Ok(([1u8; 32], learned))
            }
            "bad.example.com" => Err(FrostNetError::CertificatePinMismatch {
                hostname: host,
                expected: "aa".into(),
                actual: "bb".into(),
            }),
            "slow.example.com" => Err(FrostNetError::Timeout(format!("TLS handshake with {host}"))),
            "expired.example.com" => Err(FrostNetError::Transport(format!(
                "TLS handshake with {host}: invalid peer certificate: Expired"
            ))),
            _ => Err(FrostNetError::RelayUnreachable(format!(
                "TCP connect to {host}:443: Connection refused"
            ))),
        })
    }

    fn saved(dir: &Path) -> std::collections::HashMap<String, Vec<String>> {
        serde_json::from_slice(&std::fs::read(dir.join(FILE_NAME)).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn an_unreachable_relay_is_skipped_and_the_reachable_one_is_pinned() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let relays = vec![
            "wss://down.example.com".to_string(),
            "wss://slow.example.com".to_string(),
            "wss://good.example.com".to_string(),
        ];
        let skipped = store.probe_tolerant_with(&relays, fake).await.unwrap();
        assert_eq!(skipped.len(), 2);
        assert!(skipped
            .iter()
            .all(|s| matches!(s, ProbeSkip::Unreachable { .. })));
        assert!(store.is_pinned("good.example.com").unwrap());
        assert!(!store.is_pinned("down.example.com").unwrap());
        assert!(!store.is_pinned("slow.example.com").unwrap());
        let saved = saved(dir.path());
        assert_eq!(saved.len(), 1);
        assert!(saved.contains_key("good.example.com"));
    }

    #[tokio::test]
    async fn a_refused_handshake_is_not_transient_and_a_failed_connect_is() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let relays = vec![
            "wss://expired.example.com".to_string(),
            "wss://down.example.com".to_string(),
            "wss://slow.example.com".to_string(),
        ];
        let skipped = store.probe_each(&relays, &fake).await.unwrap();
        assert!(
            matches!(&skipped[..], [
                ProbeSkip::Refused { relay: a, error },
                ProbeSkip::Unreachable { relay: b, .. },
                ProbeSkip::Unreachable { relay: c, .. },
            ] if a == "wss://expired.example.com"
                && error.contains("TLS handshake")
                && b == "wss://down.example.com"
                && c == "wss://slow.example.com"),
            "{skipped:?}"
        );
        assert!(!skipped[0].is_transient());
        assert!(skipped[1].is_transient() && skipped[2].is_transient());
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[tokio::test]
    async fn a_refused_relay_is_probed_again_until_it_passes() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        store
            .pin_when_reachable_with(
                vec!["wss://renewed.example.com".into()],
                std::time::Duration::from_millis(1),
                move |_relay: String, _pins: CertificatePinSet| {
                    let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::future::ready(if n == 0 {
                        Err(FrostNetError::Transport(
                            "TLS handshake with renewed.example.com: expired".into(),
                        ))
                    } else {
                        Ok(([6u8; 32], Some(("renewed.example.com".into(), [6u8; 32]))))
                    })
                },
            )
            .await
            .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(store.is_pinned("renewed.example.com").unwrap());
    }

    #[tokio::test]
    async fn a_mismatched_relay_is_reported_and_its_pin_left_alone() {
        let dir = dir();
        let original = br#"{"bad.example.com":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}"#;
        std::fs::write(dir.path().join(FILE_NAME), original).unwrap();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let before = store.lock().unwrap().get_pins("bad.example.com").to_vec();
        let relays = vec![
            "wss://bad.example.com".to_string(),
            "wss://good.example.com".to_string(),
        ];
        let skipped = store.probe_tolerant_with(&relays, fake).await.unwrap();
        assert_eq!(
            skipped,
            vec![ProbeSkip::PinMismatch {
                relay: "wss://bad.example.com".into(),
                hostname: "bad.example.com".into(),
            }]
        );
        assert_eq!(
            store.lock().unwrap().get_pins("bad.example.com").to_vec(),
            before
        );
        let saved = saved(dir.path());
        assert_eq!(
            saved["bad.example.com"],
            vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()]
        );
        assert!(saved.contains_key("good.example.com"));
    }

    #[tokio::test]
    async fn every_relay_failing_still_refuses() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let relays = vec![
            "wss://down.example.com".to_string(),
            "wss://bad.example.com".to_string(),
        ];
        let err = store.probe_tolerant_with(&relays, fake).await.unwrap_err();
        assert!(err.to_string().contains("no relay passed"), "{err}");
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[tokio::test]
    async fn every_relay_unreachable_on_the_real_probe_still_refuses() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let err = store
            .probe_tolerant(&["wss://relay.keep-probe-test.invalid".into()], None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no relay passed"), "{err}");
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[tokio::test]
    async fn probe_skips_reports_every_relay_when_none_is_reachable() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let skipped = store
            .probe_skips(&["wss://relay.keep-probe-test.invalid".into()], None)
            .await
            .unwrap();
        assert!(
            matches!(&skipped[..], [ProbeSkip::Unreachable { relay, .. }] if relay == "wss://relay.keep-probe-test.invalid"),
            "{skipped:?}"
        );
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[tokio::test]
    async fn the_real_probe_skips_a_relay_it_cannot_reach() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = listener.local_addr().unwrap();
        drop(listener);
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let relays = vec![
            "wss://down.example.com".to_string(),
            "ws://cleartext.example.com".to_string(),
        ];
        let skipped = store.probe_tolerant(&relays, Some(proxy)).await.unwrap();
        assert!(
            matches!(&skipped[..], [ProbeSkip::Unreachable { relay, .. }] if relay == "wss://down.example.com"),
            "{skipped:?}"
        );
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[tokio::test]
    async fn strict_pinning_refuses_a_set_with_no_pinned_relay() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), true).unwrap();
        let relays = vec![
            "wss://good.example.com".to_string(),
            "wss://strict.example.com".to_string(),
        ];
        let skipped = store.probe_each(&relays, &fake).await.unwrap();
        assert!(
            skipped
                .iter()
                .all(|s| matches!(s, ProbeSkip::Unpinned { .. }) && !s.is_transient()),
            "{skipped:?}"
        );
        assert_eq!(skipped.len(), 2);
        let err = store.probe_tolerant_with(&relays, fake).await.unwrap_err();
        assert!(err.to_string().contains("no relay passed"), "{err}");
        assert!(err.to_string().contains("has no pin"), "{err}");
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[tokio::test]
    async fn the_strict_probe_still_refuses_an_unpinned_relay() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com"], true);
        let err = store
            .probe(
                &[
                    "wss://good.example.com".to_string(),
                    "wss://relay.keep-probe-test.invalid".to_string(),
                ],
                None,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, FrostNetError::CertificatePinMissing { hostname } if hostname == "relay.keep-probe-test.invalid"),
            "{err}"
        );
    }

    fn pinned_store(dir: &Path, hosts: &[&str], strict: bool) -> RelayPinStore {
        let map: std::collections::BTreeMap<&str, Vec<String>> = hosts
            .iter()
            .map(|h| (*h, vec![hex::encode([1u8; 32])]))
            .collect();
        std::fs::write(dir.join(FILE_NAME), serde_json::to_vec(&map).unwrap()).unwrap();
        RelayPinStore::open(dir, strict).unwrap()
    }

    #[tokio::test]
    async fn strict_pinning_skips_an_unpinned_relay_without_dialing_it() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com"], true);
        let dialed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = dialed.clone();
        let skipped = store
            .probe_tolerant_with(
                &[
                    "wss://down.example.com".to_string(),
                    "wss://good.example.com".to_string(),
                ],
                move |relay: String, pins: CertificatePinSet| {
                    seen.lock().unwrap().push(relay.clone());
                    fake(relay, pins)
                },
            )
            .await
            .unwrap();
        assert_eq!(
            skipped,
            vec![ProbeSkip::Unpinned {
                relay: "wss://down.example.com".into(),
                hostname: "down.example.com".into(),
            }]
        );
        assert!(!skipped[0].is_transient());
        assert_eq!(
            *dialed.lock().unwrap(),
            vec!["wss://good.example.com".to_string()]
        );
        assert!(!store.is_pinned("down.example.com").unwrap());
    }

    #[tokio::test]
    async fn strict_pinning_skips_a_pinned_relay_presenting_another_key() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com", "bad.example.com"], true);
        let skipped = store
            .probe_tolerant_with(
                &[
                    "wss://bad.example.com".to_string(),
                    "wss://good.example.com".to_string(),
                ],
                fake,
            )
            .await
            .unwrap();
        assert_eq!(
            skipped,
            vec![ProbeSkip::PinMismatch {
                relay: "wss://bad.example.com".into(),
                hostname: "bad.example.com".into(),
            }]
        );
    }

    #[tokio::test]
    async fn the_retry_drops_an_unpinned_relay() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com"], true);
        let dialed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = dialed.clone();
        store
            .pin_when_reachable_with(
                vec!["wss://down.example.com".into()],
                std::time::Duration::from_millis(1),
                move |relay: String, pins: CertificatePinSet| {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    fake(relay, pins)
                },
            )
            .await
            .unwrap();
        assert_eq!(dialed.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn strict_pinning_skips_an_unreachable_pinned_relay() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com", "down.example.com"], true);
        let skipped = store
            .probe_tolerant_with(
                &[
                    "wss://good.example.com".to_string(),
                    "wss://down.example.com".to_string(),
                ],
                fake,
            )
            .await
            .unwrap();
        assert!(
            matches!(&skipped[..], [ProbeSkip::Unreachable { relay, .. }] if relay == "wss://down.example.com"),
            "{skipped:?}"
        );
    }

    #[tokio::test]
    async fn the_tolerant_probe_refuses_what_the_strict_one_refuses_before_dialing() {
        let dir = dir();
        let strict = RelayPinStore::open(dir.path(), true).unwrap();
        let err = strict
            .probe_tolerant_with(&["ws://relay.example.com".into()], fake)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("non-wss"), "{err}");
        let lax = RelayPinStore::open(dir.path(), false).unwrap();
        let err = lax
            .probe_tolerant_with(
                &[
                    "wss://good.example.com".into(),
                    "wss://relay.damus.io@evil.example".into(),
                ],
                fake,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Rejected relay URL"), "{err}");
        assert!(!lax.is_pinned("good.example.com").unwrap());
    }

    #[tokio::test]
    async fn a_corrupt_pin_file_found_while_saving_still_refuses() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        std::fs::write(dir.path().join(FILE_NAME), b"not json").unwrap();
        let err = store
            .probe_tolerant_with(&["wss://good.example.com".into()], fake)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("corrupt"), "{err}");
        assert_eq!(
            std::fs::read(dir.path().join(FILE_NAME)).unwrap(),
            b"not json"
        );
    }

    // `late.example.com` is down for the first `down_for` probes, then
    // answers like `good`.
    fn comes_back(
        down_for: usize,
    ) -> (
        Arc<std::sync::atomic::AtomicUsize>,
        impl Fn(String, CertificatePinSet) -> std::future::Ready<Verdict>,
    ) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        (calls, move |relay: String, pins: CertificatePinSet| {
            if relay == "wss://late.example.com" {
                let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < down_for {
                    return std::future::ready(Err(FrostNetError::Timeout("down".into())));
                }
                let learned = (!pins.is_pinned("late.example.com"))
                    .then(|| ("late.example.com".to_string(), [3u8; 32]));
                return std::future::ready(Ok(([3u8; 32], learned)));
            }
            fake(relay, pins)
        })
    }

    #[tokio::test]
    async fn a_relay_down_at_startup_is_pinned_once_it_answers() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let (calls, verify) = comes_back(2);
        let relays = vec![
            "wss://late.example.com".to_string(),
            "wss://good.example.com".to_string(),
        ];
        let skipped = store.probe_tolerant_with(&relays, &verify).await.unwrap();
        assert!(
            matches!(&skipped[..], [ProbeSkip::Unreachable { relay, .. }] if relay == "wss://late.example.com")
        );
        assert!(!store.is_pinned("late.example.com").unwrap());

        store
            .pin_when_reachable_with(
                vec!["wss://late.example.com".into()],
                std::time::Duration::from_millis(1),
                &verify,
            )
            .await
            .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(store.is_pinned("late.example.com").unwrap());
        assert!(saved(dir.path()).contains_key("late.example.com"));
    }

    #[tokio::test]
    async fn two_urls_for_one_host_with_different_keys_pin_the_first_and_refuse_the_second() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let relays = vec![
            "wss://split.example.com:443".to_string(),
            "wss://split.example.com:444".to_string(),
            "wss://good.example.com".to_string(),
        ];
        let skipped = store
            .probe_tolerant_with(&relays, |relay: String, pins: CertificatePinSet| {
                let key = if relay.ends_with(":444") {
                    [5u8; 32]
                } else {
                    [4u8; 32]
                };
                let verdict = if relay.contains("split") {
                    let learned = (!pins.is_pinned("split.example.com"))
                        .then(|| ("split.example.com".to_string(), key));
                    Ok((key, learned))
                } else {
                    return fake(relay, pins);
                };
                std::future::ready(verdict)
            })
            .await
            .unwrap();
        assert_eq!(
            skipped,
            vec![ProbeSkip::PinMismatch {
                relay: "wss://split.example.com:444".into(),
                hostname: "split.example.com".into(),
            }]
        );
        assert_eq!(
            store.lock().unwrap().get_pins("split.example.com").to_vec(),
            vec![[4u8; 32]]
        );
    }

    #[tokio::test]
    async fn the_retry_stops_on_a_mismatch_without_touching_the_pin() {
        let dir = dir();
        let original = br#"{"bad.example.com":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}"#;
        std::fs::write(dir.path().join(FILE_NAME), original).unwrap();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        store
            .pin_when_reachable_with(
                vec!["wss://bad.example.com".into()],
                std::time::Duration::from_millis(1),
                fake,
            )
            .await
            .unwrap();
        assert_eq!(std::fs::read(dir.path().join(FILE_NAME)).unwrap(), original);
    }

    #[tokio::test]
    async fn the_retry_gives_up_on_a_pin_store_it_cannot_save() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        std::fs::write(dir.path().join(FILE_NAME), b"not json").unwrap();
        let err = store
            .pin_when_reachable_with(
                vec!["wss://good.example.com".into()],
                std::time::Duration::from_millis(1),
                fake,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("corrupt"), "{err}");
        assert_eq!(
            std::fs::read(dir.path().join(FILE_NAME)).unwrap(),
            b"not json"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_that_never_answers_is_skipped_within_the_budget() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let started = tokio::time::Instant::now();
        let skipped = store
            .probe_tolerant_with(
                &[
                    "wss://good.example.com".to_string(),
                    "wss://stuck.example.com".to_string(),
                    "wss://stuck2.example.com".to_string(),
                ],
                |relay: String, pins: CertificatePinSet| async move {
                    if relay.contains("stuck") {
                        std::future::pending::<()>().await;
                    }
                    fake(relay, pins).await
                },
            )
            .await
            .unwrap();
        assert_eq!(skipped.len(), 2);
        assert!(
            started.elapsed() < TOLERANT_PROBE_BUDGET * 2,
            "stuck relays are probed concurrently"
        );
        assert!(store.is_pinned("good.example.com").unwrap());
    }

    const NEW: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    #[test]
    fn a_replaced_pin_is_saved_and_enforced_live() {
        let dir = dir();
        let store = pinned_store(
            dir.path(),
            &["good.example.com", "other.example.com"],
            false,
        );
        let live = store.pinning();
        let old = store.replace_pin("good.example.com", NEW).unwrap();
        assert_eq!(old, vec![[1u8; 32]]);
        assert_eq!(
            live.pins().lock().unwrap().get_pins("good.example.com"),
            &[[2u8; 32]]
        );
        let saved = saved(dir.path());
        assert_eq!(saved["good.example.com"], vec![NEW.to_string()]);
        assert_eq!(saved["other.example.com"], vec![hex::encode([1u8; 32])]);
        let again = RelayPinStore::open(dir.path(), false).unwrap();
        assert_eq!(again.pins_for("good.example.com").unwrap(), vec![[2u8; 32]]);
    }

    #[test]
    fn a_cleared_pin_is_saved_and_gone_live() {
        let dir = dir();
        let store = pinned_store(
            dir.path(),
            &["good.example.com", "other.example.com"],
            false,
        );
        let live = store.pinning();
        assert_eq!(
            store.clear_pin("good.example.com").unwrap(),
            vec![[1u8; 32]]
        );
        assert!(!live.pins().lock().unwrap().is_pinned("good.example.com"));
        let saved = saved(dir.path());
        assert!(!saved.contains_key("good.example.com"));
        assert!(saved.contains_key("other.example.com"));
    }

    #[test]
    fn strict_pinning_refuses_to_clear_a_pin() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com"], true);
        assert!(store.clear_pin("good.example.com").is_err());
        assert!(store.is_pinned("good.example.com").unwrap());
        store.replace_pin("good.example.com", NEW).unwrap();
        assert_eq!(store.pins_for("good.example.com").unwrap(), vec![[2u8; 32]]);
    }

    #[tokio::test]
    async fn a_later_probe_save_keeps_a_reset() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["bad.example.com", "gone.example.com"], false);
        store.replace_pin("bad.example.com", NEW).unwrap();
        store.clear_pin("gone.example.com").unwrap();
        store
            .pin_when_reachable_with(
                vec!["wss://good.example.com".into()],
                std::time::Duration::from_millis(1),
                fake,
            )
            .await
            .unwrap();
        let saved = saved(dir.path());
        assert_eq!(saved["bad.example.com"], vec![NEW.to_string()]);
        assert!(!saved.contains_key("gone.example.com"));
        assert!(saved.contains_key("good.example.com"));
    }

    #[test]
    fn a_bad_host_or_hash_is_refused_and_nothing_is_written() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        for host in [
            "",
            "Relay.Example.com",
            "relay.example.com.",
            "relay.example.com:443",
            "wss://relay.example.com",
            "relay.example.com/path",
            "user@relay.example.com",
        ] {
            assert!(store.replace_pin(host, NEW).is_err(), "{host:?}");
            assert!(store.clear_pin(host).is_err(), "{host:?}");
        }
        for hash in [
            "",
            "02",
            &"AB".repeat(32),
            &format!("{NEW}00"),
            &format!("{}zz", &NEW[..62]),
            &format!(" {}", &NEW[1..]),
        ] {
            assert!(
                store.replace_pin("relay.example.com", hash).is_err(),
                "{hash:?}"
            );
        }
        assert!(!dir.path().join(FILE_NAME).exists());
        assert!(store.pinning().pins().lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_save_leaves_the_live_pins_alone() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com"], false);
        std::fs::write(dir.path().join(FILE_NAME), b"not json").unwrap();
        assert!(store.replace_pin("good.example.com", NEW).is_err());
        assert!(store.clear_pin("good.example.com").is_err());
        assert_eq!(store.pins_for("good.example.com").unwrap(), vec![[1u8; 32]]);
    }

    #[tokio::test]
    async fn observing_a_relay_records_nothing() {
        let dir = dir();
        let store = pinned_store(dir.path(), &["good.example.com"], true);
        let before = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        let hash = store
            .observe_with(
                "wss://new.example.com",
                |relay: String, pins: CertificatePinSet| {
                    assert!(pins.is_empty(), "observing compares against no pin");
                    let host = normalize_pin_hostname(&relay).unwrap();
                    std::future::ready(Ok(([7u8; 32], Some((host, [7u8; 32])))))
                },
            )
            .await
            .unwrap();
        assert_eq!(hash, [7u8; 32]);
        assert!(!store.is_pinned("new.example.com").unwrap());
        assert_eq!(std::fs::read(dir.path().join(FILE_NAME)).unwrap(), before);

        let err = store
            .observe_with("wss://down.example.com", fake)
            .await
            .unwrap_err();
        assert!(matches!(err, FrostNetError::RelayUnreachable(_)), "{err}");
        for relay in [
            "ws://relay.example.com",
            "wss://relay.damus.io@evil.example",
        ] {
            assert!(
                store
                    .observe_with(
                        relay,
                        |_: String, _: CertificatePinSet| -> std::future::Ready<Verdict> {
                            panic!("{relay} must be refused before it is dialed")
                        }
                    )
                    .await
                    .is_err(),
                "{relay}"
            );
        }
    }

    #[test]
    fn concurrent_edits_and_records_leave_the_file_equal_to_the_live_set() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let hosts = ["a.example.com", "b.example.com", "c.example.com"];
        std::thread::scope(|s| {
            for _ in 0..4 {
                let store = &store;
                s.spawn(move || {
                    let mut x = ::rand::random::<u64>() | 1;
                    for _ in 0..60 {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        let host = hosts[(x % 3) as usize];
                        let key = [((x >> 8) % 4) as u8 + 1; 32];
                        match (x >> 16) % 3 {
                            0 => {
                                store.replace_pin(host, &hex::encode(key)).unwrap();
                            }
                            1 => {
                                store.clear_pin(host).unwrap();
                            }
                            _ => {
                                store.record(Some((host.to_string(), key))).unwrap();
                            }
                        }
                    }
                });
            }
        });
        let live = store.pinning().pins().lock().unwrap().to_hex_map();
        let on_disk: std::collections::BTreeMap<_, _> = saved(dir.path()).into_iter().collect();
        assert_eq!(on_disk, live);
        assert!(live.values().all(|pins| pins.len() <= 1), "{live:?}");
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert!(
            names.iter().all(|n| n == FILE_NAME),
            "no temp file is left behind: {names:?}"
        );
    }

    #[test]
    fn a_save_never_reuses_a_file_planted_at_a_temp_name() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let planted = dir.path().join(format!(".{FILE_NAME}.tmp"));
        std::fs::write(&planted, b"planted").unwrap();
        store.replace_pin("good.example.com", NEW).unwrap();
        assert_eq!(std::fs::read(&planted).unwrap(), b"planted");
        assert_eq!(saved(dir.path())["good.example.com"], vec![NEW.to_string()]);
    }

    #[test]
    fn an_overlong_host_is_refused() {
        let dir = dir();
        let store = RelayPinStore::open(dir.path(), false).unwrap();
        let host = format!("{}.example.com", "a".repeat(2 << 20));
        let err = store.replace_pin(&host, NEW).unwrap_err().to_string();
        assert!(
            err.len() < 200,
            "the host is not echoed back: {}",
            err.len()
        );
        assert!(store.clear_pin(&host).is_err());
        assert!(!dir.path().join(FILE_NAME).exists());
    }

    #[test]
    fn env_strict_accepts_only_one_and_true() {
        assert!(value_requests_strict(Some("1")));
        assert!(value_requests_strict(Some("true")));
        assert!(value_requests_strict(Some("TRUE")));
        assert!(!value_requests_strict(Some("yes")));
        assert!(!value_requests_strict(Some("")));
        assert!(!value_requests_strict(None));
    }
}
