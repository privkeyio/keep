use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use nostr_sdk::prelude::ToBech32;
use tokio::sync::{broadcast, Mutex};

use keep_core::frost::SharePackage;
use keep_core::keyring::Keyring;
use keep_frost_net::{KfpNode, KfpNodeEvent, SessionInfo, SigningHooks};
use keep_nip46::types::{ApprovalRequest, LogEvent, ServerCallbacks};
use keep_nip46::{NetworkFrostSigner, Permission, Server, ServerConfig};

use crate::state::{BunkerInfo, Event};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// How long the main thread waits for the bunker thread to report startup
/// before giving up (relay connect + announce + server bind). Bounded so a
/// hung startup surfaces a clear error instead of blocking the daemon forever.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(45);

/// Why the bunker thread did not hand over a running bunker.
#[derive(Debug, PartialEq, Eq)]
pub enum StartupError {
    /// No report within the timeout. The thread may still be alive and
    /// holding relay connections, so only a process restart reliably stops it.
    TimedOut(String),
    /// Every relay of a set was skipped by the certificate probe and at least
    /// one of them was only unreachable, as when the network or a relay is not
    /// up yet at boot. The thread is gone, and a later start may succeed.
    Unreachable(String),
    /// The thread reported a failure or ended without reporting; it is gone.
    Failed(String),
}

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TimedOut(e) | Self::Unreachable(e) | Self::Failed(e) => f.write_str(e),
        }
    }
}

/// Waits for the bunker thread's startup report. On timeout, flags `cancel`
/// so the thread abandons startup at its next checkpoint, and drops the
/// receiver so a late `deliver` fails and the thread exits instead of serving.
fn recv_startup<T>(
    rx: Receiver<Result<T, StartupError>>,
    cancel: &AtomicBool,
    timeout: Duration,
) -> Result<T, StartupError> {
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(RecvTimeoutError::Timeout) => {
            cancel.store(true, Ordering::SeqCst);
            Err(StartupError::TimedOut(format!(
                "bunker did not start within {}s",
                timeout.as_secs()
            )))
        }
        Err(RecvTimeoutError::Disconnected) => Err(StartupError::Failed(
            "bunker thread terminated before start".into(),
        )),
    }
}

/// Hands the started bunker to the caller over a rendezvous channel. Returns
/// false when the caller has given up (timed out and dropped the receiver);
/// the thread must then shut down rather than start signing unobserved.
fn deliver<T>(tx: &SyncSender<Result<T, StartupError>>, value: T) -> bool {
    tx.send(Ok(value)).is_ok()
}

/// Bridges the bunker's NIP-46 client callbacks onto the web event stream.
///
/// `on_log` fans out to every connected browser; `request_approval` parks the
/// signing thread until a `POST /api/approvals/:id` resolves it (or it times
/// out). This gates requests from NIP-46 *clients* that connect to this box.
struct WebCallbacks {
    events: broadcast::Sender<Event>,
    approvals: Arc<StdMutex<HashMap<u64, Sender<bool>>>>,
    /// Kill switch (network-FROST only). When co-signing is off, sign requests
    /// are refused without prompting; `None` for single-key (no kill switch).
    signing_enabled: Option<Arc<AtomicBool>>,
}

/// Random, unguessable approval id (defense-in-depth alongside the auth gate).
/// Masked to 53 bits so the value round-trips losslessly through a JS Number
/// (IEEE-754 double) in the browser client.
///
/// `None` when the RNG health check trips. Unguessability is the whole point of
/// this value, so the caller refuses the approval rather than falling back to
/// anything predictable.
fn random_approval_id() -> Option<u64> {
    // rng-hygiene: ok - the .ok() converts the health-check failure into None,
    // and the caller refuses the approval on None (see the doc comment above).
    keep_core::crypto::try_random_bytes::<8>()
        .ok()
        .map(|bytes| u64::from_le_bytes(bytes) & ((1u64 << 53) - 1))
}

impl ServerCallbacks for WebCallbacks {
    fn on_log(&self, event: LogEvent) {
        let _ = self.events.send(Event::Log {
            app: event.app,
            action: event.action,
            success: event.success,
            detail: event.detail,
        });
    }

    fn request_approval(&self, request: ApprovalRequest) -> keep_nip46::types::ApprovalResult {
        // Co-signing is off (kill switch): refuse signing without bothering the
        // operator with a prompt that would only fail at the FROST layer.
        if request.method == "sign_event"
            && self
                .signing_enabled
                .as_ref()
                .is_some_and(|e| !e.load(Ordering::SeqCst))
        {
            let _ = self.events.send(Event::Log {
                app: request.app_name,
                action: "refused (co-signing disabled)".into(),
                success: false,
                detail: Some("enable co-signing to approve requests".into()),
            });
            return false.into();
        }
        // Fail closed: without a sound random id the approval channel would be
        // guessable, so refuse the request the same way a disabled kill switch does.
        let Some(id) = random_approval_id() else {
            let _ = self.events.send(Event::Log {
                app: request.app_name,
                action: "refused (entropy unavailable)".into(),
                success: false,
                detail: Some("random number generator health check failed".into()),
            });
            return false.into();
        };
        let (tx, rx) = channel();
        if let Ok(mut map) = self.approvals.lock() {
            map.insert(id, tx);
        }

        let http_auth = request.http_auth.map(|d| crate::state::HttpAuth {
            url: d.url,
            method: d.method,
        });
        let _ = self.events.send(Event::Approval {
            id,
            app: request.app_name,
            method: request.method,
            kind: request.event_kind.map(|k| k.as_u16()),
            preview: request.event_content,
            http_auth,
        });

        // `block_in_place` requires a multi-thread runtime; both spawners use
        // `Runtime::new()` (multi-thread), so this is sound. Do not switch them
        // to a current-thread runtime without changing this to `spawn_blocking`.
        let decision = tokio::task::block_in_place(|| await_decision(&rx, APPROVAL_TIMEOUT));
        if let Ok(mut map) = self.approvals.lock() {
            map.remove(&id);
        }
        decision.into()
    }
}

/// Blocks until the browser resolves the request or the timeout fires. Fails
/// closed: a timeout or a dropped sender (no decision) denies. The timeout also
/// backstops the approvals map so it cannot grow unbounded if a request is
/// never resolved via the API.
fn await_decision(rx: &Receiver<bool>, timeout: Duration) -> bool {
    rx.recv_timeout(timeout).unwrap_or(false)
}

fn short_id(id: &[u8; 32]) -> String {
    id[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Policy gate for this node's participation in peer-initiated FROST rounds.
///
/// The always-on co-signer auto-participates within policy rather than
/// prompting a human (the human approval happens on the *initiating* device).
/// `enabled = false` is the kill switch: the node refuses to co-sign. The flag
/// is shared with the API so it can be toggled live (no restart). Every
/// decision is streamed to the web UI for observability.
struct CoSignerPolicy {
    events: broadcast::Sender<Event>,
    enabled: Arc<AtomicBool>,
    /// Decides key-path spends with the operator's policy and daily total, as
    /// `keep frost network serve` does. Only its key-spend approval is used.
    key_spend: keep_frost_net::ServeHooks,
}

impl CoSignerPolicy {
    fn new(
        events: broadcast::Sender<Event>,
        enabled: Arc<AtomicBool>,
        key_path_spend: keep_frost_net::KeySpendPolicy,
        spend_window: keep_frost_net::KeySpendWindow,
    ) -> Self {
        Self {
            events,
            enabled,
            key_spend: keep_frost_net::ServeHooks {
                refuse_raw_sign: false,
                require_structured_payload: false,
                auto_approve_oprf_eval: false,
                key_path_spend,
                spend_window,
            },
        }
    }
}

impl SigningHooks for CoSignerPolicy {
    fn pre_sign(&self, session: &SessionInfo) -> keep_frost_net::Result<()> {
        let detail = format!(
            "session {} · threshold {} · {} participants",
            short_id(&session.session_id),
            session.threshold,
            session.participants.len(),
        );
        if self.enabled.load(Ordering::SeqCst) {
            let _ = self.events.send(Event::Log {
                app: "frost".into(),
                action: "co-signing".into(),
                success: true,
                detail: Some(detail),
            });
            Ok(())
        } else {
            let _ = self.events.send(Event::Log {
                app: "frost".into(),
                action: "refused (co-signing disabled)".into(),
                success: false,
                detail: Some(detail),
            });
            Err(keep_frost_net::FrostNetError::PolicyViolation(
                "co-signing disabled".into(),
            ))
        }
    }

    fn post_sign(&self, session: &SessionInfo, _signature: &[u8; 64]) {
        let _ = self.events.send(Event::Log {
            app: "frost".into(),
            action: "co-signed".into(),
            success: true,
            detail: Some(format!("session {}", short_id(&session.session_id))),
        });
    }

    fn approve_key_path_spend(&self, session: &SessionInfo) -> bool {
        // Checked first so a spend the kill switch refuses never counts
        // toward the daily total.
        let approved = if self.enabled.load(Ordering::SeqCst) {
            self.key_spend.approved_key_path_spend(session)
        } else {
            None
        };
        let session_id = short_id(&session.session_id);
        let (action, detail) = match &approved {
            Some(a) => (
                "approved key-path spend within policy",
                format!(
                    "session {session_id} · tx {} · {} sats out ({} to destinations, {} fee) · {} sats change",
                    a.txid,
                    a.leaving.to_sat(),
                    a.paid.to_sat(),
                    a.fee.to_sat(),
                    a.change.to_sat(),
                ),
            ),
            None => ("refused key-path spend", format!("session {session_id}")),
        };
        let _ = self.events.send(Event::Log {
            app: "frost".into(),
            action: action.into(),
            success: approved.is_some(),
            detail: Some(detail),
        });
        approved.is_some()
    }

    fn approve_ecdh(&self, _requester: &nostr_sdk::PublicKey) -> keep_frost_net::Result<()> {
        if self.enabled.load(Ordering::SeqCst) {
            return Ok(());
        }
        let _ = self.events.send(Event::Log {
            app: "frost".into(),
            action: "refused ECDH (co-signing disabled)".into(),
            success: false,
            detail: None,
        });
        Err(keep_frost_net::FrostNetError::PolicyViolation(
            "co-signing disabled".into(),
        ))
    }
}

/// Maps a node lifecycle event to a web activity entry, or `None` for events
/// the co-signer UI doesn't surface here (signing rounds are already reported
/// through the signing hooks above).
fn node_event_to_log(ev: &KfpNodeEvent) -> Option<Event> {
    match ev {
        KfpNodeEvent::PeerDiscovered { share_index, name } => Some(Event::Log {
            app: "frost".into(),
            action: "peer online".into(),
            success: true,
            detail: Some(match name {
                Some(n) => format!("share {share_index} ({n})"),
                None => format!("share {share_index}"),
            }),
        }),
        KfpNodeEvent::PeerOffline { share_index } => Some(Event::Log {
            app: "frost".into(),
            action: "peer offline".into(),
            success: false,
            detail: Some(format!("share {share_index}")),
        }),
        KfpNodeEvent::PeerVersionMismatch {
            share_index,
            version,
        } => Some(Event::Log {
            app: "frost".into(),
            action: "peer protocol mismatch".into(),
            success: false,
            detail: Some(format!(
                "share {share_index} runs v{version}; every member must run v{}",
                keep_frost_net::KFP_VERSION
            )),
        }),
        KfpNodeEvent::RelayPinRejected { relay_host, reason } => Some(Event::Log {
            app: "frost".into(),
            action: "relay pin rejected".into(),
            success: false,
            detail: Some(format!(
                "Relay {relay_host} refused: {}",
                reason.explanation()
            )),
        }),
        _ => None,
    }
}

/// Parameters for the always-on network-FROST co-signer.
pub struct NetworkConfig {
    pub share: SharePackage,
    pub group_pubkey: [u8; 32],
    pub group_npub: String,
    pub frost_relays: Vec<String>,
    pub bunker_relays: Vec<String>,
    pub enabled: Arc<AtomicBool>,
    /// Persisted NIP-46 secret embedded in the bunker URL and required in the
    /// connect handshake. Clients (Amethyst, etc.) reject a secret-less URL.
    pub bunker_secret: String,
    /// Persisted transport key = the bunker URL's pubkey identity. Stable so the
    /// URL doesn't change across restarts and saved client connections survive.
    pub transport_key: [u8; 32],
    /// Receives the verifying-share set the node learns from its members when
    /// the share was stored without it, so the caller can store it in the vault.
    pub learned_verifying_shares:
        tokio::sync::mpsc::UnboundedSender<(u16, std::collections::BTreeMap<u16, [u8; 33]>)>,
    /// The relay pins, shared with the admin API so an operator's reset is
    /// the set the live handshake and the startup retry enforce.
    pub pin_store: Arc<keep_frost_net::RelayPinStore>,
    /// Where and how much this node co-signs key-path spends for. The default
    /// refuses every one.
    pub key_spend: keep_frost_net::KeySpendPolicy,
    /// Rolling 24-hour total across the spends `key_spend` approves.
    pub key_spend_window: keep_frost_net::KeySpendWindow,
    /// Where the node reads the group's stored wallet versions, to resolve the
    /// wallet chain a sign request names.
    pub wallet_descriptors: keep_frost_net::WalletDescriptorSource,
}

/// What `spawn_network_frost` reports back once the co-signer is up.
pub struct NetworkHandle {
    pub info: BunkerInfo,
    pub node: Arc<KfpNode>,
}

/// How often a relay skipped as unreachable at startup is probed again, so it
/// gets its first-use pin from a verified probe once it is back.
const PIN_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// The pin handle the live handshake enforces, and the relays left once any
/// whose certificate did not match its pin are refused.
struct RelayPins {
    pinning: keep_frost_net::TlsPinning,
    frost_relays: Vec<String>,
    bunker_relays: Vec<String>,
    rejected_hosts: Vec<String>,
}

/// The FROST relays then the bunker relays, each once, in order.
pub fn merged_relays(frost_relays: &[String], bunker_relays: &[String]) -> Vec<String> {
    let mut relays: Vec<String> = Vec::new();
    for relay in frost_relays.iter().chain(bunker_relays) {
        if !relays.contains(relay) {
            relays.push(relay.clone());
        }
    }
    relays
}

/// Open the relay pin store in `dir` once, for the co-signer and the admin
/// API to share. A corrupt pin file is refused, which leaves the co-signer
/// unable to start.
pub fn open_pin_store(
    dir: &std::path::Path,
    require_pinned: bool,
) -> Result<Arc<keep_frost_net::RelayPinStore>, String> {
    keep_frost_net::RelayPinStore::open(dir, require_pinned)
        .map(Arc::new)
        .map_err(|e| format!("certificate pins: {e}"))
}

/// Probe every relay once, record a first-use pin, and return the handle the
/// live handshake enforces. A relay that cannot be reached, or whose TLS
/// handshake is refused, is skipped so one relay down at startup does not stop
/// the service. The live handshake still enforces its pin, and without strict
/// pinning it is probed again until it passes. A relay whose certificate does
/// not match its pin is refused. Under strict pinning a relay with no pin is
/// skipped undialed until an operator trusts a key for it. A corrupt pin file,
/// a cleartext relay while strict pinning is on, or no usable relay left in a
/// set, refuses to start.
async fn relay_pinning(
    store: Arc<keep_frost_net::RelayPinStore>,
    frost_relays: &[String],
    bunker_relays: &[String],
) -> Result<RelayPins, StartupError> {
    let require_pinned = store.require_pinned();
    let relays = merged_relays(frost_relays, bunker_relays);
    let skipped = store
        .probe_skips(&relays, None)
        .await
        .map_err(|e| StartupError::Failed(format!("certificate pins: {e}")))?;
    let pins = settle_relays(store.pinning(), frost_relays, bunker_relays, &skipped)?;
    for host in &pins.rejected_hosts {
        tracing::error!(relay_host = %host, "relay pin rejected at startup, the relay is not used");
    }
    let unreachable: Vec<String> = skipped
        .into_iter()
        .filter_map(|skip| match skip {
            keep_frost_net::ProbeSkip::Unreachable { relay, .. }
            | keep_frost_net::ProbeSkip::Refused { relay, .. } => Some(relay),
            keep_frost_net::ProbeSkip::PinMismatch { .. }
            | keep_frost_net::ProbeSkip::Unpinned { .. } => None,
        })
        .collect();
    if !require_pinned && !unreachable.is_empty() {
        tokio::spawn(async move {
            if let Err(e) = store
                .pin_when_reachable(unreachable, None, PIN_RETRY_INTERVAL)
                .await
            {
                tracing::error!(error = %e, "stopped probing relays that were unreachable at startup");
            }
        });
    }
    Ok(pins)
}

/// Drop every relay whose certificate did not match its pin from both sets,
/// and refuse a set left with no relay the probe did not skip. The refusal is
/// [`StartupError::Unreachable`] only when each such set has a relay that was
/// merely down and every other relay in it was down or lacks a strict pin,
/// since a restart may reach one. A pin mismatch or a refused handshake in any
/// of them, or a set where no relay has a strict pin, makes it
/// [`StartupError::Failed`], so an operator sees it instead of a down relay
/// hiding it behind restarts.
fn settle_relays(
    pinning: keep_frost_net::TlsPinning,
    frost_relays: &[String],
    bunker_relays: &[String],
    skipped: &[keep_frost_net::ProbeSkip],
) -> Result<RelayPins, StartupError> {
    let failed: Vec<&str> = skipped
        .iter()
        .map(keep_frost_net::ProbeSkip::relay)
        .collect();
    let mut refused: Vec<&str> = Vec::new();
    let mut rejected_hosts: Vec<String> = Vec::new();
    for skip in skipped {
        if let keep_frost_net::ProbeSkip::PinMismatch { relay, hostname } = skip {
            refused.push(relay);
            if !rejected_hosts.contains(hostname) {
                rejected_hosts.push(hostname.clone());
            }
        }
    }
    let mut unusable: Vec<String> = Vec::new();
    let mut transient = true;
    for (name, set) in [("FROST", frost_relays), ("bunker", bunker_relays)] {
        if !set.is_empty() && set.iter().all(|r| failed.contains(&r.as_str())) {
            let in_set: Vec<&keep_frost_net::ProbeSkip> = skipped
                .iter()
                .filter(|skip| set.iter().any(|r| r == skip.relay()))
                .collect();
            // A relay left without a pin under strict pinning stays so until an
            // operator trusts it, so it neither blocks nor justifies a retry:
            // the set is retried only when a relay that can recover is down.
            transient &= in_set.iter().any(|skip| skip.is_transient())
                && in_set.iter().all(|skip| {
                    skip.is_transient()
                        || matches!(skip, keep_frost_net::ProbeSkip::Unpinned { .. })
                });
            let reasons: Vec<String> = in_set.iter().map(ToString::to_string).collect();
            unusable.push(format!(
                "no {name} relay passed the certificate probe ({})",
                reasons.join("; ")
            ));
        }
    }
    if !unusable.is_empty() {
        let message = format!("certificate pins: {}", unusable.join("; "));
        return Err(if transient {
            StartupError::Unreachable(message)
        } else {
            StartupError::Failed(message)
        });
    }
    let keep = |relays: &[String]| -> Vec<String> {
        relays
            .iter()
            .filter(|r| !refused.contains(&r.as_str()))
            .cloned()
            .collect()
    };
    Ok(RelayPins {
        pinning,
        frost_relays: keep(frost_relays),
        bunker_relays: keep(bunker_relays),
        rejected_hosts,
    })
}

/// Spawns the always-on network-FROST co-signer: a long-lived `KfpNode` that
/// holds one share and coordinates with peers over the FROST relays, fronted by
/// a NIP-46 bunker on the bunker relays. Runs on a dedicated thread+runtime
/// (the server/node are driven by a non-`Send` event loop, mirroring the CLI).
pub fn spawn_network_frost(
    cfg: NetworkConfig,
    events: broadcast::Sender<Event>,
    approvals: Arc<StdMutex<HashMap<u64, Sender<bool>>>>,
) -> Result<NetworkHandle, StartupError> {
    // Zero-capacity: a send completes only if the caller actually receives it,
    // so a handle can never be accepted after the caller has timed out.
    let (info_tx, info_rx) = sync_channel::<Result<NetworkHandle, StartupError>>(0);
    let cancel = Arc::new(AtomicBool::new(false));
    let thread_cancel = cancel.clone();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = info_tx.send(Err(StartupError::Failed(format!("tokio runtime: {e}"))));
                return;
            }
        };
        rt.block_on(async move {
            let threshold = cfg.share.metadata.threshold;
            let total = cfg.share.metadata.total_shares;

            let RelayPins {
                pinning,
                frost_relays,
                bunker_relays,
                rejected_hosts,
            } = match relay_pinning(cfg.pin_store.clone(), &cfg.frost_relays, &cfg.bunker_relays)
                .await
            {
                Ok(pins) => pins,
                Err(e) => {
                    let _ = info_tx.send(Err(e));
                    return;
                }
            };
            let node =
                match KfpNode::new_pinned(cfg.share, frost_relays.clone(), None, pinning.clone())
                    .await
                {
                    Ok(n) => Arc::new(n.with_wallet_descriptor_source(cfg.wallet_descriptors)),
                    Err(e) => {
                        let _ = info_tx.send(Err(StartupError::Failed(format!("frost node: {e}"))));
                        return;
                    }
                };
            for host in &rejected_hosts {
                node.audit_log()
                    .log_relay_pin_rejection(host, keep_frost_net::PinRejection::Mismatch);
            }

            if !cfg.key_spend.refuses_everything() {
                tracing::warn!(
                    "co-signing key-path spends of the group's taproot outputs unattended, \
                     within the KEEP_FROST_KEY_SPEND_* policy"
                );
            }
            node.set_hooks(Arc::new(CoSignerPolicy::new(
                events.clone(),
                cfg.enabled.clone(),
                cfg.key_spend,
                cfg.key_spend_window,
            )));

            // Mirror node lifecycle events (peer presence) into the web activity
            // feed so the UI reflects who is online, not just signing rounds.
            let mut node_events = node.subscribe();
            let events_for_feed = events.clone();
            let learned_tx = cfg.learned_verifying_shares.clone();
            tokio::spawn(async move {
                loop {
                    match node_events.recv().await {
                        Ok(KfpNodeEvent::VerifyingSharesLearned {
                            share_index,
                            verifying_shares,
                        }) => {
                            let _ = learned_tx.send((share_index, verifying_shares));
                        }
                        Ok(ev) => {
                            if let Some(log) = node_event_to_log(&ev) {
                                let _ = events_for_feed.send(log);
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            if thread_cancel.load(Ordering::SeqCst) {
                return;
            }
            if let Err(e) = node.announce().await {
                let _ = info_tx.send(Err(StartupError::Failed(format!("announce: {e}"))));
                return;
            }

            if thread_cancel.load(Ordering::SeqCst) {
                return;
            }

            let node_for_run = node.clone();
            let node_for_state = node.clone();
            let signer = NetworkFrostSigner::with_shared_node(cfg.group_pubkey, node);
            // Persisted (not freshly generated) so the bunker URL pubkey is
            // stable across restarts and saved client connections keep working.
            let transport_key = cfg.transport_key;
            let callbacks: Arc<dyn ServerCallbacks> = Arc::new(WebCallbacks {
                events,
                approvals,
                signing_enabled: Some(cfg.enabled.clone()),
            });

            let mut server = match Server::new_network_frost_with_config(
                signer,
                transport_key,
                &bunker_relays,
                Some(callbacks),
                ServerConfig {
                    tls_pinning: Some(pinning),
                    // Least privilege for the co-signer: connect handshake +
                    // signing only, not NIP-04/44 encrypt/decrypt.
                    connect_grant: Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT,
                    // Authenticate clients with a stable secret embedded in the
                    // bunker URL. The kill switch is enforced at the FROST policy
                    // layer (CoSignerPolicy) and the approval gate above; we do
                    // not wire ServerConfig.kill_switch because its polarity is
                    // inverted relative to `signing_enabled`.
                    expected_secret: Some(cfg.bunker_secret),
                    // The secret is stored in the vault and its URL read once
                    // at start, so neither would carry a replacement. It stays
                    // reusable until both do.
                    reusable_secret: true,
                    ..ServerConfig::default()
                },
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    let _ = info_tx.send(Err(StartupError::Failed(format!("bunker start: {e}"))));
                    return;
                }
            };

            let info = BunkerInfo {
                mode: "network-frost".into(),
                url: server.bunker_url(),
                npub: server.pubkey().to_bech32().unwrap_or_default(),
                bunker_relays,
                frost_relays,
                group: Some(cfg.group_npub),
                threshold: Some(format!("{threshold}-of-{total}")),
                error: None,
            };
            // The node only starts serving once the caller holds its handle.
            // Returning drops the runtime and with it every task spawned here.
            // run() subscribes with a 300s lookback, so nothing sent to us
            // since the announce is missed.
            if !deliver(
                &info_tx,
                NetworkHandle {
                    info,
                    node: node_for_state,
                },
            ) {
                tracing::warn!("co-signer startup abandoned by the caller; shutting down");
                return;
            }
            tokio::spawn(async move {
                if let Err(e) = node_for_run.run().await {
                    tracing::error!(error = %e, "frost node exited");
                }
            });

            if let Err(e) = server.run().await {
                tracing::error!(error = %e, "bunker exited");
            }
        });
    });

    recv_startup(info_rx, &cancel, STARTUP_TIMEOUT)
}

/// Spawns the single-key fallback bunker (no FROST group configured). The vault
/// signs with its primary key directly: convenient, but the full key lives on
/// this one box, so it does not provide threshold security.
pub fn spawn_single_key(
    keyring: Arc<Mutex<Keyring>>,
    relays: Vec<String>,
    bunker_secret: String,
    events: broadcast::Sender<Event>,
    approvals: Arc<StdMutex<HashMap<u64, Sender<bool>>>>,
    pin_store: Arc<keep_frost_net::RelayPinStore>,
) -> Result<BunkerInfo, StartupError> {
    let (info_tx, info_rx) = sync_channel::<Result<BunkerInfo, StartupError>>(0);
    let cancel = Arc::new(AtomicBool::new(false));
    let thread_cancel = cancel.clone();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = info_tx.send(Err(StartupError::Failed(format!("tokio runtime: {e}"))));
                return;
            }
        };
        rt.block_on(async move {
            let RelayPins {
                pinning,
                bunker_relays: relays,
                ..
            } = match relay_pinning(pin_store, &[], &relays).await {
                Ok(pins) => pins,
                Err(e) => {
                    let _ = info_tx.send(Err(e));
                    return;
                }
            };
            let callbacks: Arc<dyn ServerCallbacks> = Arc::new(WebCallbacks {
                events,
                approvals,
                signing_enabled: None,
            });
            if thread_cancel.load(Ordering::SeqCst) {
                return;
            }
            let mut server = match Server::new_with_config(
                keyring,
                None,
                None,
                &relays,
                Some(callbacks),
                ServerConfig {
                    tls_pinning: Some(pinning),
                    // Least privilege for the single-key fallback: connect +
                    // signing only.
                    connect_grant: Permission::GET_PUBLIC_KEY | Permission::SIGN_EVENT,
                    // Same secret-in-URL handshake as the network path so
                    // clients can authenticate.
                    expected_secret: Some(bunker_secret),
                    reusable_secret: true,
                    ..ServerConfig::default()
                },
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    let _ = info_tx.send(Err(StartupError::Failed(format!("bunker start: {e}"))));
                    return;
                }
            };
            let info = BunkerInfo {
                mode: "single-key".into(),
                url: server.bunker_url(),
                npub: server.pubkey().to_bech32().unwrap_or_default(),
                bunker_relays: relays,
                frost_relays: Vec::new(),
                group: None,
                threshold: None,
                error: None,
            };
            if !deliver(&info_tx, info) {
                tracing::warn!("bunker startup abandoned by the caller; shutting down");
                return;
            }

            if let Err(e) = server.run().await {
                tracing::error!(error = %e, "bunker exited");
            }
        });
    });

    recv_startup(info_rx, &cancel, STARTUP_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keep_frost_net::ProbeSkip;

    #[test]
    fn merged_relays_lists_each_relay_once_in_order() {
        let s = |v: &[&str]| v.iter().map(|r| r.to_string()).collect::<Vec<_>>();
        assert_eq!(
            merged_relays(
                &s(&["wss://a", "wss://b", "wss://a", "wss://a:444"]),
                &s(&["wss://b", "wss://c", "wss://c/path", "wss://c"]),
            ),
            s(&[
                "wss://a",
                "wss://b",
                "wss://a:444",
                "wss://c",
                "wss://c/path"
            ])
        );
    }

    #[test]
    fn deliver_refuses_once_the_caller_is_gone() {
        let (tx, rx) = sync_channel::<Result<u32, StartupError>>(0);
        drop(rx);
        assert!(!deliver(&tx, 7), "no one holds the handle, so do not serve");
    }

    #[test]
    fn late_startup_is_cancelled_and_not_delivered() {
        let (tx, rx) = sync_channel::<Result<u32, StartupError>>(0);
        let cancel = Arc::new(AtomicBool::new(false));
        let thread_cancel = cancel.clone();
        // Wait for the cancel instead of sleeping, so a slow runner cannot
        // let the delivery land before the caller gives up.
        let worker = std::thread::spawn(move || {
            while !thread_cancel.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            (thread_cancel.load(Ordering::SeqCst), deliver(&tx, 7))
        });
        let res = recv_startup(rx, &cancel, Duration::from_millis(20));
        assert!(
            matches!(res, Err(StartupError::TimedOut(ref e)) if e.contains("did not start")),
            "{res:?}"
        );
        let (saw_cancel, delivered) = worker.join().unwrap();
        assert!(saw_cancel, "the startup thread is told to stop");
        assert!(
            !delivered,
            "a late handle is refused, so nothing starts serving"
        );
    }

    #[test]
    fn timely_startup_is_delivered() {
        let (tx, rx) = sync_channel::<Result<u32, StartupError>>(0);
        let cancel = AtomicBool::new(false);
        let worker = std::thread::spawn(move || deliver(&tx, 7));
        assert_eq!(recv_startup(rx, &cancel, Duration::from_secs(5)), Ok(7));
        assert!(worker.join().unwrap());
        assert!(!cancel.load(Ordering::SeqCst));
    }

    #[test]
    fn a_reported_startup_error_is_a_completed_failure() {
        let (tx, rx) = sync_channel::<Result<u32, StartupError>>(0);
        let cancel = AtomicBool::new(false);
        let worker = std::thread::spawn(move || {
            tx.send(Err(StartupError::Failed("probe rejected".into())))
                .is_ok()
        });
        assert_eq!(
            recv_startup(rx, &cancel, Duration::from_secs(5)),
            Err(StartupError::Failed("probe rejected".into()))
        );
        assert!(worker.join().unwrap());
        assert!(!cancel.load(Ordering::SeqCst));
    }

    #[test]
    fn an_unreachable_relay_startup_error_passes_through_as_transient() {
        let (tx, rx) = sync_channel::<Result<u32, StartupError>>(0);
        let cancel = AtomicBool::new(false);
        let worker = std::thread::spawn(move || {
            tx.send(Err(StartupError::Unreachable("relays down".into())))
                .is_ok()
        });
        assert_eq!(
            recv_startup(rx, &cancel, Duration::from_secs(5)),
            Err(StartupError::Unreachable("relays down".into()))
        );
        assert!(worker.join().unwrap());
        assert!(!cancel.load(Ordering::SeqCst));
    }

    #[test]
    fn a_thread_that_ends_without_reporting_is_a_completed_failure() {
        let (tx, rx) = sync_channel::<Result<u32, StartupError>>(0);
        drop(tx);
        let cancel = AtomicBool::new(false);
        assert!(matches!(
            recv_startup(rx, &cancel, Duration::from_secs(5)),
            Err(StartupError::Failed(_))
        ));
        assert!(!cancel.load(Ordering::SeqCst));
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    const DOWN: &str = "wss://relay.keep-probe-test.invalid";
    const DOWN2: &str = "wss://other.keep-probe-test.invalid";

    fn pinning() -> keep_frost_net::TlsPinning {
        keep_frost_net::RelayPinStore::open(tempfile::tempdir().unwrap().path(), false)
            .unwrap()
            .pinning()
    }

    fn mismatch(relay: &str) -> ProbeSkip {
        ProbeSkip::PinMismatch {
            relay: relay.into(),
            hostname: url_host(relay),
        }
    }

    fn down(relay: &str) -> ProbeSkip {
        ProbeSkip::Unreachable {
            relay: relay.into(),
            error: "DNS".into(),
        }
    }

    fn refused(relay: &str) -> ProbeSkip {
        ProbeSkip::Refused {
            relay: relay.into(),
            error: "TLS handshake".into(),
        }
    }

    fn unpinned(relay: &str) -> ProbeSkip {
        ProbeSkip::Unpinned {
            relay: relay.into(),
            hostname: url_host(relay),
        }
    }

    fn url_host(relay: &str) -> String {
        relay.trim_start_matches("wss://").to_string()
    }

    #[test]
    fn a_mismatched_relay_is_refused_in_both_sets_and_an_unreachable_one_kept() {
        let pins = settle_relays(
            pinning(),
            &strings(&[
                "wss://a.example.com",
                "wss://bad.example.com",
                "wss://down.example.com",
            ]),
            &strings(&["wss://bad.example.com", "wss://c.example.com"]),
            &[
                down("wss://down.example.com"),
                mismatch("wss://bad.example.com"),
            ],
        )
        .expect("each set keeps a usable relay");
        assert_eq!(
            pins.frost_relays,
            strings(&["wss://a.example.com", "wss://down.example.com"])
        );
        assert_eq!(pins.bunker_relays, strings(&["wss://c.example.com"]));
        assert_eq!(pins.rejected_hosts, strings(&["bad.example.com"]));
    }

    #[test]
    fn a_set_emptied_by_a_refusal_in_the_other_set_refuses_to_start() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://x.example.com"]),
            &strings(&["wss://x.example.com", "wss://w.example.com"]),
            &[mismatch("wss://x.example.com")],
        )
        .err()
        .expect("the FROST set has no relay left");
        let StartupError::Failed(err) = err else {
            panic!("a pin mismatch needs an operator, not a retry: {err:?}");
        };
        assert!(err.contains("no FROST relay passed"), "{err}");
        assert!(err.contains("x.example.com"), "{err}");
    }

    #[test]
    fn a_set_failed_only_by_pin_mismatches_is_a_completed_failure() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://x.example.com", "wss://y.example.com"]),
            &strings(&["wss://w.example.com"]),
            &[
                mismatch("wss://x.example.com"),
                mismatch("wss://y.example.com"),
            ],
        )
        .err()
        .expect("every FROST relay failed its pin");
        assert!(
            matches!(err, StartupError::Failed(ref e) if e.contains("no FROST relay passed")),
            "{err:?}"
        );
    }

    #[test]
    fn a_down_relay_does_not_hide_a_mismatch_in_the_same_set() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://x.example.com", "wss://down.example.com"]),
            &strings(&["wss://w.example.com"]),
            &[
                mismatch("wss://x.example.com"),
                down("wss://down.example.com"),
            ],
        )
        .err()
        .expect("no FROST relay is usable");
        assert!(
            matches!(err, StartupError::Failed(ref e) if e.contains("no FROST relay passed")),
            "{err:?}"
        );
    }

    #[test]
    fn a_down_set_does_not_hide_a_mismatch_in_the_other_set() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://a.example.com", "wss://b.example.com"]),
            &strings(&["wss://x.example.com"]),
            &[
                down("wss://a.example.com"),
                down("wss://b.example.com"),
                mismatch("wss://x.example.com"),
            ],
        )
        .err()
        .expect("neither set is usable");
        let StartupError::Failed(err) = err else {
            panic!("a pin mismatch needs an operator, not a retry: {err:?}");
        };
        assert!(err.contains("no FROST relay passed"), "{err}");
        assert!(err.contains("no bunker relay passed"), "{err}");
    }

    #[test]
    fn a_mismatch_on_a_relay_both_sets_share_is_not_hidden_by_a_down_one() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://a.example.com"]),
            &strings(&["wss://a.example.com", "wss://b.example.com"]),
            &[mismatch("wss://a.example.com"), down("wss://b.example.com")],
        )
        .err()
        .expect("neither set is usable");
        assert!(matches!(err, StartupError::Failed(_)), "{err:?}");
    }

    #[test]
    fn a_set_refused_by_its_tls_handshake_is_a_completed_failure() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://expired.example.com"]),
            &strings(&["wss://w.example.com"]),
            &[refused("wss://expired.example.com")],
        )
        .err()
        .expect("the FROST set has no relay left");
        assert!(
            matches!(err, StartupError::Failed(ref e) if e.contains("expired.example.com refused")),
            "{err:?}"
        );
    }

    #[test]
    fn a_set_with_no_strict_pin_is_a_completed_failure() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://a.example.com", "wss://b.example.com"]),
            &strings(&["wss://a.example.com", "wss://b.example.com"]),
            &[
                unpinned("wss://a.example.com"),
                unpinned("wss://b.example.com"),
            ],
        )
        .err()
        .expect("no relay has a pin");
        assert!(
            matches!(err, StartupError::Failed(ref e) if e.contains("has no pin")),
            "{err:?}"
        );
    }

    #[test]
    fn a_pinned_relay_that_is_down_beside_an_unpinned_one_is_retried() {
        let relays = strings(&["wss://a.example.com", "wss://new.example.com"]);
        let err = settle_relays(
            pinning(),
            &relays,
            &relays,
            &[
                down("wss://a.example.com"),
                unpinned("wss://new.example.com"),
            ],
        )
        .err()
        .expect("no relay is usable now");
        assert!(matches!(err, StartupError::Unreachable(_)), "{err:?}");
        let err = settle_relays(
            pinning(),
            &relays,
            &relays,
            &[
                refused("wss://a.example.com"),
                unpinned("wss://new.example.com"),
            ],
        )
        .err()
        .expect("no relay is usable now");
        assert!(matches!(err, StartupError::Failed(_)), "{err:?}");
    }

    #[test]
    fn an_unpinned_relay_stays_in_the_sets_beside_a_pinned_one() {
        let pins = settle_relays(
            pinning(),
            &strings(&["wss://a.example.com", "wss://new.example.com"]),
            &strings(&["wss://a.example.com", "wss://new.example.com"]),
            &[unpinned("wss://new.example.com")],
        )
        .expect("the pinned relay is usable");
        assert_eq!(
            pins.bunker_relays,
            strings(&["wss://a.example.com", "wss://new.example.com"])
        );
        assert!(pins.rejected_hosts.is_empty());
    }

    #[test]
    fn a_refused_relay_stays_in_the_sets_for_the_live_handshake() {
        let pins = settle_relays(
            pinning(),
            &strings(&["wss://a.example.com", "wss://expired.example.com"]),
            &strings(&["wss://expired.example.com", "wss://c.example.com"]),
            &[refused("wss://expired.example.com")],
        )
        .expect("each set keeps a usable relay");
        assert_eq!(
            pins.frost_relays,
            strings(&["wss://a.example.com", "wss://expired.example.com"])
        );
        assert_eq!(
            pins.bunker_relays,
            strings(&["wss://expired.example.com", "wss://c.example.com"])
        );
        assert!(pins.rejected_hosts.is_empty());
    }

    #[test]
    fn every_set_only_down_is_transient() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://a.example.com"]),
            &strings(&["wss://a.example.com", "wss://b.example.com"]),
            &[down("wss://a.example.com"), down("wss://b.example.com")],
        )
        .err()
        .expect("no relay is up");
        assert!(
            matches!(err, StartupError::Unreachable(ref e)
                if e.contains("no FROST relay passed") && e.contains("no bunker relay passed")),
            "{err:?}"
        );
    }

    #[test]
    fn a_set_whose_relays_are_all_down_refuses_while_the_other_set_is_fine() {
        let err = settle_relays(
            pinning(),
            &strings(&["wss://a.example.com"]),
            &strings(&["wss://b.example.com", "wss://c.example.com"]),
            &[down("wss://b.example.com"), down("wss://c.example.com")],
        )
        .err()
        .expect("the bunker set has no relay up");
        assert!(
            matches!(err, StartupError::Unreachable(ref e) if e.contains("no bunker relay passed")),
            "{err:?}"
        );
    }

    fn store(dir: &std::path::Path, strict: bool) -> Arc<keep_frost_net::RelayPinStore> {
        open_pin_store(dir, strict).unwrap()
    }

    #[tokio::test]
    async fn startup_pinning_skips_an_unreachable_relay() {
        let dir = tempfile::tempdir().unwrap();
        let frost = strings(&[DOWN, "ws://127.0.0.1:2"]);
        let bunker = strings(&["ws://127.0.0.1:3", DOWN]);
        let pins = relay_pinning(store(dir.path(), false), &frost, &bunker)
            .await
            .expect("one relay down does not stop startup");
        assert_eq!(pins.frost_relays, frost);
        assert_eq!(pins.bunker_relays, bunker);
        assert!(pins.rejected_hosts.is_empty());
        assert!(!dir.path().join("cert-pins.json").exists());
    }

    #[tokio::test]
    async fn startup_pinning_still_refuses_when_every_relay_of_a_set_fails() {
        let dir = tempfile::tempdir().unwrap();
        let err = relay_pinning(
            store(dir.path(), false),
            &strings(&[DOWN]),
            &strings(&["ws://127.0.0.1:3"]),
        )
        .await
        .err()
        .expect("every FROST relay down refuses");
        assert!(
            matches!(err, StartupError::Unreachable(ref e) if e.contains("no FROST relay passed")),
            "{err:?}"
        );
        let err = relay_pinning(store(dir.path(), false), &[], &strings(&[DOWN, DOWN2]))
            .await
            .err()
            .expect("every bunker relay down refuses");
        assert!(
            matches!(err, StartupError::Unreachable(ref e) if e.contains("no bunker relay passed")),
            "{err:?}"
        );
        assert!(!dir.path().join("cert-pins.json").exists());
    }

    #[test]
    fn startup_pinning_still_refuses_a_corrupt_pin_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cert-pins.json"), b"not json").unwrap();
        let err = open_pin_store(dir.path(), false)
            .err()
            .expect("a corrupt pin file refuses");
        assert!(err.contains("certificate pin store"), "{err}");
        assert_eq!(
            std::fs::read(dir.path().join("cert-pins.json")).unwrap(),
            b"not json"
        );
    }

    #[tokio::test]
    async fn startup_pinning_still_refuses_cleartext_under_strict_pinning() {
        let dir = tempfile::tempdir().unwrap();
        let err = relay_pinning(
            store(dir.path(), true),
            &[],
            &strings(&["ws://127.0.0.1:2"]),
        )
        .await
        .err()
        .expect("strict pinning refuses a cleartext relay");
        assert!(
            matches!(err, StartupError::Failed(ref e) if e.contains("non-wss")),
            "{err:?}"
        );
    }

    #[test]
    fn a_relay_pin_rejection_is_an_activity_failure() {
        let event = super::node_event_to_log(&KfpNodeEvent::RelayPinRejected {
            relay_host: "relay.example.com".into(),
            reason: keep_frost_net::PinRejection::Mismatch,
        })
        .expect("a pin rejection is surfaced");
        match event {
            Event::Log {
                app,
                action,
                success,
                detail,
            } => {
                assert_eq!(app, "frost");
                assert_eq!(action, "relay pin rejected");
                assert!(!success);
                let detail = detail.expect("the relay is named");
                assert!(detail.contains("relay.example.com"));
                assert!(detail.contains("does not match"));
            }
            _ => panic!("expected a log event"),
        }
    }

    #[test]
    fn approval_id_is_js_safe() {
        const MAX_SAFE: u64 = (1u64 << 53) - 1;
        for _ in 0..10_000 {
            let id = random_approval_id().expect("healthy RNG yields an approval id");
            assert!(id <= MAX_SAFE);
        }
    }

    fn session() -> SessionInfo {
        SessionInfo {
            session_id: [7u8; 32],
            message: vec![1, 2, 3],
            threshold: 2,
            participants: vec![1, 2, 3],
            requester: 1,
            message_type: String::new(),
            structured_payload: None,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chain: None,
        }
    }

    fn co_signer(
        events: broadcast::Sender<Event>,
        enabled: Arc<AtomicBool>,
        key_path_spend: keep_frost_net::KeySpendPolicy,
        spend_window: keep_frost_net::KeySpendWindow,
    ) -> CoSignerPolicy {
        CoSignerPolicy::new(events, enabled, key_path_spend, spend_window)
    }

    fn refusing(events: broadcast::Sender<Event>, enabled: Arc<AtomicBool>) -> CoSignerPolicy {
        co_signer(
            events,
            enabled,
            keep_frost_net::KeySpendPolicy::default(),
            keep_frost_net::KeySpendWindow::daily(0),
        )
    }

    /// A session asking to co-sign a key-path spend that pays `to` 99 000 of the
    /// 100 000 sats it consumes, from output `vout` of the funding transaction.
    fn spend_session(to: &bitcoin::ScriptBuf, vout: u32) -> SessionInfo {
        let spent = bitcoin::ScriptBuf::new_p2tr_tweaked(
            bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
                bitcoin::XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap(),
            ),
        );
        let pays = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(99_000),
            script_pubkey: to.clone(),
        };
        let (sighash, payload) =
            keep_frost_net::test_support::key_spend_payload_paying(&spent, 0, vout, pays);
        SessionInfo {
            message: sighash.to_vec(),
            message_type: "bitcoin_sighash".into(),
            structured_payload: Some(payload),
            ..session()
        }
    }

    #[test]
    fn approve_key_path_spend_follows_policy_window_and_kill_switch() {
        let to = "bcrt1pastjh95xrvkyrtwhhpnhpgnlul99um0dc3phhx06fucd8v5k63rqlc09pr";
        let script = to
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .unwrap()
            .assume_checked()
            .script_pubkey();
        let other = bitcoin::ScriptBuf::new_op_return([1u8; 4]);
        let (tx, mut rx) = broadcast::channel(16);
        let enabled = Arc::new(AtomicBool::new(true));
        let policy = co_signer(
            tx,
            enabled.clone(),
            keep_frost_net::KeySpendPolicy::from_addresses(&[to.into()], 100_000, 1_000).unwrap(),
            keep_frost_net::KeySpendWindow::daily(150_000),
        );

        assert!(!policy.approve_key_path_spend(&spend_session(&other, 0)));
        enabled.store(false, Ordering::SeqCst);
        assert!(!policy.approve_key_path_spend(&spend_session(&script, 0)));
        enabled.store(true, Ordering::SeqCst);
        // The kill switch refused before the window was charged, so this fits.
        assert!(policy.approve_key_path_spend(&spend_session(&script, 0)));
        // A second transaction would take the day past 150 000 sats.
        assert!(!policy.approve_key_path_spend(&spend_session(&script, 1)));

        let decisions: Vec<bool> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|e| match e {
                Event::Log { success, .. } => success,
                _ => panic!("unexpected event"),
            })
            .collect();
        assert_eq!(decisions, [false, false, true, false]);

        let refusing = refusing(broadcast::channel(1).0, enabled);
        assert!(!refusing.approve_key_path_spend(&spend_session(&script, 0)));
    }

    #[test]
    fn pre_sign_respects_kill_switch() {
        let (tx, mut rx) = broadcast::channel(8);
        let enabled = Arc::new(AtomicBool::new(true));
        let policy = refusing(tx, enabled.clone());

        assert!(policy.pre_sign(&session()).is_ok());
        enabled.store(false, Ordering::SeqCst);
        assert!(policy.pre_sign(&session()).is_err());

        // Each decision is streamed for observability (co-signing, then refused).
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn a_refused_sign_request_names_the_app() {
        let (events, mut rx) = broadcast::channel(4);
        let callbacks = WebCallbacks {
            events,
            approvals: Arc::default(),
            signing_enabled: Some(Arc::new(AtomicBool::new(false))),
        };
        let result = callbacks.request_approval(ApprovalRequest {
            app_pubkey: nostr_sdk::Keys::generate().public_key(),
            app_name: "Notes".into(),
            method: "sign_event".into(),
            event_kind: None,
            event_content: None,
            requested_permissions: None,
            http_auth: None,
        });
        assert!(!result.approved);
        match rx.try_recv().unwrap() {
            Event::Log { app, success, .. } => {
                assert_eq!(app, "Notes");
                assert!(!success);
            }
            _ => panic!("expected a log event"),
        }
    }

    #[test]
    fn approve_ecdh_respects_kill_switch() {
        let (tx, _rx) = broadcast::channel(8);
        let enabled = Arc::new(AtomicBool::new(true));
        let policy = refusing(tx, enabled.clone());
        let peer = nostr_sdk::Keys::generate().public_key();
        assert!(policy.approve_ecdh(&peer).is_ok());
        enabled.store(false, Ordering::SeqCst);
        assert!(policy.approve_ecdh(&peer).is_err());
    }

    #[test]
    fn await_decision_fails_closed() {
        // Explicit approval and rejection pass through.
        let (tx, rx) = channel();
        tx.send(true).unwrap();
        assert!(await_decision(&rx, Duration::from_secs(1)));
        let (tx, rx) = channel();
        tx.send(false).unwrap();
        assert!(!await_decision(&rx, Duration::from_secs(1)));

        // Timeout with no decision denies.
        let (_tx, rx) = channel::<bool>();
        assert!(!await_decision(&rx, Duration::from_millis(10)));

        // A dropped sender (no decision possible) denies.
        let (tx, rx) = channel::<bool>();
        drop(tx);
        assert!(!await_decision(&rx, Duration::from_secs(1)));
    }
}
