// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

mod approver;
mod audit;
mod clock_floor;
mod dkg;
mod error;
mod network;
mod nip46;
mod nip46_ratelimit;
mod nip55;
mod nip55_audit;
mod nip55_caller;
mod nip55_decision;
mod nip55_policy;
mod nip55_ratelimit;
mod persistence;
mod policy;
mod psbt;
mod signing_policy;
mod storage;
mod storage_integrity;
mod types;
mod velocity;
mod warden_auth;

pub use approver::{
    ApprovalField, ApprovalRequest, ApproverCallbacks, ApproverEvent, ApproverHandler,
    ApproverStatus, PairingStart,
};
pub use audit::{
    AuditEntry, AuditEventType, AuditLog, AuditStorage, SigningAuditEntry, SigningAuditLog,
    SigningAuditStorage, SigningDecision, SigningRequestType,
};
pub use dkg::{DkgProgressCallback, DkgResult};
pub use error::{BunkerDiscardRefusal, KeepMobileError};
pub use nip46::{
    parse_bunker_url, BunkerApprovalRequest, BunkerCallbacks, BunkerHandler, BunkerLogEvent,
    BunkerStatus, ParsedBunkerUrl,
};
pub use nip55::{Nip55Handler, Nip55Request, Nip55RequestType, Nip55Response};
pub use nip55_decision::{
    nip55_needs_biometric, Nip55DecisionInputs, Nip55Outcome, Nip55VelocityCheck,
};
pub use policy::{PolicyDecision, PolicyFault, PolicyInfo, PolicyStatus, TransactionContext};
pub use psbt::{PsbtInfo, PsbtInputSighash, PsbtOutputInfo, PsbtParser};
pub use signing_policy::{
    assess_signing_risk, evaluate_sign_policy, evaluate_sign_policy_selection, is_sensitive_kind,
    sensitive_kind_warning, AutoSignDecision, PolicyMode, SignPolicyEvaluation,
    SignPolicySelection, SigningAuthLevel, SigningRateLimiter, SigningRequestContext,
    SigningRiskAssessment, SigningRiskFactor, StorageRead, UsageStats,
};
pub use storage::{
    PendingShareInfo, QuarantineDiscard, SecureStorage, ShareInfo, ShareMetadataInfo, ShareProbe,
    ShareRegistryRead, ShareStoreStatus, StoredShareInfo, UnreadableShareRemoval,
};
pub use types::{
    AnnouncedXpubInfo, BackupDescriptorGaps, BackupInfo, ConnectionStatus, DescriptorProposal,
    DeviceRegistrationInfo, DkgConfig, DkgParticipant, DkgProgressUpdate, FrostGenerationResult,
    GeneratedShareInfo, KeepLiveState, KeyHealthStatusInfo, PeerInfo, PeerStatus,
    RecoveryTierConfig, RelayHealth, RelayHealthStatus, RosterVerification, SignRequest,
    SignRequestMetadata, SpendOutput, SpendSummary, ThresholdConfig, WalletDescriptorInfo,
    WalletDescriptorVersionInfo, WalletDescriptorVersions,
};
pub use warden_auth::WardenGovernance;

#[uniffi::export]
pub fn format_timestamp(ts: i64) -> String {
    keep_core::display::format_timestamp(ts)
}

#[uniffi::export]
pub fn format_timestamp_detailed(ts: i64) -> String {
    keep_core::display::format_timestamp_detailed(ts)
}

#[uniffi::export]
pub fn truncate_str(s: String, prefix_len: u32, suffix_len: u32) -> String {
    keep_core::display::truncate_str(&s, prefix_len as usize, suffix_len as usize)
}

#[uniffi::export]
pub fn is_hex_64(value: String) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Assemble the coordinator's DKG roster in Rust: index 1 is the coordinator,
/// each collected joiner subkey takes index i+2 in scan order (§4). Rejects a
/// malformed or duplicated subkey before it reaches the wire. The roster-assembly
/// policy lives here, not in the setup UI, so there is one authority on how
/// indices map to keys.
#[uniffi::export]
pub fn frost_assemble_roster(
    coordinator_pubkey: String,
    joiner_pubkeys: Vec<String>,
) -> Result<Vec<DkgParticipant>, KeepMobileError> {
    dkg::assemble_roster(&coordinator_pubkey, &joiner_pubkeys)
}

/// Validate a finalized roster with the same checks `frost_run_dkg` applies
/// (index range/uniqueness, duplicate-pubkey rejection, threshold/participant
/// bounds), resolve this device's index by matching `our_pubkey`, and return a
/// human-comparable fingerprint of the canonical `frost_group_id`. The setup UI
/// renders this fingerprint instead of recomputing its own digest, so the value
/// read aloud out of band cannot drift from the id the run actually uses.
#[uniffi::export]
pub fn frost_verify_roster(
    group_name: String,
    threshold: u16,
    participants: u16,
    roster: Vec<DkgParticipant>,
    our_pubkey: String,
) -> Result<RosterVerification, KeepMobileError> {
    dkg::verify_roster(&group_name, threshold, participants, &roster, &our_pubkey)
}

#[uniffi::export]
pub fn hex_to_npub(hex: String) -> Option<String> {
    use nostr_sdk::prelude::{PublicKey, ToBech32};
    PublicKey::from_hex(&hex)
        .ok()
        .and_then(|pk| pk.to_bech32().ok())
}

#[uniffi::export]
pub fn format_pubkey_display(pubkey: String) -> String {
    let bech32 = hex_to_npub(pubkey.clone()).unwrap_or(pubkey);
    keep_core::display::truncate_str(&bech32, 12, 8)
}

#[uniffi::export]
pub fn format_event_id_display(event_id: String, relay_url: Option<String>) -> String {
    use nostr_sdk::prelude::{EventId, Nip19Event, RelayUrl, ToBech32};
    let nevent = EventId::from_hex(&event_id).ok().and_then(|id| {
        let mut ev = Nip19Event::new(id);
        if let Some(url) = relay_url.and_then(|r| RelayUrl::parse(&r).ok()) {
            ev = ev.relays(vec![url]);
        }
        ev.to_bech32().ok()
    });
    let display = nevent.unwrap_or(event_id);
    keep_core::display::truncate_str(&display, 12, 8)
}

#[uniffi::export]
pub fn is_valid_nsec_format(nsec: String) -> bool {
    use nostr_sdk::prelude::{FromBech32, SecretKey};
    SecretKey::from_bech32(&nsec).is_ok()
}

#[uniffi::export]
pub fn backup_min_passphrase_length() -> u32 {
    keep_core::backup::MIN_PASSPHRASE_LEN as u32
}

#[uniffi::export]
pub fn nip55_max_batch_size() -> u32 {
    nip55::MAX_BATCH_SIZE as u32
}

#[uniffi::export]
pub fn recover_nsec(
    share_data: Vec<String>,
    passphrases: Vec<String>,
    expected_group_pubkey: Option<Vec<u8>>,
) -> Result<String, KeepMobileError> {
    use zeroize::Zeroize;

    let group_pk = expected_group_pubkey
        .as_ref()
        .map(|v| {
            <[u8; 32]>::try_from(v.as_slice()).map_err(|_| KeepMobileError::InvalidInput {
                msg: "expected_group_pubkey must be 32 bytes".into(),
            })
        })
        .transpose()?;

    let result = keep_core::frost::recover_nsec(&share_data, &passphrases, group_pk.as_ref());

    let mut share_data = share_data;
    let mut passphrases = passphrases;
    for s in &mut share_data {
        s.zeroize();
    }
    for p in &mut passphrases {
        p.zeroize();
    }

    result
        .map(|z| z.to_string())
        .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })
}

#[uniffi::export]
pub fn is_valid_bech32_char(c: String) -> bool {
    const BECH32_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    c.len() == 1
        && c.chars()
            .next()
            .is_some_and(|ch| BECH32_CHARSET.contains(ch))
}

#[uniffi::export]
pub fn generate_animated_frames(
    bech32_data: String,
    max_bytes: u32,
) -> Result<Vec<String>, KeepMobileError> {
    let export = keep_core::frost::ShareExport::from_bech32(&bech32_data)
        .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;
    let max = (max_bytes as usize).max(50);
    export
        .to_animated_frames(max)
        .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })
}

#[uniffi::export]
pub fn reassemble_animated_frames(frames: Vec<String>) -> Result<String, KeepMobileError> {
    let export = keep_core::frost::ShareExport::from_animated_frames(&frames)
        .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;
    export
        .to_bech32()
        .or_else(|e| {
            tracing::warn!("bech32 encoding failed, falling back to JSON: {e}");
            export.to_json()
        })
        .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })
}

use keep_core::frost::{
    ShareExport, ShareMetadata, SharePackage, ThresholdConfig as CoreThresholdConfig, TrustedDealer,
};
use keep_frost_net::{KfpNode, KfpNodeEvent, SessionInfo, SigningHooks};
use network::{convert_peer_status, parse_loopback_proxy, validate_hex_pubkey};
use policy::{PolicyBundle, PolicyEvaluator, POLICY_PUBKEY_LEN};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};
use velocity::VelocityTracker;
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

fn init_logging() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;

        #[cfg(target_os = "android")]
        let _ = tracing_subscriber::registry()
            .with(tracing_android::layer("KeepRust").unwrap())
            .try_init();

        #[cfg(not(target_os = "android"))]
        let _ = tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer())
            .try_init();
    });
}

/// Builds the approval-facing request from a coordination session.
///
/// The label is carried across so the prompt is not an unlabelled hash. Whether
/// it can be trusted depends entirely on [`SignRequest::type_verified`], and the
/// two cases must not be conflated.
///
/// When that flag is false the label is **requester-supplied and not bound to
/// the signed bytes**, so a peer can relabel a sighash as anything it likes. It
/// is then a hint about what the requester claims, never proof of what the bytes
/// are, and nothing may treat it as the domain discriminator. That is the common
/// case today, because the hooks that would require a structured body do not run
/// here: installing hooks replaces the set rather than composing with it, so this
/// crate's hooks are the only pre-sign policy on mobile.
///
/// When it is true the label was proven against the signed bytes, and it is one
/// of exactly two known constants. What that proves is narrow and worth stating
/// so surfaces do not overclaim: it establishes the *domain* of the bytes, not
/// their contents. A verified Bitcoin sighash means these bytes really are a
/// taproot key-spend sighash for the supplied transaction. It does not mean the
/// transaction spends what the user expects, to whom they expect, or that the
/// prevout scripts belong to this group. Wording that reads as a blanket
/// "verified" would claim far more than was checked.
///
/// Because it reaches a prompt and a notification, it goes through the same
/// sanitizer every other adversary-authored prompt field in this codebase uses,
/// which strips control characters and bidi overrides and caps the length. A
/// newline here would otherwise render as extra lines in the notification body,
/// and a right-to-left override would let the requester rewrite the text around
/// it.
///
/// The requester index is authenticated: it is resolved from the signature-
/// verified sender rather than taken from the payload, so a peer cannot claim
/// another peer's index.
///
/// `metadata` is filled only from a structured payload, which the responder
/// has recomputed against the signed bytes before this runs, and for a Bitcoin
/// spend only under a flag that commits to every output and input amount. See
/// `request_metadata`. `network` names the account's network, for showing
/// outputs as addresses.
fn sign_request_from_session(
    session: &keep_frost_net::SessionInfo,
    network: Option<bitcoin::Network>,
) -> SignRequest {
    let metadata = request_metadata(session, network);
    SignRequest {
        id: hex::encode(session.session_id),
        session_id: session.session_id.to_vec(),
        message_type: keep_nip46::handler::sanitize_prompt_field(
            &session.message_type,
            MESSAGE_TYPE_DISPLAY_MAX,
        ),
        // A structured body present here has already been checked: the responder
        // recomputes the digest that body produces and refuses the request when
        // it does not equal the bytes being signed, before this hook runs. An
        // unknown label with a body attached is refused outright. So a payload
        // surviving to this point means the label matches the content, and its
        // absence means nothing verified it.
        type_verified: session.structured_payload.is_some(),
        message_preview: hex::encode(&session.message[..session.message.len().min(8)]),
        from_peer: session.requester,
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        needs_fresh_auth: !metadata.as_ref().is_some_and(|m| {
            session.structured_payload.is_some()
                && m.spend.is_none()
                && m.event_kind
                    .is_some_and(|kind| !needs_fresh_auth_kind(kind))
        }),
        metadata,
    }
}

/// A Nostr event kind that is sensitive, or that moves or authorizes value:
/// NIP-47 wallet requests, the NIP-60 wallet and its tokens, NIP-61 nutzaps and
/// nutzap info, NIP-46 messages, Blossom authorization, and NIP-09 deletions
/// and NIP-62 requests to vanish, which can delete wallet tokens. Their content
/// is often encrypted, so the prompt cannot show what they do.
fn needs_fresh_auth_kind(kind: u32) -> bool {
    is_sensitive_kind(kind)
        || matches!(
            kind,
            5 | 62 | 7374 | 7375 | 7376 | 9321 | 10019 | 17375 | 23194 | 24133 | 24242
        )
}

/// What the request signs, from its structured body. Present only with one:
/// the responder has recomputed the signed bytes from that body before this
/// runs and refused the request on a mismatch, so each field here is what the
/// signature covers rather than what the requester claims.
fn request_metadata(
    session: &keep_frost_net::SessionInfo,
    network: Option<bitcoin::Network>,
) -> Option<SignRequestMetadata> {
    let payload = session.structured_payload.as_deref()?;
    match session.message_type.as_str() {
        keep_frost_net::MSG_TYPE_NOSTR_EVENT => {
            let event: keep_frost_net::NostrEventPayload = serde_json::from_slice(payload).ok()?;
            Some(SignRequestMetadata {
                event_kind: Some(u32::from(event.kind)),
                content_preview: Some(keep_nip46::handler::sanitize_prompt_field(
                    &event.content,
                    CONTENT_PREVIEW_DISPLAY_MAX,
                )),
                amount_sats: None,
                destination: None,
                spend: None,
            })
        }
        keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH => {
            // Refused for a flag that leaves outputs or input amounts open, so
            // nothing is shown that the signature does not fix.
            let spend = keep_frost_net::CommittedSpend::from_payload(payload).ok()?;
            let outputs: Vec<SpendOutput> = spend
                .outputs
                .iter()
                .map(|out| SpendOutput {
                    amount_sats: out.value.to_sat(),
                    address: network.and_then(|network| {
                        bitcoin::Address::from_script(&out.script_pubkey, network)
                            .ok()
                            .map(|address| address.to_string())
                    }),
                    script_hex: hex::encode(out.script_pubkey.as_bytes()),
                })
                .collect();
            // The single-amount fields stay empty even for one output: a prompt
            // that renders them shows "N sats to X" without the fee, so a spend
            // paying a little and leaving the rest of a large input to miners
            // would read as a small payment.
            Some(SignRequestMetadata {
                event_kind: None,
                content_preview: None,
                amount_sats: None,
                destination: None,
                spend: Some(SpendSummary {
                    outputs,
                    consumed_sats: spend.consumed.to_sat(),
                    fee_sats: spend.fee.to_sat(),
                }),
            })
        }
        _ => None,
    }
}

/// The prompt for a co-sign request, with a Bitcoin request's addresses on
/// the group's descriptor network. Only a Bitcoin request reads storage.
fn prompt_for(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey: &[u8; 32],
    session: &keep_frost_net::SessionInfo,
) -> SignRequest {
    let network = (session.message_type == keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH)
        .then(|| descriptor_network(storage, group_pubkey))
        .flatten();
    sign_request_from_session(session, network)
}

/// The network named by the account's wallet descriptor, if it has one.
fn descriptor_network(
    storage: &Arc<dyn SecureStorage>,
    group_pubkey: &[u8; 32],
) -> Option<bitcoin::Network> {
    let descriptor = persistence::load_descriptor(storage, &hex::encode(group_pubkey)).ok()?;
    keep_bitcoin::parse_network(&descriptor.network).ok()
}

/// Display cap for a Nostr event's content, matching the NIP-46 prompt's.
const CONTENT_PREVIEW_DISPLAY_MAX: usize = 256;

/// Display cap for the requester-supplied label, matching the method-name cap
/// used for the other short prompt field in this codebase. The wire validator
/// already bounds it, but that bound lives in another crate and does not apply
/// to a session built by any other route.
const MESSAGE_TYPE_DISPLAY_MAX: usize = 32;

const MAX_PENDING_REQUESTS: usize = 100;
const SIGNING_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_IMPORT_DATA_SIZE: usize = 64 * 1024;
const MAX_STORED_SHARES: usize = 100;
const MAX_PRE_APPROVED_HASHES: usize = 100;
const PRE_APPROVAL_TTL: Duration = Duration::from_secs(300);
const MAX_SHARE_NAME_LENGTH: usize = 64;

/// A character that changes how an account name renders without showing:
/// everything the approver hides, every space but U+0020, private-use code
/// points and the braille blank. ZWJ and ZWNJ stay, as emoji sequences and
/// several scripts need them and they reorder nothing, and so do the emoji
/// presentation selectors.
fn is_hidden_in_name(c: char) -> bool {
    match c {
        c if is_blank_in_name(c) => false,
        _ => {
            keep_approval::approver::is_hidden(c)
                || c.is_whitespace()
                || matches!(
                    c,
                    '\u{2800}'
                        | '\u{E000}'..='\u{F8FF}'
                        | '\u{F0000}'..='\u{FFFFD}'
                        | '\u{100000}'..='\u{10FFFD}'
                )
        }
    }
}

/// A character a name may hold that shows nothing on its own, so a name made
/// only of these renders blank.
fn is_blank_in_name(c: char) -> bool {
    matches!(c, ' ' | '\u{200C}' | '\u{200D}' | '\u{FE0E}' | '\u{FE0F}')
}

fn recovered_name(name: &str, group_pubkey_hex: &str) -> String {
    cleaned_name(name, || fallback_name("Recovered", group_pubkey_hex))
}

/// A stored name as the switcher shows it. Names saved before names were
/// checked may hold hidden characters, and a valid name comes back unchanged.
fn shown_name(name: &str, group_pubkey: &[u8]) -> String {
    cleaned_name(name, || {
        fallback_name("Account", &hex::encode(group_pubkey))
    })
}

fn fallback_name(label: &str, group_pubkey_hex: &str) -> String {
    let prefix: String = group_pubkey_hex
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(8)
        .collect();
    if prefix.is_empty() {
        label.to_string()
    } else {
        format!("{label} {prefix}")
    }
}

/// A name from a backup or a stash written before names were checked, made
/// valid rather than refused: refusing would strand the account it labels.
fn cleaned_name(name: &str, fallback: impl FnOnce() -> String) -> String {
    let kept: String = name
        .chars()
        .filter(|c| !is_hidden_in_name(*c))
        .take(MAX_SHARE_NAME_LENGTH)
        .collect();
    let trimmed = kept.trim();
    if trimmed.chars().all(is_blank_in_name) {
        fallback()
    } else {
        trimmed.to_string()
    }
}

type PreApprovedHashes =
    Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], std::time::Instant>>>;

fn lock_pre_approved(
    hashes: &PreApprovedHashes,
) -> std::sync::MutexGuard<'_, std::collections::HashMap<[u8; 32], std::time::Instant>> {
    let now = std::time::Instant::now();
    let mut guard = hashes.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, &mut inserted| now.duration_since(inserted) < PRE_APPROVAL_TTL);
    guard
}

/// This node's own sign requests still running, by the SHA-256 of the message,
/// with how many identical requests are running at once.
type OwnRequestsInFlight = Arc<std::sync::Mutex<HashMap<[u8; 32], usize>>>;

fn message_hash(message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(message).into()
}

/// Record a pre-approval for `message`, evicting the oldest at the cap.
fn insert_pre_approval(hashes: &PreApprovedHashes, message: &[u8]) {
    let hash = message_hash(message);
    let now = std::time::Instant::now();
    let mut guard = lock_pre_approved(hashes);
    if guard.len() >= MAX_PRE_APPROVED_HASHES && !guard.contains_key(&hash) {
        if let Some(&oldest) = guard.iter().min_by_key(|(_, &t)| t).map(|(k, _)| k) {
            guard.remove(&oldest);
        }
    }
    guard.insert(hash, now);
}

/// Spend the pre-approval recorded for `message`, if there is one.
fn consume_pre_approval(hashes: &PreApprovedHashes, message: &[u8]) -> bool {
    lock_pre_approved(hashes)
        .remove(&message_hash(message))
        .is_some()
}

/// Marks `message` as this node's own request for as long as it is held, so
/// [`MobileSigningHooks::pre_sign`] lets every failover attempt of it through
/// without a prompt. Hold it only once the request's approval is claimed: the
/// NIP-55 sign path spends the event's pre-approval first and refuses an event
/// that has none.
pub(crate) struct OwnRequestGuard {
    in_flight: OwnRequestsInFlight,
    key: [u8; 32],
}

impl OwnRequestGuard {
    pub(crate) fn hold(in_flight: &OwnRequestsInFlight, message: &[u8]) -> Self {
        let key = message_hash(message);
        *in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert(0) += 1;
        Self {
            in_flight: Arc::clone(in_flight),
            key,
        }
    }
}

impl Drop for OwnRequestGuard {
    fn drop(&mut self) {
        let mut in_flight = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = in_flight.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                in_flight.remove(&self.key);
            }
        }
    }
}

const POLICY_STORAGE_KEY: &str = "__keep_policy_v1";
const VELOCITY_STORAGE_KEY: &str = "__keep_velocity_v1";
const TRUSTED_WARDENS_KEY: &str = "__keep_trusted_wardens_v1";
const CLOCK_FLOOR_STORAGE_KEY: &str = "__keep_clock_floor_v1";
pub(crate) const POLICY_HIGH_WATER_STORAGE_KEY: &str = "__keep_policy_high_water_v1";

/// Serializes the policy high-water mark's read-modify-write across the
/// process, as `FLOOR_LOCK` does the time floor's. Innermost: taken under the
/// policy lock, and nothing is taken while it is held.
static HIGH_WATER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The fault a time-floor error stands for. A corrupt record will not clear, so
/// it is the fault that is not retried and that says deleting the policy is the
/// way out; reporting it as unreadable would tell the caller to wait. A failed
/// read may clear, so it stays the retried one.
///
/// Sound only because `floor_now` produces `InvalidPolicy` for a corrupt record
/// and nothing else: storage errors are passed through `floor_storage_error`
/// on the way out, so a storage implementation returning that variant cannot be
/// read as corruption and turn a transient fault into one that is never retried.
fn floor_fault(e: &KeepMobileError) -> PolicyFault {
    match e {
        KeepMobileError::InvalidPolicy { .. } => PolicyFault::ClockUntrusted,
        _ => PolicyFault::Unreadable,
    }
}

/// A storage error reaching the time floor, with `InvalidPolicy` taken out of
/// it. That variant is how `floor_now` says a record is corrupt, and the storage
/// error type admits any variant, so one coming from storage is restated as the
/// read failure it is.
fn floor_storage_error(e: KeepMobileError) -> KeepMobileError {
    match e {
        KeepMobileError::InvalidPolicy { .. } => KeepMobileError::StorageError {
            msg: "The time floor could not be read or written".into(),
        },
        other => other,
    }
}

/// Serializes the time floor's read-modify-write across the whole process.
///
/// Process-wide rather than per instance because the record is: two instances
/// on the same storage would each hold their own lock and still race the load
/// and the store, and the later store would erase the other's advance. Taken
/// before any policy lock and never while one is held. It cannot cover another
/// process, which would need a lock in the storage itself.
static FLOOR_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serializes every authorized change to the warden set and the policy across
/// the process, so two instances on the same storage cannot both read one
/// epoch and both spend it. Taken before the floor lock and the policy lock.
static GOVERNANCE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
const CERT_PINS_STORAGE_KEY: &str = "__keep_cert_pins_v1";
const DESCRIPTOR_INDEX_KEY: &str = "__keep_descriptor_index_v1";
const DESCRIPTOR_KEY_PREFIX: &str = "__keep_descriptor_";
/// Per group, the descriptor versions a later version replaced, so the wallet
/// chains they are on stay known after the group moves on.
const DESCRIPTOR_HISTORY_KEY_PREFIX: &str = "__keep_descriptor_history_v1_";
/// The groups that have a descriptor history record.
const DESCRIPTOR_HISTORY_INDEX_KEY: &str = "__keep_descriptor_history_index_v1";
const HEALTH_STATUS_INDEX_KEY: &str = "__keep_health_index_v1";
const HEALTH_STATUS_KEY_PREFIX: &str = "__keep_health_";
const RELAY_CONFIG_KEY_PREFIX: &str = "__keep_relay_config_";
const RELAY_CONFIG_GLOBAL_KEY: &str = "__keep_relay_config_global";
const PROXY_CONFIG_STORAGE_KEY: &str = "__keep_proxy_config_v1";
const STRICT_PIN_CONFIG_STORAGE_KEY: &str = "__keep_strict_pin_config_v1";
const PIN_HOLDS_STORAGE_KEY: &str = "__keep_cert_pin_holds_v1";
const PIN_STORE_STORAGE_KEY: &str = "__keep_cert_pin_store_v2";
const BUNKER_CONFIG_STORAGE_KEY: &str = "__keep_bunker_config_v1";
/// The groups whose share was deleted while the shares held could not be
/// read, so their bunker state is still to be erased.
const BUNKER_ERASE_PENDING_KEY: &str = "__keep_bunker_erase_pending_v1";
/// The group the bunker record from before per-account state moved to.
const BUNKER_LEGACY_OWNER_KEY: &str = "__keep_bunker_legacy_owner_v1";
/// The groups whose bunker state was erased while the bunker record from
/// before per-account state was still to move and might have gone to them,
/// so it is discarded rather than moved to any of them.
const BUNKER_OLD_RECORD_DISOWNED_KEY: &str = "__keep_bunker_old_record_disowned_v1";
/// The marks from before per-account state `adopt_legacy_bunker_marks` has
/// still to apply, and the accounts still to apply them to.
const BUNKER_LEGACY_MARKS_KEY: &str = "__keep_bunker_legacy_marks_pending_v1";
/// The clients each account's revokes asked to cut off that may not be cut
/// off yet, which every start of that account applies before it serves.
const BUNKER_REVOKE_PENDING_KEY: &str = "__keep_bunker_revoke_pending_v1";
const KILL_SWITCH_STORAGE_KEY: &str = "__keep_kill_switch_v1";
/// Non-sensitive pending-DKG marker (name/group/protection). Under the `__keep_`
/// metadata namespace so it reads without a vault unlock.
const DKG_PENDING_MARKER_KEY: &str = "__keep_dkg_pending_v1";
/// Sensitive pending-DKG secret (share export + ephemeral passphrase). The
/// platform routes this reserved key to a dedicated auth-gated (`requireUserAuth`)
/// alias, so it is not app-uid-readable at rest and loading it costs a vault unlock.
const DKG_PENDING_SECRET_KEY: &str = "__keep_dkg_secret_v1";
const DESCRIPTOR_SESSION_TIMEOUT: Duration = Duration::from_secs(600);

/// Where a start's relay sockets go: through the stored proxy setting, read
/// under the start's own locks so a change made meanwhile is never missed, or
/// through the proxy the caller named.
pub(crate) enum ProxyChoice {
    Stored,
    Given(std::net::SocketAddr),
}

impl ProxyChoice {
    pub(crate) fn resolve(
        self,
        mobile: &KeepMobile,
    ) -> Result<Option<std::net::SocketAddr>, KeepMobileError> {
        match self {
            Self::Stored => mobile.pinnable_proxy(),
            Self::Given(proxy) => {
                mobile.refuse_strict_pinning_behind_proxy()?;
                Ok(Some(proxy))
            }
        }
    }
}

#[derive(uniffi::Record)]
pub struct CertificatePin {
    pub hostname: String,
    pub spki_hash: String,
}

/// Which relay hosts wait on the user for a new certificate pin.
#[derive(uniffi::Record)]
pub struct CertificatePinHolds {
    /// Hosts whose last pin the user removed.
    pub hosts: Vec<String>,
    /// Set when the pins to hold could not be read: every unpinned host is
    /// then held. A relay that fails with no pin while this is set is
    /// released by name like any other.
    pub every_unpinned_host: bool,
    /// Hosts released within the last ten minutes, which the next connection
    /// may learn a key for. A release then lapses and the host is held again.
    pub released: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct CertPinRemovalResult {
    /// Whether a pin was actually removed (false when the hash was not present).
    pub pin_removed: bool,
    /// Whether the host now has no pins left. It is then held, so no
    /// connection reaches it until the user stages a pin or releases the hold.
    pub host_now_unpinned: bool,
}

#[derive(uniffi::Record)]
pub struct RelayConfigInfo {
    pub frost_relays: Vec<String>,
    pub profile_relays: Vec<String>,
    pub bunker_relays: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct ProxyConfigInfo {
    pub enabled: bool,
    pub port: u16,
}

#[derive(uniffi::Record)]
pub struct BunkerConfigInfo {
    pub enabled: bool,
    pub authorized_clients: Vec<String>,
    /// The revision of the bunker config this was read at. It moves on every
    /// write to the config's client list or settings, as a config save, a
    /// `nostrconnect://` accept, its rollback or a revoke makes, so a save
    /// that carries one is refused with `BunkerConfigChanged` once anything
    /// was written since. A save from an older read therefore neither drops
    /// nor brings back a client, nor undoes a newer `enabled`. A save without
    /// one replaces the config as given, except that it may not take off a
    /// client the stored list holds: that is refused with
    /// `BunkerConfigChanged`, since the core may have listed the client in a
    /// pairing that spent the URL it was given.
    #[uniffi(default = None)]
    pub revision: Option<u64>,
    /// The account, as lowercase group hex, this was read for. A save that
    /// carries one is refused with `BunkerConfigChanged` once another
    /// account is active. `None` from a read with no account selected.
    #[uniffi(default = None)]
    pub account: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredShareData {
    metadata_json: String,
    key_package_bytes: Zeroizing<Vec<u8>>,
    pubkey_package_bytes: Vec<u8>,
    // Relies on SecureStorage (Android Keystore / iOS Keychain) for encryption at rest
    #[serde(default)]
    plaintext_mnemonic: Option<Zeroizing<Vec<u8>>>,
    // Defaults to Secp256k1Tr so shares written before this field existed parse unchanged.
    #[serde(default)]
    ciphersuite: keep_core::frost::Ciphersuite,
}

#[uniffi::export(with_foreign)]
pub trait HealthCallbacks: Send + Sync {
    fn on_health_check_complete(
        &self,
        responsive: Vec<u16>,
        unresponsive: Vec<u16>,
    ) -> Result<(), KeepMobileError>;
}

#[uniffi::export(with_foreign)]
pub trait DescriptorCallbacks: Send + Sync {
    fn on_proposed(&self, session_id: String) -> Result<(), KeepMobileError>;
    fn on_contribution_needed(&self, proposal: DescriptorProposal) -> Result<(), KeepMobileError>;
    fn on_contributed(&self, session_id: String, share_index: u16) -> Result<(), KeepMobileError>;
    fn on_complete(
        &self,
        session_id: String,
        external_descriptor: String,
        internal_descriptor: String,
    ) -> Result<(), KeepMobileError>;
    fn on_failed(&self, session_id: String, error: String) -> Result<(), KeepMobileError>;
    fn on_xpub_announced(
        &self,
        share_index: u16,
        xpubs: Vec<AnnouncedXpubInfo>,
    ) -> Result<(), KeepMobileError>;
}

#[uniffi::export(with_foreign)]
pub trait KeepStateCallback: Send + Sync + 'static {
    fn on_state_changed(&self, state: KeepLiveState) -> Result<(), KeepMobileError>;
}

struct MobileSigningHooks {
    request_tx: mpsc::Sender<(SessionInfo, mpsc::Sender<bool>)>,
    pre_approved_hashes: PreApprovedHashes,
    /// This node's share identifier, the `requester` of every session it starts.
    own_identifier: u16,
    own_requests_in_flight: OwnRequestsInFlight,
    /// Read on every round so the kill switch ("Signing Disabled") gates FROST
    /// co-signing too, not just the NIP-55/NIP-46 paths.
    storage: Arc<dyn SecureStorage>,
    /// Set while an engagement of the switch failed to save, so the hooks
    /// refuse as the user asked although storage still reads released.
    kill_switch_unsaved: Arc<std::sync::atomic::AtomicBool>,
}

impl MobileSigningHooks {
    /// Engaged when unsaved, stored engaged, or unreadable.
    fn kill_switch_engaged(&self) -> bool {
        self.kill_switch_unsaved
            .load(std::sync::atomic::Ordering::Acquire)
            || persistence::load_kill_switch(&self.storage, KILL_SWITCH_STORAGE_KEY).unwrap_or(true)
    }

    fn is_own_request_in_flight(&self, session: &SessionInfo) -> bool {
        session.requester == self.own_identifier
            && self
                .own_requests_in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&message_hash(&session.message))
    }

    fn consume_pre_approval(&self, message: &[u8]) -> bool {
        consume_pre_approval(&self.pre_approved_hashes, message)
    }
}

impl SigningHooks for MobileSigningHooks {
    fn pre_sign(&self, session: &SessionInfo) -> keep_frost_net::Result<()> {
        // Kill switch: when co-signing is disabled, refuse to take part in any
        // signing round, including pre-approved requests, without prompting.
        // Fail-closed (an unreadable switch is treated as engaged), mirroring
        // keep-web's bunker.
        if self.kill_switch_engaged() {
            return Err(keep_frost_net::FrostNetError::PolicyViolation(
                "co-signing is disabled".into(),
            ));
        }
        // Baseline pre-sign policy. Installing hooks replaces the set rather
        // than composing with it, so the policies that refuse an unstructured
        // request never run on this crate's node unless it invokes them
        // itself. Without this, a phone co-signer accepts message_type="raw":
        // 32 bytes with no claimed domain at all, which frost-secp256k1 signs
        // verbatim and which is therefore indistinguishable from a Bitcoin
        // sighash once signed.
        //
        // Placed before the pre-approval short-circuit for the same reason the
        // kill switch is: an approval recorded earlier must not authorise a
        // request the policy refuses now. Putting it after would let exactly
        // the requests that skip the prompt also skip the policy.
        //
        // Requiring a structured body on every request is the stronger policy
        // and is deliberately not applied here: the payload is optional at the
        // request site, so making it mandatory would refuse initiators that do
        // not attach one, and a co-signer that cannot sign reads as broken
        // rather than as protected.
        //
        // The CLI's `frost network sign` does send the raw label, so this is
        // not a label nothing produces. A refusal there is not fatal: the
        // coordinator excludes the index and fails over, and only errors when
        // this share is needed to reach threshold. A phone holding key material
        // is the right place to be stricter than the default serve policy.
        keep_frost_net::RefuseRawSignatureHooks.pre_sign(session)?;

        // Refuse anything whose *displayed* label is blank or raw, normalising
        // exactly the way the prompt does before deciding.
        //
        // Two gaps close here, and both come from the check and the display
        // disagreeing about what a label says. The policy above compares the
        // untouched string, while the prompt strips zero-width characters, so
        // a label of "raw\u{200b}" is not refused and still renders as "raw".
        // And an empty label defeats a denylist outright while rendering worse
        // than the label it evades: the surface drops a blank label entirely,
        // taking the "claimed:" qualifier with it, so the request carrying no
        // stated domain at all would show fewer warnings than one that says
        // "raw". The most dangerous request must not be the least alarming.
        let shown = keep_nip46::handler::sanitize_prompt_field(
            &session.message_type,
            MESSAGE_TYPE_DISPLAY_MAX,
        );
        let shown = shown.trim();
        if shown.is_empty() || shown.eq_ignore_ascii_case(keep_frost_net::MSG_TYPE_RAW) {
            return Err(keep_frost_net::FrostNetError::PolicyViolation(format!(
                "co-signer refuses a request whose label displays as {}: \
                 an approval prompt cannot describe what it is asking about. \
                 session_id={}, requester=share {}",
                if shown.is_empty() { "blank" } else { "raw" },
                hex::encode(session.session_id),
                session.requester
            )));
        }

        // A Bitcoin request with a body is shown with every output and its fee,
        // which needs a flag committing to all of them. Under any other flag the
        // outputs or input amounts the signature leaves open could be anything
        // when it lands, so it is refused rather than shown as a verified
        // Bitcoin request with no amounts. No producer here uses another flag.
        // Before the pre-approval short-circuit, like the checks above.
        if session.message_type == keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH {
            if let Some(payload) = session.structured_payload.as_deref() {
                keep_frost_net::CommittedSpend::from_payload(payload).map_err(|e| {
                    keep_frost_net::FrostNetError::PolicyViolation(format!(
                        "co-signer refuses a Bitcoin request it cannot describe: {e}. \
                         session_id={}, requester=share {}",
                        hex::encode(session.session_id),
                        session.requester
                    ))
                })?;
            }
        }

        // A pre-approval is a bare hash with no spend behind it, so it never
        // stands in for the prompt on a request that moves funds.
        let moves_funds = session.message_type == keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH
            || session.taproot_tweak.is_some();
        // This node's own request, whose pre-approval the NIP-55 sign path
        // claimed before sending it, is let through on every failover attempt.
        // A NIP-46 network sign of the byte-identical event while it is in
        // flight skips the second prompt too, which is accepted.
        if !moves_funds && self.is_own_request_in_flight(session) {
            return Ok(());
        }
        if !moves_funds && self.consume_pre_approval(&session.message) {
            return Ok(());
        }

        let (response_tx, mut response_rx) = mpsc::channel(1);

        // The interactive approval path runs inside the node's async message
        // handler, so a current runtime is present. We must neither block a
        // worker thread (blocking_send) nor start a nested runtime
        // (Runtime::block_on panics inside a runtime). Use block_in_place to move
        // off the worker, then drive the send + wait on the current handle.
        // INVARIANT: block_in_place panics on a current-thread runtime; the node
        // task runs on the `new_multi_thread()` runtime built in `KeepMobile::new`
        // (below), which satisfies this. Outside a runtime (no current handle),
        // fall back to a blocking send and an owned current-thread runtime.
        let result = match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let request_tx = self.request_tx.clone();
                let session = session.clone();
                tokio::task::block_in_place(|| {
                    handle.block_on(async {
                        request_tx.send((session, response_tx)).await.map_err(|_| {
                            keep_frost_net::FrostNetError::Session("Channel closed".into())
                        })?;
                        Ok::<_, keep_frost_net::FrostNetError>(
                            tokio::time::timeout(SIGNING_RESPONSE_TIMEOUT, response_rx.recv())
                                .await,
                        )
                    })
                })?
            }
            Err(_) => {
                if self
                    .request_tx
                    .blocking_send((session.clone(), response_tx))
                    .is_err()
                {
                    return Err(keep_frost_net::FrostNetError::Session(
                        "Channel closed".into(),
                    ));
                }
                let owned_rt = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .map_err(|_| keep_frost_net::FrostNetError::Session("No runtime".into()))?;
                owned_rt.block_on(async {
                    tokio::time::timeout(SIGNING_RESPONSE_TIMEOUT, response_rx.recv()).await
                })
            }
        };

        match result {
            // The switch may have been engaged while the prompt was open.
            Ok(Some(true)) if self.kill_switch_engaged() => Err(
                keep_frost_net::FrostNetError::PolicyViolation("co-signing is disabled".into()),
            ),
            Ok(Some(true)) => Ok(()),
            Ok(Some(false)) => Err(keep_frost_net::FrostNetError::Session(
                "Request rejected".into(),
            )),
            Ok(None) => Err(keep_frost_net::FrostNetError::Session("No response".into())),
            Err(_) => Err(keep_frost_net::FrostNetError::Session("Timeout".into())),
        }
    }

    fn post_sign(&self, _session: &SessionInfo, _signature: &[u8; 64]) {}

    /// The kill switch stops ECDH as it stops signing, failing closed when the
    /// switch cannot be read: a quorum of partials decrypts the group's DMs.
    fn approve_ecdh(&self, _requester: &nostr_sdk::PublicKey) -> keep_frost_net::Result<()> {
        if self.kill_switch_engaged() {
            return Err(keep_frost_net::FrostNetError::PolicyViolation(
                "co-signing is disabled".into(),
            ));
        }
        Ok(())
    }

    /// Approves only a spend whose prompt carries every output and the fee in
    /// `SignRequest.metadata.spend`, and leaves the decision to that prompt in
    /// `pre_sign`. A client must render that summary before it ships this.
    fn approve_key_path_spend(&self, session: &SessionInfo) -> bool {
        session.message_type == keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH
            && session
                .structured_payload
                .as_deref()
                .is_some_and(|p| keep_frost_net::CommittedSpend::from_payload(p).is_ok())
    }
}

/// Identity of the single in-flight `frost_run_dkg`: its run id and the cancel
/// flag the coordinator polls. Registered in `KeepMobile::dkg_active` for the
/// run's lifetime so `frost_cancel_dkg` can target it by id.
struct DkgActiveRun {
    id: u64,
    cancel: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(uniffi::Object)]
pub struct KeepMobile {
    pub(crate) node: Arc<RwLock<Option<Arc<KfpNode>>>>,
    /// Handles for the node's spawned run + event-listener tasks. Nulling the
    /// `node` Arc alone does not stop them: each task holds its own Arc clone,
    /// so the node never drops and keeps signing on the relays. Held here so
    /// invalidate_live_node can abort them.
    node_tasks: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    pub(crate) storage: Arc<dyn SecureStorage>,
    /// The persisted kill switch, mirrored for the NIP-46 bunker, whose handler
    /// reads a flag rather than storage. Seeded engaged when unreadable and
    /// written with every change, so the bunker sees a change while it runs.
    /// Only this instance's writes reach it, so one storage must back only one
    /// `KeepMobile`.
    pub(crate) kill_switch: Arc<std::sync::atomic::AtomicBool>,
    /// Held across each write of the switch and the flag together, so two
    /// writes cannot leave storage engaged and the flag released.
    kill_switch_write: std::sync::Mutex<()>,
    /// Set from the start of an engagement until a write saves, so it covers
    /// a write in flight and one that failed. Every reader of the switch
    /// treats it as engaged, as the user asked.
    pub(crate) kill_switch_unsaved: Arc<std::sync::atomic::AtomicBool>,
    pending_requests: Arc<Mutex<Vec<PendingRequest>>>,
    /// Per-group DKG signing subkey secrets minted by `frost_dkg_begin` and held
    /// in memory (never crossing the Kotlin boundary, §8) until `frost_run_dkg`
    /// consumes them. Keyed by group name. Retained after a run so the subkey
    /// stays available with the share (C1); a process restart mid-ceremony just
    /// re-runs `frost_dkg_begin`.
    dkg_subkeys: Arc<std::sync::Mutex<HashMap<String, Zeroizing<[u8; 32]>>>>,
    /// Identity + cancel flag for the single in-flight `frost_run_dkg`. Each run
    /// mints a fresh id (from `dkg_run_seq`) and its own cancel flag, registered
    /// here for its lifetime and cleared on every exit path by `DkgInFlightGuard`.
    /// `frost_cancel_dkg(run_id)` flips the flag only when `run_id` matches the
    /// active run, so a cancel issued for a run that has since finished cannot
    /// abort the next run (§8: no wiping a concurrent run).
    dkg_active: Arc<std::sync::Mutex<Option<DkgActiveRun>>>,
    /// Monotonic allocator for `dkg_active` run ids; the run id also reaches the
    /// UI via `DkgProgressUpdate::Started` so it can target its cancel.
    dkg_run_seq: Arc<std::sync::atomic::AtomicU64>,
    /// Single-flight guard: `frost_run_dkg` shares `dkg_active`/`dkg_subkeys`, so
    /// a second concurrent run would clobber the first's identity. Rejected while
    /// set; cleared on every exit path by `DkgInFlightGuard`.
    dkg_in_flight: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) runtime: tokio::runtime::Runtime,
    policy: Arc<std::sync::RwLock<PolicyEvaluator>>,
    velocity: Arc<std::sync::Mutex<Option<VelocityTracker>>>,
    descriptor_callbacks: Arc<RwLock<Option<Arc<dyn DescriptorCallbacks>>>>,
    health_callbacks: Arc<RwLock<Option<Arc<dyn HealthCallbacks>>>>,
    descriptor_networks: Arc<std::sync::Mutex<HashMap<[u8; 32], String>>>,
    pending_contributions: Arc<std::sync::Mutex<HashMap<[u8; 32], PendingContribution>>>,
    state_callback: Arc<RwLock<Option<Arc<dyn KeepStateCallback>>>>,
    state_rev: Arc<std::sync::atomic::AtomicU64>,
    pub(crate) pre_approved_hashes: PreApprovedHashes,
    /// Events the user approved for this app's own NIP-55 sign path. Only that
    /// path reads it, and the signing hooks never see it, so an approval the
    /// path did not claim cannot approve a peer's co-sign request.
    pub(crate) nip55_approvals: PreApprovedHashes,
    pub(crate) own_requests_in_flight: OwnRequestsInFlight,
    session_store_path: Arc<std::sync::Mutex<Option<String>>>,
    descriptor_write_lock: Arc<std::sync::Mutex<()>>,
    /// Advanced each time the live node is torn down, after it is gone. A
    /// running bunker holds its own copy of the share, or a handle to the old
    /// node, and the relay pins it started with, so it stops when this moves
    /// rather than signing on with a share that was deleted or switched away
    /// from, or trusting a pin that was removed.
    pub(crate) live_generation: tokio::sync::watch::Sender<u64>,
    /// Serializes every bunker start against revokes and credential
    /// rotations, whichever `BunkerHandler` each is made through: a start reads
    /// the persisted grants before it publishes its engine, and a revoke in
    /// between would be lost.
    pub(crate) bunker_start_lock: std::sync::Mutex<()>,
    /// The bunker last started, through any `BunkerHandler`, so a revoke
    /// reaches it and its clients read as live whichever instance is asked.
    pub(crate) live_bunker: std::sync::Mutex<Option<nip46::LiveBunker>>,
    /// The `nostrconnect://` accept that listed each client in
    /// `authorized_clients` and may still roll that listing back, so a
    /// rollback never removes a listing a later accept made. Written under
    /// `bunker_start_lock`, but for a failed accept handing its own listing
    /// to its rollback.
    /// Keyed by the lowercase hex group the listing was made under, then the
    /// client.
    pub(crate) nostrconnect_listings: std::sync::Mutex<nip46::NostrconnectListings>,
    pub(crate) bunker_config_lock: Arc<std::sync::Mutex<()>>,
    /// Set once the device-wide bunker record from before per-account state
    /// is fully moved, so later accesses skip the check. Written under
    /// `bunker_config_lock`.
    bunker_config_migrated: std::sync::atomic::AtomicBool,
    /// Set once the groups whose bunker state a delete left to erase are
    /// known to be none, so later accesses skip the read. Written under
    /// `bunker_config_lock`.
    bunker_erase_pending_none: std::sync::atomic::AtomicBool,
    /// What the revoke record cannot hold for this process, and what tells a
    /// start whether a revoke landed after it read the record. Taken under
    /// `bunker_config_lock`, and nothing is taken under it.
    pub(crate) revoke_retries: std::sync::Mutex<nip46::RevokeRetries>,
    /// Serializes load-modify-store of the relay config (relays + bunker
    /// permission grants) so a relay edit and an engine grant/revoke write do
    /// not clobber each other's section.
    pub(crate) relay_config_lock: Arc<std::sync::Mutex<()>>,
    /// Held across a proxy save's read, write and teardown, so two saves at
    /// once cannot both judge the setting unchanged and skip the teardown.
    proxy_config_lock: std::sync::Mutex<()>,
    /// Serializes load-modify-persist of the certificate-pin store so concurrent
    /// stage/remove/clear FFI calls and `do_initialize`'s trust-on-first-use
    /// auto-pin cannot lose each other's update (last-writer-wins).
    cert_pin_lock: Arc<std::sync::Mutex<()>>,
    /// Held hosts the user released, which a probe may learn a key for until
    /// the release lapses. Kept only in memory, see `PinReleases`.
    pin_releases: PinReleases,
    /// The relays the live node was built for, so lifting a hold on a host
    /// tears it down only when it is one of them.
    node_relays: std::sync::Mutex<Vec<String>>,
    /// Serializes the live-node lifecycle so the `(node, node_tasks)` pair is
    /// always swapped atomically. `do_initialize` (install) and
    /// `invalidate_live_node` (teardown) each hold this for their whole run, so
    /// a concurrent FFI init racing a delete/rotate cannot interleave into a
    /// node whose tasks were just aborted, or tasks pointing at a nulled node.
    node_lifecycle_lock: Arc<std::sync::Mutex<()>>,
    /// Whether an `ApproverHandler` holds this instance's approver state:
    /// two would overwrite each other's counters, request gate and anchors.
    pub(crate) approver_live: Arc<std::sync::atomic::AtomicBool>,
    /// The open approver, so a proxy change can stop it.
    pub(crate) live_approver: std::sync::Mutex<std::sync::Weak<crate::approver::ApproverHandler>>,
    /// Serializes active-share selection against deletion so the check-then-set
    /// in `set_active_share` (load a share, then mark it active) cannot
    /// interleave with a concurrent `delete_share_by_key`, which would leave the
    /// active pointer aimed at a just-deleted share. Always the outermost lock
    /// (the teardown it calls takes `node_lifecycle_lock`), so it cannot
    /// self-deadlock.
    active_share_lock: Arc<std::sync::Mutex<()>>,
    /// Held from the check that no share is listed under a group, and that the
    /// cap has room, through the write of that group's share, so two writes
    /// cannot both pass the check and the second replace the first. Setting a
    /// share aside, restoring it and discarding it take it too, so none of
    /// them lands between that check and the write. Taken inside
    /// `active_share_lock` when both are held.
    share_write_lock: Arc<std::sync::Mutex<()>>,
}

struct PendingRequest {
    info: SignRequest,
    response_tx: mpsc::Sender<bool>,
}

#[derive(Clone)]
struct PendingContribution {
    network: String,
    initiator_pubkey: nostr_sdk::PublicKey,
    created_at: std::time::Instant,
}

/// Store the verifying-share set a node learned from its members' announces
/// with the share it was learned for, after checking it against the share
/// (`complete_verifying_shares`), so later starts bind every member at once.
/// The running node keeps going; only the stored public-key package changes.
fn store_learned_verifying_shares(
    storage: &dyn SecureStorage,
    group_pubkey: &[u8; 32],
    share_index: u16,
    verifying_shares: &std::collections::BTreeMap<u16, [u8; 33]>,
) -> Result<(), KeepMobileError> {
    let invalid = |msg: String| KeepMobileError::InvalidShare { msg };
    let key = hex::encode(group_pubkey);
    let data = storage.load_share_by_key(key.clone())?;
    let mut stored: StoredShareData =
        serde_json::from_slice(&data).map_err(|e| invalid(e.to_string()))?;
    let metadata: ShareMetadata =
        serde_json::from_str(&stored.metadata_json).map_err(|e| invalid(e.to_string()))?;
    if metadata.identifier != share_index || metadata.group_pubkey != *group_pubkey {
        return Err(invalid(
            "learned verifying shares are for another share".into(),
        ));
    }
    let key_package = frost_secp256k1_tr::keys::KeyPackage::deserialize(&stored.key_package_bytes)
        .map_err(|e| invalid(format!("Invalid key package: {e}")))?;
    let pubkey_package =
        frost_secp256k1_tr::keys::PublicKeyPackage::deserialize(&stored.pubkey_package_bytes)
            .map_err(|e| invalid(format!("Invalid pubkey package: {e}")))?;
    let share = SharePackage::new(metadata.clone(), &key_package, &pubkey_package)
        .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;
    let Some(complete) = keep_core::frost::completed_pubkey_package(&share, verifying_shares)
        .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?
    else {
        return Ok(());
    };
    stored.pubkey_package_bytes = complete
        .serialize()
        .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;
    let info = storage
        .list_all_shares()
        .into_iter()
        .find(|m| m.group_pubkey == group_pubkey.to_vec() && m.identifier == share_index)
        .unwrap_or_else(|| (&metadata).into());
    let serialized = serde_json::to_vec(&stored)
        .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;
    storage.store_share_by_key(key, serialized, info)
}

struct DescriptorContext {
    callbacks: Arc<RwLock<Option<Arc<dyn DescriptorCallbacks>>>>,
    storage: Arc<dyn SecureStorage>,
    node: Arc<KfpNode>,
    networks: Arc<std::sync::Mutex<HashMap<[u8; 32], String>>>,
    pending: Arc<std::sync::Mutex<HashMap<[u8; 32], PendingContribution>>>,
}

struct StateContext {
    node: Arc<KfpNode>,
    pending: Arc<Mutex<Vec<PendingRequest>>>,
    callback: Arc<RwLock<Option<Arc<dyn KeepStateCallback>>>>,
    rev: Arc<std::sync::atomic::AtomicU64>,
    last_relays: LastRelays,
}

/// The last relay snapshot delivered to the callback. The health poll uses it
/// to avoid bumping `rev` while nothing about the relays changed.
#[derive(Default)]
struct LastRelays(std::sync::Mutex<Option<Vec<RelayHealth>>>);

impl LastRelays {
    /// Record `relays` as delivered, returning whether they differ from the
    /// last snapshot recorded.
    fn record(&self, relays: &[RelayHealth]) -> bool {
        let mut last = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.as_deref() == Some(relays) {
            return false;
        }
        *last = Some(relays.to_vec());
        true
    }
}

fn convert_relay_health(health: keep_frost_net::RelayHealth) -> RelayHealth {
    RelayHealth {
        url: health.url,
        status: match health.status {
            keep_frost_net::RelayHealthStatus::Connecting => RelayHealthStatus::Connecting,
            keep_frost_net::RelayHealthStatus::Connected => RelayHealthStatus::Connected,
            keep_frost_net::RelayHealthStatus::Offline => RelayHealthStatus::Offline,
        },
        last_connected_ms: health.last_connected_ms,
        rtt_ms: health.rtt_ms,
    }
}

impl StateContext {
    async fn relay_snapshot(&self) -> Vec<RelayHealth> {
        self.node
            .relay_health()
            .await
            .into_iter()
            .map(convert_relay_health)
            .collect()
    }

    async fn push(&self, connection_status: &ConnectionStatus) {
        let Some(cb) = self.callback.read().await.clone() else {
            return;
        };
        let relays = self.relay_snapshot().await;
        self.last_relays.record(&relays);
        self.emit(cb, connection_status, relays).await;
    }

    /// Re-read pool health and push only when it differs from the last snapshot.
    async fn push_relays_if_changed(&self, connection_status: &ConnectionStatus) {
        let Some(cb) = self.callback.read().await.clone() else {
            return;
        };
        let relays = self.relay_snapshot().await;
        if !self.last_relays.record(&relays) {
            return;
        }
        self.emit(cb, connection_status, relays).await;
    }

    async fn emit(
        &self,
        cb: Arc<dyn KeepStateCallback>,
        connection_status: &ConnectionStatus,
        relays: Vec<RelayHealth>,
    ) {
        let peers: Vec<PeerInfo> = self
            .node
            .peer_status()
            .into_iter()
            .map(|(share_index, status, name, _pubkey)| PeerInfo {
                share_index,
                name,
                status: convert_peer_status(status),
            })
            .collect();

        let pending_requests: Vec<SignRequest> = {
            let guard = self.pending.lock().await;
            guard.iter().map(|r| r.info.clone()).collect()
        };

        let rev = self.rev.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;

        let state = KeepLiveState {
            rev,
            connection_status: connection_status.clone(),
            peers,
            pending_requests,
            relays,
        };

        if let Err(e) = tokio::task::spawn_blocking(move || cb.on_state_changed(state))
            .await
            .unwrap_or_else(|e| {
                Err(KeepMobileError::FrostError {
                    msg: format!("State callback task panicked: {e}"),
                })
            })
        {
            tracing::error!("State callback error: {e}");
        }
    }
}

impl From<&ShareMetadata> for ShareMetadataInfo {
    fn from(metadata: &ShareMetadata) -> Self {
        ShareMetadataInfo {
            name: shown_name(&metadata.name, &metadata.group_pubkey),
            identifier: metadata.identifier,
            threshold: metadata.threshold,
            total_shares: metadata.total_shares,
            group_pubkey: metadata.group_pubkey.to_vec(),
            did_backup: metadata.did_backup,
        }
    }
}

/// The descriptors a backup carries, and whether the index could be read. An
/// unreadable index falls back to the descriptors of the groups held here, and
/// any other group's is left out.
/// The group of every share held here, readable or not, or `None` when the
/// registry cannot be read.
fn held_groups(storage: &Arc<dyn SecureStorage>) -> Option<Vec<String>> {
    let ShareRegistryRead::Readable { shares, unreadable } = storage.read_share_registry() else {
        return None;
    };
    Some(
        shares
            .into_iter()
            .map(|meta| hex::encode(meta.group_pubkey))
            .chain(
                unreadable
                    .into_iter()
                    .filter(|key| validate_hex_pubkey(key).is_ok())
                    .map(|key| key.to_ascii_lowercase()),
            )
            .collect(),
    )
}

/// The relay config that stands in for one of `group`'s that cannot be read:
/// default relays, no NIP-46 grants, and sending to and receiving from every
/// share index not held blocked, since the lost record may have blocked any of
/// them. `held` is each of the group's shares held here, as its identifier and
/// total share count. Refused when it is empty, or for a share count no group
/// can have, which only corrupt metadata carries.
fn blocking_relay_config(
    held: &[(u16, u16)],
) -> Result<persistence::StoredRelayConfig, KeepMobileError> {
    let Some(total) = held.iter().map(|&(_, total)| total).max() else {
        return Err(KeepMobileError::InvalidInput {
            msg: "no share of this group is listed".into(),
        });
    };
    if usize::from(total) > keep_frost_net::MAX_PARTICIPANTS {
        return Err(KeepMobileError::InvalidInput {
            msg: format!(
                "a share of this group claims {total} shares, over the {} a group can have",
                keep_frost_net::MAX_PARTICIPANTS
            ),
        });
    }
    Ok(persistence::StoredRelayConfig {
        frost_relays: keep_core::relay::default_frost_relays(),
        bunker_relays: keep_core::relay::default_frost_relays(),
        peer_policies: (1..=total)
            .filter(|i| !held.iter().any(|&(identifier, _)| identifier == *i))
            .map(|share_index| keep_core::relay::PeerPolicyEntry {
                share_index,
                allow_send: false,
                allow_receive: false,
            })
            .collect(),
        ..Default::default()
    })
}

/// The node's source for a group's stored wallet versions, read from `storage`
/// on each request: every version this device stored, the ones a later
/// version replaced and the latest, so the node knows each of their chains.
/// A record that cannot be read reports the store as unavailable, which leaves
/// the node on the chains it last read.
fn wallet_descriptor_source(
    storage: Arc<dyn SecureStorage>,
) -> keep_frost_net::WalletDescriptorSource {
    Arc::new(move |group: &[u8; 32]| {
        let versions = persistence::load_descriptor_versions(&storage, &hex::encode(group))
            .map_err(|e| {
                tracing::warn!("Cannot read the stored wallet versions: {e}");
                keep_frost_net::DescriptorLookupUnavailable
            })?;
        Ok(versions
            .into_iter()
            .map(|d| keep_core::wallet::WalletDescriptor {
                group_pubkey: *group,
                external_descriptor: d.external_descriptor,
                internal_descriptor: d.internal_descriptor,
                network: d.network,
                created_at: d.created_at,
                device_registrations: Vec::new(),
                policy_hash: [0; 32],
                version: d.version,
                previous_descriptor_hash: None,
                policy: None,
            })
            .collect())
    })
}

/// Every stored version of each group's descriptor, oldest first within a
/// group, as a core vault backs up its versions, so a restore here or on a
/// vault keeps the chains of replaced versions. An app that keeps only the
/// latest restores them in order and ends on the latest. A group whose
/// replaced versions cannot be read is backed up with its latest alone and
/// reported unreadable.
fn descriptors_for_backup(
    storage: &Arc<dyn SecureStorage>,
    held: Vec<String>,
) -> (persistence::DescriptorLoad, bool) {
    // The writers' lock, so each group's latest and its replaced versions are
    // read as one snapshot that no save lands between.
    let _index_lock = persistence::descriptor_index_lock();
    let (latest, index_unreadable) = match persistence::load_descriptors(storage) {
        Ok(load) => (load, false),
        Err(e) => {
            tracing::warn!(
                "Descriptor index unreadable, backing up the descriptors of held groups only: {e}"
            );
            (
                persistence::load_listed_descriptors(
                    storage,
                    held.into_iter().collect::<std::collections::BTreeSet<_>>(),
                    true,
                ),
                true,
            )
        }
    };
    let mut load = persistence::DescriptorLoad {
        loaded: Vec::with_capacity(latest.loaded.len()),
        unreadable: latest.unreadable,
    };
    for d in latest.loaded {
        match persistence::load_descriptor_versions(storage, &d.group_pubkey) {
            Ok(mut versions) => {
                if !versions.iter().any(|v| {
                    v.version == d.version
                        && v.external_descriptor == d.external_descriptor
                        && v.internal_descriptor == d.internal_descriptor
                }) {
                    versions.push(d);
                    versions.sort_by_key(|v| v.version);
                }
                load.loaded.extend(versions)
            }
            Err(e) => {
                tracing::warn!(
                    group = %d.group_pubkey,
                    "Cannot read the replaced descriptor versions, backing up the latest only: {e}"
                );
                load.unreadable.push(d.group_pubkey.clone());
                load.loaded.push(d);
            }
        }
    }
    (load, index_unreadable)
}

#[uniffi::export]
impl KeepMobile {
    #[uniffi::constructor]
    pub fn new(storage: Arc<dyn SecureStorage>) -> Result<Self, KeepMobileError> {
        init_logging();
        keep_frost_net::install_default_crypto_provider();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| KeepMobileError::InitializationFailed {
                msg: format!("Runtime: {e}"),
            })?;

        // A read fault here must not stop the app opening: without a KeepMobile
        // there is no account switcher, no export and no kill switch, and the
        // same read faults on every launch. The counters are left unknown, which
        // refuses the rules that consult them, rather than read as empty.
        let velocity = match persistence::load_velocity(&storage) {
            Ok(velocity) => Some(velocity),
            Err(e) => {
                tracing::error!("Velocity counters unreadable, spending limits will refuse: {e}");
                None
            }
        };
        let velocity = Arc::new(std::sync::Mutex::new(velocity));

        let mut evaluator = PolicyEvaluator::new(velocity.clone());
        // Before the policy loads, so one whose wardens record was lost comes
        // back into force under its signer rather than refusing every spend.
        {
            let _governance = GOVERNANCE_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Err(e) = Self::stored_or_restored_wardens(&storage) {
                tracing::error!("Trusted wardens unreadable at startup: {e}");
            }
        }
        // The floor is consulted and not advanced here: no monotonic reading is
        // available at construction, and advancing needs one. A floor that
        // cannot be read faults the policy instead of failing construction,
        // because refusing to open the app is not better than refusing every
        // spend, and the fault is retried before each decision.
        match Self::startup_policy_now(&storage) {
            Ok(clock) => Self::load_policy_into(&storage, &mut evaluator, clock),
            Err(e) if matches!(e, KeepMobileError::InvalidPolicy { .. }) => {
                if let Ok(wardens) = persistence::load_trusted_wardens(&storage) {
                    evaluator.set_trusted_wardens(wardens);
                }
                tracing::error!(
                    "Time floor corrupt, every policy rule will refuse until the policy is deleted"
                );
                evaluator.set_policy_faulted(floor_fault(&e), None);
            }
            // Faulted only when there is a policy for the floor to protect. A
            // device with no policy record has nothing to wind the clock back
            // into, so it starts with no policy, and the floor is retried on
            // the next decision. A corrupt floor never reaches here on such a
            // device, because it is replaced instead; what does is a read that
            // did not complete.
            Err(_) => {
                // The wardens are loaded either way, because the floor is no
                // reason to lose them. With the policy left out of memory,
                // nothing re-reads them: on a device with no policy nothing is
                // faulted, and on one with a policy the retry needs the floor
                // first. Skipping them left the set empty for the life of the
                // process while the record held wardens, so deleting the policy
                // to recover from a corrupt floor ended with no trusted signer
                // and the replacement refused.
                if let Ok(wardens) = persistence::load_trusted_wardens(&storage) {
                    evaluator.set_trusted_wardens(wardens);
                }
                match persistence::load_policy_unless_missing(&storage) {
                    Err(KeepMobileError::StorageNotFound) => evaluator.clear_policy(),
                    _ => {
                        tracing::error!(
                            "Time floor unreadable, every policy rule will refuse until it is read"
                        );
                        evaluator.set_policy_faulted(PolicyFault::Unreadable, None);
                    }
                }
            }
        }

        let policy = Arc::new(std::sync::RwLock::new(evaluator));
        let kill_switch = Arc::new(std::sync::atomic::AtomicBool::new(
            persistence::load_kill_switch(&storage, KILL_SWITCH_STORAGE_KEY).unwrap_or(true),
        ));

        Ok(Self {
            node: Arc::new(RwLock::new(None)),
            node_tasks: Arc::new(std::sync::Mutex::new(Vec::new())),
            storage,
            kill_switch,
            kill_switch_write: std::sync::Mutex::new(()),
            kill_switch_unsaved: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending_requests: Arc::new(Mutex::new(Vec::new())),
            dkg_subkeys: Arc::new(std::sync::Mutex::new(HashMap::new())),
            dkg_active: Arc::new(std::sync::Mutex::new(None)),
            dkg_run_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            dkg_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            runtime,
            policy,
            velocity,
            descriptor_callbacks: Arc::new(RwLock::new(None)),
            health_callbacks: Arc::new(RwLock::new(None)),
            descriptor_networks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            pending_contributions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            state_callback: Arc::new(RwLock::new(None)),
            state_rev: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            pre_approved_hashes: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            nip55_approvals: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            own_requests_in_flight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_store_path: Arc::new(std::sync::Mutex::new(None)),
            descriptor_write_lock: Arc::new(std::sync::Mutex::new(())),
            live_generation: tokio::sync::watch::Sender::new(0),
            bunker_start_lock: std::sync::Mutex::new(()),
            live_bunker: std::sync::Mutex::new(None),
            nostrconnect_listings: std::sync::Mutex::new(HashMap::new()),
            bunker_config_lock: Arc::new(std::sync::Mutex::new(())),
            bunker_config_migrated: std::sync::atomic::AtomicBool::new(false),
            bunker_erase_pending_none: std::sync::atomic::AtomicBool::new(false),
            revoke_retries: std::sync::Mutex::new(nip46::RevokeRetries::default()),
            relay_config_lock: Arc::new(std::sync::Mutex::new(())),
            proxy_config_lock: std::sync::Mutex::new(()),
            cert_pin_lock: Arc::new(std::sync::Mutex::new(())),
            pin_releases: PinReleases::default(),
            node_relays: std::sync::Mutex::new(Vec::new()),
            node_lifecycle_lock: Arc::new(std::sync::Mutex::new(())),
            approver_live: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            live_approver: std::sync::Mutex::new(std::sync::Weak::new()),
            active_share_lock: Arc::new(std::sync::Mutex::new(())),
            share_write_lock: Arc::new(std::sync::Mutex::new(())),
        })
    }

    pub fn set_session_store_path(&self, path: String) -> Result<(), KeepMobileError> {
        if std::path::Path::new(&path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(KeepMobileError::InvalidInput {
                msg: format!("Session store path contains parent traversal: {path}"),
            });
        }
        let mut guard = self.session_store_path.lock().unwrap_or_else(|poisoned| {
            tracing::error!("session_store_path lock poisoned: {poisoned:?}");
            poisoned.into_inner()
        });
        *guard = Some(path);
        Ok(())
    }

    /// Starts the signing node through the stored loopback proxy when it is
    /// enabled. A proxy config that cannot be read is an error, never a
    /// direct start.
    pub fn initialize(&self, relays: Vec<String>) -> Result<(), KeepMobileError> {
        self.do_initialize(relays, ProxyChoice::Stored)
    }

    pub fn initialize_with_proxy(
        &self,
        relays: Vec<String>,
        proxy_host: String,
        proxy_port: u16,
    ) -> Result<(), KeepMobileError> {
        let proxy = parse_loopback_proxy(&proxy_host, proxy_port)?;
        self.do_initialize(relays, ProxyChoice::Given(proxy))
    }

    /// Import a share export. A share the registry lists under its group is
    /// never written over: an export holds nothing an attacker cannot forge
    /// for a group and index, so a copy and a forgery look the same until the
    /// stored record is read. Delete the stored share first to replace it.
    /// Share data the registry does not list, left by an interrupted write,
    /// is guarded only by the platform, as
    /// [`SecureStorage::store_share_by_key`] describes.
    pub fn import_share(
        &self,
        data: String,
        passphrase: String,
        name: String,
    ) -> Result<ShareInfo, KeepMobileError> {
        self.import_share_export(data, passphrase, name, false)
    }

    pub fn import_nsec(&self, nsec: Vec<u8>, name: String) -> Result<ShareInfo, KeepMobileError> {
        use nostr_sdk::prelude::{FromBech32, SecretKey};
        // Accept the nsec as wipeable bytes (a Kotlin ByteArray) rather than an
        // immutable String, and decode it to the secret key here so the raw hex
        // form is never handed back across the FFI to the caller.
        let nsec = Zeroizing::new(nsec);
        let nsec = std::str::from_utf8(&nsec).map_err(|_| KeepMobileError::InvalidShare {
            msg: "nsec must be valid UTF-8".into(),
        })?;
        let secret = SecretKey::from_bech32(nsec).map_err(|_| KeepMobileError::InvalidShare {
            msg: "invalid nsec".into(),
        })?;
        let hex_key = Zeroizing::new(secret.to_secret_hex());
        self.do_import_nsec(&hex_key, name, None)
    }

    pub fn generate_mnemonic(&self, word_count: u32) -> Result<Vec<u8>, KeepMobileError> {
        // Return the generated phrase as bytes so the caller (Kotlin) can hold it in a
        // wipeable ByteArray instead of an immutable String. The internal phrase is
        // zeroized on drop; only the returned bytes leave the crate.
        let mnemonic = keep_core::mnemonic::generate_mnemonic(word_count)
            .map_err(|e| KeepMobileError::InvalidInput { msg: e.to_string() })?;
        Ok(mnemonic.as_bytes().to_vec())
    }

    pub fn validate_mnemonic(&self, mnemonic: Vec<u8>) -> Result<(), KeepMobileError> {
        // Accept the mnemonic as wipeable bytes (a Kotlin ByteArray) rather than an
        // immutable String that lingers on the JVM heap.
        let mnemonic = Zeroizing::new(mnemonic);
        let mnemonic =
            std::str::from_utf8(&mnemonic).map_err(|_| KeepMobileError::InvalidInput {
                msg: "mnemonic must be valid UTF-8".into(),
            })?;
        keep_core::mnemonic::validate_mnemonic(mnemonic)
            .map_err(|e| KeepMobileError::InvalidInput { msg: e.to_string() })
    }

    pub fn create_account_from_mnemonic(
        &self,
        mnemonic: Vec<u8>,
        passphrase: String,
        name: String,
    ) -> Result<ShareInfo, KeepMobileError> {
        self.create_account_from_mnemonic_with_index(mnemonic, passphrase, name, 0)
    }

    pub fn create_account_from_mnemonic_with_index(
        &self,
        mnemonic: Vec<u8>,
        mut passphrase: String,
        name: String,
        account_index: u32,
    ) -> Result<ShareInfo, KeepMobileError> {
        Self::validate_share_name(&name)?;

        // The mnemonic arrives as wipeable bytes; borrow it as UTF-8 to derive the key
        // and keep a zeroizing copy for storage. No plaintext mnemonic String is created.
        let mnemonic = Zeroizing::new(mnemonic);
        let mnemonic_str =
            std::str::from_utf8(&mnemonic).map_err(|_| KeepMobileError::InvalidInput {
                msg: "mnemonic must be valid UTF-8".into(),
            })?;
        let mnemonic_bytes = Zeroizing::new(mnemonic.to_vec());
        let key = keep_core::nip06::derive_nostr_key(mnemonic_str, &passphrase, account_index)
            .map_err(|e| KeepMobileError::InvalidInput { msg: e.to_string() });
        passphrase.zeroize();
        let key = key?;
        let hex_key = Zeroizing::new(hex::encode(*key));
        self.do_import_nsec(&hex_key, name, Some(mnemonic_bytes))
    }

    /// Let the next co-sign request for `message` skip the prompt. A Bitcoin
    /// request is always prompted, pre-approved or not. This writes the map the
    /// signing hooks consume for peer co-sign requests, which the NIP-55 sign
    /// path never reads.
    pub fn set_signing_pre_approved(&self, message: Vec<u8>) {
        insert_pre_approval(&self.pre_approved_hashes, &message);
    }

    /// Approve a specific Nostr event (by its computed event id) for this app's
    /// own NIP-55 sign path, which claims the approval before it sends anything
    /// and refuses an event that has none. It goes in a map of its own that the
    /// signing hooks never read, so an approval the sign path did not claim
    /// never lets a peer's co-sign request for that event skip the prompt.
    pub fn pre_approve_nostr_event(&self, event_json: String) -> Result<(), KeepMobileError> {
        let event: serde_json::Value =
            serde_json::from_str(&event_json).map_err(|_| KeepMobileError::InvalidSession)?;
        crate::nip55::validate_nostr_event(&event)?;
        let event_hash = crate::nip55::compute_nostr_event_id(&event)?;
        insert_pre_approval(&self.nip55_approvals, &event_hash);
        Ok(())
    }

    pub fn clear_signing_pre_approval(&self) {
        for hashes in [&self.pre_approved_hashes, &self.nip55_approvals] {
            hashes.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    pub fn get_pending_requests(&self) -> Vec<SignRequest> {
        self.runtime.block_on(async {
            self.pending_requests
                .lock()
                .await
                .iter()
                .map(|r| r.info.clone())
                .collect()
        })
    }

    pub fn approve_request(&self, request_id: String) -> Result<(), KeepMobileError> {
        self.runtime.block_on(async {
            let mut pending = self.pending_requests.lock().await;
            let idx = pending
                .iter()
                .position(|r| r.info.id == request_id)
                .ok_or(KeepMobileError::RequestNotFound)?;

            let request = pending.remove(idx);
            let _ = request.response_tx.send(true).await;
            Ok(())
        })
    }

    pub fn reject_request(&self, request_id: String) {
        self.runtime.block_on(async {
            let mut pending = self.pending_requests.lock().await;
            if let Some(idx) = pending.iter().position(|r| r.info.id == request_id) {
                let request = pending.remove(idx);
                let _ = request.response_tx.send(false).await;
            }
        });
    }

    pub fn get_peers(&self) -> Vec<PeerInfo> {
        self.runtime.block_on(async {
            let node_guard = self.node.read().await;
            let Some(node) = node_guard.as_ref() else {
                return Vec::new();
            };

            node.peer_status()
                .into_iter()
                .map(|(share_index, status, name, _pubkey)| PeerInfo {
                    share_index,
                    name,
                    status: convert_peer_status(status),
                })
                .collect()
        })
    }

    pub fn has_share(&self) -> bool {
        self.storage.has_share()
    }

    pub fn get_share_info(&self) -> Option<ShareInfo> {
        self.storage.get_share_metadata().map(|m| ShareInfo {
            name: shown_name(&m.name, &m.group_pubkey),
            share_index: m.identifier,
            threshold: m.threshold,
            total_shares: m.total_shares,
            group_pubkey: hex::encode(&m.group_pubkey),
        })
    }

    /// Delete the legacy share. Refused while any share is set aside, since a
    /// set-aside share migrated from the legacy slot may still depend on the
    /// key this deletes.
    pub fn delete_share(&self) -> Result<(), KeepMobileError> {
        let _active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !self.storage.list_quarantined_share_keys()?.is_empty() {
            return Err(KeepMobileError::StorageError {
                msg: "A share is set aside, restore or discard it first".into(),
            });
        }
        let group = self
            .storage
            .get_share_metadata()
            .map(|meta| hex::encode(&meta.group_pubkey));
        if let Some(group) = group.as_deref() {
            self.settle_old_bunker_record_for(group, false)?;
            let kept = held_groups(&self.storage).map(|held| held.iter().any(|g| g == group));
            self.erase_bunker_state_before_delete(group, kept)?;
        }
        let result = self.storage.delete_share();
        self.invalidate_live_node();
        let erased = group.map_or(Ok(()), |group| self.erase_bunker_state_if_gone(&group));
        result.and(erased)
    }

    pub fn export_share(&self, passphrase: String) -> Result<String, KeepMobileError> {
        let passphrase = Zeroizing::new(passphrase);
        let share = self.load_share_package()?;
        let export = ShareExport::from_share(&share, &passphrase)
            .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;
        export
            .to_text()
            .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })
    }

    pub fn export_ncryptsec(&self, password: Vec<u8>) -> Result<String, KeepMobileError> {
        // Accept the password as raw bytes so the caller (Kotlin) can pass a wipeable
        // ByteArray instead of an immutable String that lingers on the JVM heap. The
        // bytes are borrowed as UTF-8 in place; no owned String copy is made here.
        let password = Zeroizing::new(password);
        let password =
            std::str::from_utf8(&password).map_err(|_| KeepMobileError::InvalidInput {
                msg: "password must be valid UTF-8".into(),
            })?;
        let share = self.load_share_package()?;

        if share.metadata.threshold != 1 || share.metadata.total_shares != 1 {
            return Err(KeepMobileError::InvalidInput {
                msg: "NIP-49 export is only supported for single-key (nsec) shares".into(),
            });
        }

        let key_package = share
            .key_package()
            .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;

        let share_bytes = Zeroizing::new(key_package.signing_share().serialize());
        let secret: Zeroizing<[u8; 32]> =
            Zeroizing::new(share_bytes.as_slice().try_into().map_err(|_| {
                KeepMobileError::EncryptionError {
                    msg: "unexpected signing share length".into(),
                }
            })?);

        keep_core::keys::nip49::encrypt(&secret, password, Some(14))
            .map_err(|e| KeepMobileError::EncryptionError { msg: e.to_string() })
    }

    /// Whether every stored share can be read, so the app can tell the person
    /// about a share that exists but cannot be read instead of showing it as
    /// absent.
    pub fn share_store_status(&self) -> ShareStoreStatus {
        match self.storage.read_share_registry() {
            ShareRegistryRead::Readable { unreadable, .. } if unreadable.is_empty() => {
                ShareStoreStatus::Readable
            }
            ShareRegistryRead::Readable { unreadable, .. } => ShareStoreStatus::SomeUnreadable {
                group_pubkeys: unreadable,
            },
            ShareRegistryRead::Unavailable => ShareStoreStatus::Unavailable,
        }
    }

    pub fn list_shares(&self) -> Vec<StoredShareInfo> {
        self.storage
            .list_all_shares()
            .into_iter()
            .filter_map(|m| self.load_stored_share_info(hex::encode(&m.group_pubkey)))
            .collect()
    }

    pub fn get_active_share(&self) -> Option<StoredShareInfo> {
        let key = self.storage.get_active_share_key()?;
        self.load_stored_share_info(key)
    }

    pub fn get_active_share_metadata(&self) -> Option<ShareMetadataInfo> {
        let key = match self.storage.read_active_share_key() {
            signing_policy::StorageRead::Found { value } => value,
            signing_policy::StorageRead::Absent => self.resolve_active_share().ok()?,
            signing_policy::StorageRead::Unavailable => return None,
        };
        // As in `load_stored_share_info`: an active-share pointer that resolves
        // but whose record is unreadable or malformed is corruption, not absence,
        // so log it rather than returning a bare `None` (#792).
        let data = match self.storage.load_share_by_key(key.clone()) {
            Ok(data) => data,
            Err(e) => {
                tracing::warn!("failed to load active share for key {key}: {e}");
                return None;
            }
        };
        let stored: StoredShareData = match serde_json::from_slice(&data) {
            Ok(stored) => stored,
            Err(e) => {
                tracing::warn!("corrupt active share data for key {key}: {e}");
                return None;
            }
        };
        let metadata: ShareMetadata = match serde_json::from_str(&stored.metadata_json) {
            Ok(metadata) => metadata,
            Err(e) => {
                tracing::warn!("corrupt active share metadata for key {key}: {e}");
                return None;
            }
        };
        Some((&metadata).into())
    }

    /// Abort the running node's tasks, drop pending sign requests, and null the
    /// live node so the next active share re-initializes a fresh node instead of
    /// leaving the stale one signing on the relays. Aborting the tasks lets them
    /// release their Arc clones, so the node drops and its share material
    /// zeroizes once the runtime finishes cancelling them.
    fn invalidate_live_node(&self) {
        // Serialize teardown against a concurrent `do_initialize` so the
        // (node, node_tasks) pair is swapped atomically. Held for the whole fn.
        let lifecycle = self
            .node_lifecycle_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.invalidate_live_node_locked(&lifecycle);
    }

    pub fn set_active_share(&self, group_pubkey: String) -> Result<(), KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;

        // Serialize the load-then-set against a concurrent delete so the active
        // pointer cannot be aimed at a share deleted in between.
        let _active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.refuse_set_aside(&group_pubkey)?;
        self.storage.load_share_by_key(group_pubkey.clone())?;
        self.storage.set_active_share_key(Some(group_pubkey))?;

        self.invalidate_live_node();

        Ok(())
    }

    pub fn delete_share_by_key(&self, group_pubkey: String) -> Result<(), KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;

        // Held for the whole delete so it cannot interleave with the
        // load-then-set in `set_active_share`.
        let _active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _write = self
            .share_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_quarantined(&group_pubkey)? {
            return Err(KeepMobileError::InvalidInput {
                msg: "This share is set aside, use discard_lost_share to destroy it".into(),
            });
        }
        let key = held_groups(&self.storage)
            .and_then(|groups| {
                groups
                    .into_iter()
                    .find(|held| held.eq_ignore_ascii_case(&group_pubkey))
            })
            .unwrap_or(group_pubkey);
        self.take_share_out(key, false).map(|_| ())
    }

    /// Set aside a share the registry lists as unreadable. Its record and key
    /// aliases are kept, it is no longer listed, loaded or importable over,
    /// and `restore_quarantined_share` puts it back. Nothing changes unless,
    /// under the locks share deletes, account switches and share writes take,
    /// the registry still lists the group unreadable and the platform either
    /// confirms its secret is lost or decrypts data that is not a usable share
    /// of the group. A secret that decrypts into a usable share is not lost,
    /// whatever its metadata, and one the platform could not probe is kept.
    pub fn remove_unreadable_share(
        &self,
        group_pubkey: String,
    ) -> Result<UnreadableShareRemoval, KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        let _active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _write = self
            .share_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = match self.storage.read_share_registry() {
            ShareRegistryRead::Unavailable => {
                return Ok(UnreadableShareRemoval::RegistryUnavailable)
            }
            ShareRegistryRead::Readable { shares, unreadable } => {
                match unreadable
                    .into_iter()
                    .find(|key| key.eq_ignore_ascii_case(&group_pubkey))
                {
                    Some(key) => key,
                    None if shares.iter().any(|m| {
                        hex::encode(&m.group_pubkey).eq_ignore_ascii_case(&group_pubkey)
                    }) =>
                    {
                        return Ok(UnreadableShareRemoval::Readable)
                    }
                    None => return Ok(UnreadableShareRemoval::Absent),
                }
            }
        };
        match self.probe_share(&key) {
            ShareProbe::Unknown => return Ok(UnreadableShareRemoval::Unverified),
            ShareProbe::Loads { data } => {
                let data = Zeroizing::new(data);
                if Self::share_package_from_record(&key, &data).is_ok() {
                    return Ok(UnreadableShareRemoval::Recoverable);
                }
            }
            ShareProbe::Lost => {}
        }
        let cleared_active_pointer = self.set_share_aside(key)?;
        Ok(UnreadableShareRemoval::Removed {
            cleared_active_pointer,
        })
    }

    /// The groups whose share `remove_unreadable_share` set aside.
    pub fn list_quarantined_shares(&self) -> Result<Vec<String>, KeepMobileError> {
        self.storage.list_quarantined_share_keys()
    }

    /// List a share set aside by `remove_unreadable_share` again. Refused while
    /// the registry cannot be read or lists a share of the same group.
    pub fn restore_quarantined_share(&self, group_pubkey: String) -> Result<(), KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        let _active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _write = self
            .share_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = self
            .quarantined_key(&group_pubkey)?
            .ok_or(KeepMobileError::StorageNotFound)?;
        match self.storage.read_share_registry() {
            ShareRegistryRead::Unavailable => Err(KeepMobileError::StorageError {
                msg: "The share registry cannot be read".into(),
            }),
            ShareRegistryRead::Readable { shares, unreadable }
                if unreadable.iter().any(|k| k.eq_ignore_ascii_case(&key))
                    || shares
                        .iter()
                        .any(|m| hex::encode(&m.group_pubkey).eq_ignore_ascii_case(&key)) =>
            {
                Err(KeepMobileError::ShareAlreadyStored)
            }
            ShareRegistryRead::Readable { .. } => self.storage.restore_quarantined_share(key),
        }
    }

    /// Destroy a share set aside by `remove_unreadable_share`, which cannot be
    /// undone. Only a share the platform confirms is lost is destroyed. When
    /// its data decrypts again, nothing changes and `Readable` is returned, so
    /// the caller should restore it instead. This holds even when that data
    /// does not validate as a usable share, as when an intact secret has broken
    /// metadata. One that could not be probed is kept and `Unverified` is
    /// returned until the probe can answer.
    pub fn discard_lost_share(
        &self,
        group_pubkey: String,
    ) -> Result<QuarantineDiscard, KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        let _active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _write = self
            .share_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(key) = self.quarantined_key(&group_pubkey)? else {
            return Ok(QuarantineDiscard::NotSetAside);
        };
        match self.probe_share(&key) {
            ShareProbe::Lost => Ok(QuarantineDiscard::Discarded {
                cleared_active_pointer: self.take_share_out(key, true)?,
            }),
            ShareProbe::Loads { data } => {
                drop(Zeroizing::new(data));
                Ok(QuarantineDiscard::Readable)
            }
            ShareProbe::Unknown => Ok(QuarantineDiscard::Unverified),
        }
    }

    // Load-modify-store without locking; acceptable in single-user mobile context
    pub fn mark_share_backed_up(&self, group_pubkey: String) -> Result<(), KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        self.refuse_set_aside(&group_pubkey)?;

        let data = self.storage.load_share_by_key(group_pubkey.clone())?;
        let mut stored: StoredShareData = serde_json::from_slice(&data)
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        let mut metadata: keep_core::frost::ShareMetadata =
            serde_json::from_str(&stored.metadata_json)
                .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        metadata.mark_backed_up();

        stored.metadata_json = serde_json::to_string(&metadata)
            .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

        let serialized = serde_json::to_vec(&stored)
            .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

        self.storage
            .store_share_by_key(group_pubkey, serialized, (&metadata).into())?;
        Ok(())
    }

    // Load-modify-store without locking; acceptable in single-user mobile context
    pub fn rename_share(&self, group_pubkey: String, name: String) -> Result<(), KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(KeepMobileError::InvalidShare {
                msg: "Share name must not be empty".into(),
            });
        }
        Self::validate_share_name(name)?;
        self.refuse_set_aside(&group_pubkey)?;

        let data = self.storage.load_share_by_key(group_pubkey.clone())?;
        let mut stored: StoredShareData = serde_json::from_slice(&data)
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        let mut metadata: keep_core::frost::ShareMetadata =
            serde_json::from_str(&stored.metadata_json)
                .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        metadata.name = name.to_string();

        stored.metadata_json = serde_json::to_string(&metadata)
            .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

        let serialized = serde_json::to_vec(&stored)
            .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

        self.storage
            .store_share_by_key(group_pubkey, serialized, (&metadata).into())?;
        Ok(())
    }

    // Caller is responsible for re-authentication before calling this method
    pub fn get_seed_words(&self, group_pubkey: String) -> Result<Option<Vec<u8>>, KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;

        let data = self.storage.load_share_by_key(group_pubkey)?;
        let stored: StoredShareData = serde_json::from_slice(&data)
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        stored
            .plaintext_mnemonic
            .map(|bytes| {
                // Validate UTF-8 (as before) but return the raw bytes so the caller holds a
                // wipeable ByteArray instead of an immutable String on the JVM heap.
                std::str::from_utf8(&bytes).map_err(|_| KeepMobileError::StorageError {
                    msg: "mnemonic contains invalid UTF-8".to_string(),
                })?;
                Ok(bytes.to_vec())
            })
            .transpose()
    }

    /// Generates a threshold key set using a trusted dealer.
    ///
    /// **The full private key exists on this device during generation.** Every
    /// share is derived here before being distributed, so a device compromised
    /// at this moment exposes the key regardless of the threshold chosen. The
    /// threshold protects signing afterwards; it does not protect generation.
    ///
    /// Prefer distributed key generation where each participant contributes
    /// entropy and the whole key is never assembled anywhere. Use this only when
    /// that is not available, and treat the generating device accordingly.
    pub fn frost_generate(
        &self,
        threshold: u16,
        total_shares: u16,
        name: String,
        passphrase: String,
    ) -> Result<FrostGenerationResult, KeepMobileError> {
        Self::validate_share_name(&name)?;

        let config = CoreThresholdConfig::new(threshold, total_shares)?;
        let dealer = TrustedDealer::new(config);
        let (shares, _) = dealer.generate(&name)?;

        let passphrase = Zeroizing::new(passphrase);
        Self::build_generation_result(&shares, &passphrase)
    }

    /// Splits an existing private key into threshold shares using a trusted
    /// dealer.
    ///
    /// **The key is present in full on this device**, both as the input being
    /// split and while the shares are derived. The same caveat as
    /// [`Self::frost_generate`] applies, and additionally the key existed before
    /// this call, so it may already be recorded elsewhere: splitting it does not
    /// retract earlier copies.
    ///
    /// A group this device holds a share or a BIP-86 wallet of stays on that
    /// wallet chain, and stored wallet versions on different chains are
    /// refused. A new group gets a random wallet chaincode.
    pub fn frost_split(
        &self,
        mut existing_key: String,
        threshold: u16,
        total_shares: u16,
        name: String,
        passphrase: String,
    ) -> Result<FrostGenerationResult, KeepMobileError> {
        let passphrase = Zeroizing::new(passphrase);
        let name_result = Self::validate_share_name(&name);
        let key_result = hex::decode(&existing_key).map_err(|_| KeepMobileError::InvalidShare {
            msg: "Invalid hex encoding for existing key".into(),
        });
        existing_key.zeroize();
        name_result?;
        let mut key_bytes = key_result?;

        if key_bytes.len() != 32 {
            key_bytes.zeroize();
            return Err(KeepMobileError::InvalidShare {
                msg: "Existing key must be exactly 32 bytes".into(),
            });
        }

        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&key_bytes);
        key_bytes.zeroize();

        let config = CoreThresholdConfig::new(threshold, total_shares)?;
        let dealer = TrustedDealer::new(config);
        let (mut shares, _) = dealer.split_existing(&secret, &name)?;
        // With no share or wallet of the group stored here, the split gets a
        // fresh random chain, so a repeat split elsewhere names another wallet.
        if let Some(first) = shares.first() {
            if let Some(known) = self.known_wallet_chaincode(&first.metadata.group_pubkey)? {
                for share in &mut shares {
                    share.metadata.wallet_chaincode = known;
                }
            }
        }

        Self::build_generation_result(&shares, &passphrase)
    }

    /// FFI split, option B (§8): mint (or re-mint) this device's per-group DKG
    /// signing subkey and return only its pubkey hex. The secret stays in Rust,
    /// held in memory keyed by `group_name`, and never crosses the Kotlin
    /// boundary. Each participant runs this, exchanges the printed pubkeys out of
    /// band, and the coordinator assembles them into the `DkgConfig` roster that
    /// `frost_run_dkg` consumes. Re-running before `frost_run_dkg` replaces the
    /// pending subkey for that group.
    pub fn frost_dkg_begin(&self, group_name: String) -> Result<String, KeepMobileError> {
        if group_name.is_empty() || group_name.chars().count() > MAX_SHARE_NAME_LENGTH {
            return Err(KeepMobileError::FrostError {
                msg: format!("group name must be 1..={MAX_SHARE_NAME_LENGTH} characters"),
            });
        }
        Self::validate_share_name(&group_name).map_err(|_| KeepMobileError::FrostError {
            msg: "group name contains a hidden character or surrounding space".into(),
        })?;
        let keys = nostr_sdk::Keys::generate();
        let secret = Zeroizing::new(keys.secret_key().secret_bytes());
        self.dkg_subkeys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(group_name, secret);
        Ok(keys.public_key().to_hex())
    }

    /// Signal a cancel to the in-flight `frost_run_dkg` identified by `run_id`
    /// (the id delivered via `DkgProgressUpdate::Started`). The coordinator polls
    /// the run's flag between relay fetches (§8/§9) and aborts promptly with a
    /// cancelled error, tearing down the transport cleanly, instead of leaving a
    /// live session for a `reset` to corrupt. A cancel that arrives once this
    /// device holds every confirmation and a relay accepted its own is not
    /// honored, since peers can already finalize with it: the run completes and
    /// the share is kept. A `run_id` that does not match the
    /// active run is ignored, so a cancel issued for a run that has since finished
    /// cannot abort a later run (§8: no wiping a concurrent run).
    pub fn frost_cancel_dkg(&self, run_id: u64) {
        let active = self.dkg_active.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(run) = active.as_ref() {
            if run.id == run_id {
                run.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    /// Discard the pending DKG subkey minted by `frost_dkg_begin` for
    /// `group_name` without running the ceremony. A begin that is never followed
    /// by `frost_run_dkg` (the user toggles Start/Join, or the ceremony is
    /// abandoned) would otherwise leave its minted subkey secret stashed for the
    /// process lifetime; the client calls this on abandonment to zeroize and drop
    /// it. Idempotent: a group with no pending subkey is a no-op.
    pub fn frost_dkg_discard(&self, group_name: String) {
        self.dkg_subkeys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&group_name);
    }

    /// Run a full relay-driven DKG to create a new group on this device, then
    /// persist the resulting share. Every participant calls this concurrently
    /// with the same invite roster (`config.roster`) and relays but its own
    /// `config.our_index`; the crypto rounds and roster-authenticated coordination
    /// run in the shared `keep_frost_net::run_software_dkg` (see [`dkg`]) so no
    /// device ever holds the whole key and mobile/CLI cannot drift. `progress`
    /// receives live state; a run that fails reports [`DkgProgressUpdate::Failed`]
    /// before returning the error, and `Complete` fires only after the share is
    /// persisted (§6).
    ///
    /// Returns the stored share on success. `timeout_secs` bounds each round
    /// (floored to 30s to tolerate slow peers and biometric prompts).
    pub fn frost_run_dkg(
        &self,
        config: DkgConfig,
        name: String,
        passphrase: String,
        timeout_secs: u64,
        progress: Arc<dyn dkg::DkgProgressCallback>,
    ) -> Result<ShareInfo, KeepMobileError> {
        // Single-flight: `frost_run_dkg` shares `dkg_active`/`dkg_subkeys`, so a
        // second concurrent call would clobber the active run's identity. Reject
        // it, and on every exit path deregister the active run before releasing
        // the flag so a next run cannot observe a stale identity.
        struct DkgInFlightGuard {
            in_flight: Arc<std::sync::atomic::AtomicBool>,
            active: Arc<std::sync::Mutex<Option<DkgActiveRun>>>,
        }
        impl Drop for DkgInFlightGuard {
            fn drop(&mut self) {
                *self.active.lock().unwrap_or_else(|p| p.into_inner()) = None;
                self.in_flight
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }
        if self
            .dkg_in_flight
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::Acquire,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_err()
        {
            return Err(KeepMobileError::FrostError {
                msg: "a DKG run is already in progress".into(),
            });
        }
        let _in_flight = DkgInFlightGuard {
            in_flight: self.dkg_in_flight.clone(),
            active: self.dkg_active.clone(),
        };

        // Pre-flight the persistence constraints before the multi-round network
        // run so an invalid name or a full store fails fast, rather than after
        // peers have already completed a group this device would discard.
        Self::validate_share_name(&name)?;
        self.ensure_share_capacity()?;

        // The pending stash is a single global slot, so a run that completed
        // here would overwrite an earlier unrecovered stash and lose that share
        // for good. Refuse to start until the prior share is recovered; fail
        // closed on a load error so a corrupt stash is never silently clobbered.
        if persistence::load_pending_dkg_marker(&self.storage, DKG_PENDING_MARKER_KEY)?.is_some() {
            return Err(KeepMobileError::StorageError {
                msg: "a completed DKG share is pending recovery; recover it before starting a new run"
                    .into(),
            });
        }
        // With no marker, a secret is what a cleanup or discard failed to delete,
        // or a stash cut short before its marker. Recovery needs the marker, so
        // neither can be recovered.
        if let Err(e) = persistence::delete_if_present(&self.storage, DKG_PENDING_SECRET_KEY) {
            tracing::warn!("failed to sweep a leftover pending DKG secret: {e}");
        }

        // Load this device's pending subkey (from `frost_dkg_begin`) and rebuild
        // its keypair. Clone (don't consume) here so a preflight failure below
        // — relay TLS pinning or proxy setup — leaves the subkey stashed for a
        // cheap retry rather than forcing a re-mint (and a fresh roster across
        // every participant). Fail before any network I/O if the two-call
        // sequence was skipped.
        let subkey = {
            let map = self.dkg_subkeys.lock().unwrap_or_else(|p| p.into_inner());
            let secret = map.get(&config.group_name).cloned().ok_or_else(|| {
                KeepMobileError::FrostError {
                    msg: "call frost_dkg_begin for this group before frost_run_dkg".into(),
                }
            })?;
            let sk = nostr_sdk::SecretKey::from_slice(&*secret).map_err(|e| {
                KeepMobileError::FrostError {
                    msg: format!("stored DKG subkey is invalid: {e}"),
                }
            })?;
            nostr_sdk::Keys::new(sk)
        };

        // Route through the configured loopback SOCKS proxy when enabled (§7),
        // mirroring the signing path's proxy. Resolved before the probe below,
        // which dials through the same proxy.
        let proxy = self.pinnable_proxy()?;

        // Verify + pin each relay's TLS cert before connecting (§7), holding the
        // cert-pin lock only for that brief read-modify-write, not the whole run.
        // The probe and the live transport's pin set are read under one lock
        // acquisition, and both before the single-use subkey below is consumed:
        // a storage fault while reading pins must not strand a half-started
        // ceremony, and a concurrent FFI pin edit must not land between the two
        // reads.
        let (relays, pinning) = {
            let _cert = self.cert_pin_lock.lock().unwrap_or_else(|p| p.into_inner());
            let relays =
                self.runtime
                    .block_on(self.check_relay_pins(&config.relays, proxy, false))?;
            (relays.require_any_confirmed()?, self.live_pinning()?)
        };

        // Preflight has passed and the ceremony is about to start, so consume the
        // subkey now: it is single-use for this run — a completed or failed
        // *ceremony* must not leave it stashed for the process lifetime (a retry
        // re-mints via `frost_dkg_begin`). A concurrent `frost_dkg_discard` that
        // raced the preflight above simply makes this a no-op; we proceed with the
        // keypair already cloned.
        self.dkg_subkeys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&config.group_name);

        // Mint this run's identity and a fresh cancel flag, then register it so
        // `frost_cancel_dkg(run_id)` targets only this run. The id reaches the UI
        // via `Started` so it can issue a matching cancel.
        let run_id = self
            .dkg_run_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        *self.dkg_active.lock().unwrap_or_else(|p| p.into_inner()) = Some(DkgActiveRun {
            id: run_id,
            cancel: cancel.clone(),
        });
        progress.on_progress(DkgProgressUpdate::Started { run_id });

        let passphrase = Zeroizing::new(passphrase);
        let timeout = Duration::from_secs(timeout_secs.max(30));
        let outcome = self.runtime.block_on(dkg::run_dkg(
            &subkey,
            &config,
            &relays,
            proxy,
            &name,
            &passphrase,
            timeout,
            &cancel,
            progress.clone(),
            Some(pinning),
        ));

        match outcome {
            // §6: persist first, and surface `Complete` only once the share is
            // stored. A storage failure here still emits `Failed` and never
            // `Complete`, so the group never looks ready without a stored share.
            Ok(result) => {
                let group_pubkey = result.group_pubkey.clone();
                match self.store_finished_dkg(result, &passphrase, name) {
                    Ok(info) => {
                        progress.on_progress(DkgProgressUpdate::Complete { group_pubkey });
                        Ok(info)
                    }
                    Err(e) => {
                        progress.on_progress(DkgProgressUpdate::Failed {
                            reason: e.to_string(),
                        });
                        Err(e)
                    }
                }
            }
            Err(e) => {
                progress.on_progress(DkgProgressUpdate::Failed {
                    reason: e.to_string(),
                });
                Err(e)
            }
        }
    }

    /// A DKG share whose ceremony completed but whose import into share storage
    /// was never confirmed. Present after a storage failure during
    /// `frost_run_dkg`. Recovering it via `recover_dkg_share` needs the ceremony
    /// passphrase, which the manual-import path has but the DKG path does not
    /// (it is ephemeral); when it is unavailable the app clears the stash with
    /// `discard_pending_dkg_share`. `Ok(None)` when nothing is pending; a load
    /// error is surfaced rather than masked as `None` so a corrupt or
    /// momentarily-unreadable stash can't make a live share look absent — the
    /// exact loss this feature exists to prevent — letting the app retry.
    pub fn pending_dkg_share(&self) -> Result<Option<PendingShareInfo>, KeepMobileError> {
        Ok(
            persistence::load_pending_dkg_marker(&self.storage, DKG_PENDING_MARKER_KEY)?.map(
                |marker| PendingShareInfo {
                    name: recovered_name(&marker.name, &marker.group_pubkey_hex),
                    group_pubkey: marker.group_pubkey_hex,
                    vault_protected: marker.vault_protected,
                },
            ),
        )
    }

    /// Finish importing a share stashed by `frost_run_dkg` after its ceremony
    /// completed but its import failed. Loading the secret costs a vault unlock
    /// on the DKG path (its alias is auth-gated). For a vault-protected stash the
    /// ephemeral ceremony passphrase rides inside the secret, so `passphrase` is
    /// ignored and recovery needs only that unlock; for a passphrase-protected
    /// stash (manual QR import) the caller must supply the passphrase they know.
    /// Clears the stash on success. Errors if nothing is pending.
    ///
    /// When a share is already listed under the stash's group (see
    /// `pending_dkg_share` and `list_all_shares`), a vault-protected recovery
    /// reads that stored share to check it holds the stash's key material,
    /// and completes without writing if it does. The platform must make that
    /// read possible as well as the stash read: on Android, a decryption
    /// cipher for the stored share besides the one for the stash. Without it
    /// the read fails and the stash is kept.
    pub fn recover_dkg_share(
        &self,
        passphrase: Option<String>,
    ) -> Result<ShareInfo, KeepMobileError> {
        let marker = persistence::load_pending_dkg_marker(&self.storage, DKG_PENDING_MARKER_KEY)?
            .ok_or_else(|| KeepMobileError::StorageError {
            msg: "no pending DKG share to recover".into(),
        })?;
        let secret = persistence::load_pending_dkg_secret(&self.storage, DKG_PENDING_SECRET_KEY)?
            .ok_or_else(|| KeepMobileError::StorageError {
            msg: "pending DKG marker has no matching secret to recover".into(),
        })?;

        let passphrase = if marker.vault_protected {
            secret
                .vault_passphrase
                .ok_or_else(|| KeepMobileError::StorageError {
                    msg: "vault-protected stash is missing its ceremony passphrase".into(),
                })?
        } else {
            Zeroizing::new(passphrase.ok_or_else(|| KeepMobileError::StorageError {
                msg: "a passphrase is required to recover this share".into(),
            })?)
        };

        // Only a ceremony's own stash is vault-protected, so only it may find
        // its import already landed before the stash was cleared.
        let name = recovered_name(&marker.name, &marker.group_pubkey_hex);
        let info = self.import_share_export(
            secret.share_export.to_string(),
            passphrase.to_string(),
            name,
            marker.vault_protected,
        )?;

        if let Err(e) = persistence::delete_pending_dkg_stash(
            &self.storage,
            DKG_PENDING_MARKER_KEY,
            DKG_PENDING_SECRET_KEY,
        ) {
            tracing::warn!("failed to clear pending DKG stash after recovery: {e}");
        }
        Ok(info)
    }

    /// Abandon a pending DKG share, re-enabling `frost_run_dkg`. The pending
    /// guard is fail-closed, so a stash that can't be recovered — its record is
    /// corrupt, or the vault can't be unlocked — would otherwise refuse every
    /// future run for good. This is the deliberate escape hatch: it discards the
    /// share permanently, so callers must gate it behind an explicit user
    /// confirmation. Idempotent; succeeds when nothing is pending.
    pub fn discard_pending_dkg_share(&self) -> Result<(), KeepMobileError> {
        persistence::delete_pending_dkg_stash(
            &self.storage,
            DKG_PENDING_MARKER_KEY,
            DKG_PENDING_SECRET_KEY,
        )
    }

    pub fn import_policy(&self, bundle_hex: String) -> Result<PolicyInfo, KeepMobileError> {
        const MAX_BUNDLE_HEX_LEN: usize = 8192;
        if bundle_hex.len() > MAX_BUNDLE_HEX_LEN {
            return Err(KeepMobileError::InvalidPolicy {
                msg: format!(
                    "Bundle hex too large: {} bytes (max {})",
                    bundle_hex.len(),
                    MAX_BUNDLE_HEX_LEN
                ),
            });
        }

        let bundle_bytes =
            hex::decode(&bundle_hex).map_err(|e| KeepMobileError::InvalidPolicy {
                msg: format!("Invalid hex: {e}"),
            })?;

        let bundle = PolicyBundle::from_bytes(&bundle_bytes)?;
        bundle.verify_signature()?;
        bundle.verify_hash()?;
        bundle.parse_rules()?;
        // Held for the whole install, so a revocation or a warden change cannot
        // land between the stored record being checked and this one replacing
        // it.
        let _governance = GOVERNANCE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Judged against the floor, not the raw clock, so a bundle that is
        // already expired cannot be installed by winding the date back to
        // inside its window.
        let clock = self.policy_now(None)?;
        bundle.verify_timestamp_at(clock)?;

        // A transient fault must not push the caller into discarding a
        // warden-signed policy, so the record gets another read first.
        self.reload_policy_if_transient(clock)?;

        let mut policy = self.policy_write_lock()?;
        // Refused when the stored record cannot say how old it is, rather than
        // installed over it. The rollback check below needs a baseline, and a
        // record that failed verification is not one: accepting the install
        // would let anyone who can corrupt the record roll the policy back to
        // an older bundle that still carries a real warden signature. An
        // expired bundle is attributed, so it is still a baseline and a
        // replacement installs over it normally.
        //
        // Worth being exact about what this buys, because it is less than it
        // looks. The baseline is read out of the same record it is protecting,
        // so an attacker who can roll the stored bytes back to an older
        // warden-signed bundle gets no comparison at all: that bundle loads as
        // `Active` on its own terms and this check never runs. It also takes no
        // FFI call, so authenticating `delete_policy` would not close it. The
        // high-water mark kept outside the record closes it against someone who
        // can put an older copy of the record back, at load and below. Not
        // against someone who can also delete the mark or put an older one
        // back: the older bundle then loads and becomes the mark. That needs
        // state outside what storage can roll back or delete, such as hardware
        // rollback resistance.
        // A missing record has no baseline either, but the mark below stands in
        // for one: it refuses anything older than the policy accepted here.
        if policy
            .fault()
            .is_some_and(|fault| fault != PolicyFault::Missing)
            && policy.rollback_baseline().is_none()
        {
            return Err(KeepMobileError::InvalidPolicy {
                msg: "Refusing to replace a policy that cannot be checked against. \
                      A trusted warden has to revoke the stored policy first."
                    .into(),
            });
        }
        // Judged against the stored set rather than memory, which another
        // instance on the same storage may have changed since this one loaded.
        let (set, device) = Self::governance_set(&self.storage)?;
        bundle.verify_trusted_warden(&set.wardens)?;
        bundle.verify_version_upgrade(policy.rollback_baseline())?;
        // Measured against the newest policy accepted here too, which the
        // stored record cannot vouch for once it has been rolled back. Held
        // until the mark is raised, so a load by another instance cannot read
        // between them.
        let _mark = Self::high_water_lock();
        let raise = Self::high_water_admits(&self.storage, &bundle).map_err(|fault| {
            KeepMobileError::InvalidPolicy {
                msg: match fault {
                    PolicyFault::Superseded => {
                        "Refusing a policy older than one this device already accepted, or the \
                         record of that one is corrupt. Revoking the policy clears that record."
                            .into()
                    }
                    _ => "The record of the newest policy accepted could not be read. Try \
                          again, or revoke the policy, which clears that record."
                        .into(),
                },
            }
        })?;

        let info = bundle.to_policy_info();
        // The record goes first, for the same reason it does in
        // `delete_policy`. Committing to memory first means a failed write
        // returns an error while this process goes on enforcing the bundle it
        // just refused to store: a renewal that relaxes a limit takes effect
        // unstored, and a `Faulted` deny-all is lifted until the next launch,
        // where `reload_policy_if_transient` cannot undo it because the fault
        // is already gone from memory.
        //
        // The epoch advances before that, as it does for a revocation, so an
        // authorization the warden sent and no longer wants used, such as a
        // revocation held back while a read was failing, is spent by the
        // install rather than left to remove the policy that replaced it. If
        // the install then fails, it was spent for nothing, which is safe.
        persistence::persist_warden_set(
            &self.storage,
            &persistence::WardenSet {
                epoch: Self::next_epoch(set.epoch)?,
                wardens: set.wardens,
                device: Some(device),
                // A bundle can be installed from one signed before the
                // restore, so it is not the warden acting on it.
                restored: set.restored,
            },
        )?;
        // The mark rises before the record is written. A failed write of the
        // record then leaves the mark ahead of the policy stored, which
        // refuses until this import is retried; the other order would leave
        // the bundle installed with the mark behind it, admitting a rollback
        // to the one it replaced until the next load.
        if raise {
            Self::raise_high_water(&self.storage, &bundle)?;
        }
        persistence::persist_policy(&self.storage, &bundle)?;
        policy.set_policy(bundle.clone());

        Ok(info)
    }

    /// The policy in force, which is `None` both when none is configured and
    /// when the stored one cannot be trusted. Use [`Self::policy_status`] to
    /// tell those apart; they behave as opposites.
    ///
    /// Takes the clock so "in force" means what it says: a bundle whose window
    /// closed is not in force, even while this process still holds it, and
    /// reporting its limits would describe rules nothing will honor.
    pub fn get_policy_info(&self, now_elapsed_ms: Option<u64>) -> Option<PolicyInfo> {
        let clock = self.policy_now(now_elapsed_ms).ok()?;
        // Healed first, as `policy_status` does, so the two cannot answer
        // differently on the same tick: without it a transient fault that
        // status would have cleared into `Active` still reads as no policy here.
        self.reload_policy_if_transient(clock).ok()?;
        self.policy_read_lock()
            .ok()?
            .policy_at(clock)
            .map(|b| b.to_policy_info())
    }

    /// How a floor that cannot be read answers, which depends on whether there
    /// is a policy for it to protect.
    ///
    /// With one, the floor is the only thing saying the clock was not wound
    /// back, so its absence refuses. With none, there is nothing to wind back
    /// into: the device would otherwise be left refusing permanently over a
    /// record that guards nothing, and nothing deletes it.
    fn policy_configured(&self) -> Result<bool, KeepMobileError> {
        Ok(self.policy_read_lock()?.is_configured())
    }

    fn floor_fault_status(&self, e: KeepMobileError) -> Result<PolicyStatus, KeepMobileError> {
        if self.policy_configured()? {
            let fault = floor_fault(&e);
            tracing::error!("Time floor unusable ({fault}), the stored policy will refuse");
            return Ok(PolicyStatus::Faulted { fault });
        }
        Ok(PolicyStatus::NotConfigured)
    }

    fn floor_fault_decision(&self, e: KeepMobileError) -> Result<PolicyDecision, KeepMobileError> {
        if self.policy_configured()? {
            let fault = floor_fault(&e);
            tracing::error!("Time floor unusable ({fault}), refusing the spend");
            return Ok(PolicyDecision::Deny {
                reason: format!("Cannot evaluate the spending policy: {fault}"),
            });
        }
        Ok(PolicyDecision::Allow)
    }

    /// Whether a policy is configured, in force, or stored and untrustworthy.
    ///
    /// A faulted record refuses every spend, so reporting it as no policy would
    /// leave a caller unable to explain the refusals. Retries an unreadable
    /// record first, so a transient read fault is not reported as a fault.
    /// `now_elapsed_ms` is the platform's monotonic clock, as
    /// `SigningRateLimiter::check_and_record` already takes: on Android,
    /// `SystemClock.elapsedRealtime()`. It is what lets the stored time floor
    /// advance. Pass `None` when there is no such reading, never a stand-in:
    /// `None` holds the floor where it is, which is safe, whereas an invented
    /// small value re-anchors it and the next real reading credits the whole
    /// device uptime. Zero is read as `None` for that reason.
    pub fn policy_status(
        &self,
        now_elapsed_ms: Option<u64>,
    ) -> Result<PolicyStatus, KeepMobileError> {
        // The floor is advanced here, before anything can return early. It is
        // what makes winding the clock back detectable, and a floor that only
        // moved while the policy happened to be faulted would never move on a
        // working install, which is the case the attack is run against.
        let clock = match self.policy_now(now_elapsed_ms) {
            Ok(clock) => clock,
            // Reported as a fault rather than an error: a caller rendering
            // status must be able to say the policy cannot be trusted, and
            // without the floor nothing says the clock was not wound back.
            //
            // Only when there is a policy to protect. With none configured the
            // floor guards nothing, and refusing on it would turn an
            // unreadable record into a permanent refusal on a device that never
            // had a policy: nothing deletes this record, so it would outlive
            // every restart with no policy to delete.
            Err(e) => return self.floor_fault_status(e),
        };
        self.reload_policy_if_transient(clock)?;
        Ok(self.policy_read_lock()?.status(clock))
    }

    /// Removes the stored policy, on the authority of a trusted warden.
    ///
    /// The policy is a constraint a warden places on the device, so removing
    /// it takes `revocation`, a [`warden_auth::WardenAuthorization`] signed by a
    /// warden the device trusts, naming this policy and the device's current
    /// warden epoch. Without one, anyone holding the device could remove the
    /// policy and spend without limit.
    ///
    /// The revocation names the stored policy by its digest when that policy
    /// verifies as a trusted warden's, or otherwise by the fixed subject for a
    /// policy that cannot be attributed: one that will not decrypt, will not
    /// parse, or parses and fails its signature, hash or signer check, or is
    /// missing while the device still records accepting one. With no policy
    /// stored and none recorded as accepted there is nothing to remove and no
    /// revocation is needed; the time floor is still reset, see below.
    ///
    /// If no trusted warden can sign one, because the warden keys were lost,
    /// the policy cannot be removed and wiping the app data is the way out.
    /// That is deliberate: a constraint that can be lifted without its warden
    /// is not a constraint.
    pub fn delete_policy(&self, revocation: Option<String>) -> Result<(), KeepMobileError> {
        // Governance, then floor, then policy: the one order every path takes.
        let _governance = GOVERNANCE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _floor = FLOOR_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut policy = self.policy_write_lock()?;
        // Held to the end, so no load reads the policy record and the mark
        // between their deletions.
        let _mark = Self::high_water_lock();

        // What is stored decides what the revocation has to name. Read fresh,
        // because memory can hold a faulted state with no bundle in it. With
        // no record, a mark that is not plainly absent says a policy accepted
        // here was removed some other way; clearing it without a revocation
        // would finish lifting a policy that deleting its record began.
        let stored = match persistence::load_policy_unless_missing(&self.storage) {
            Ok(bundle) => Some(Some(bundle)),
            Err(KeepMobileError::StorageNotFound) => None,
            Err(_) => Some(None),
        };

        if let Some(stored) = stored {
            let (set, device) = Self::governance_set(&self.storage)?;
            // A policy is named by its digest only when it verifies as what a
            // trusted warden signed, because only then does the warden know it.
            // Anything else stored, whether it will not decrypt, will not parse,
            // or parses with edited rules or under a signer no longer trusted,
            // faults with no baseline, so an install is refused over it, and the
            // digest of whatever bytes are there is known to nobody. Requiring
            // that digest left those devices refusing every spend until they
            // were wiped, so they are all named by the one fixed subject.
            //
            // That subject still needs a trusted warden's signature for this
            // device at its current epoch, and the epoch advances on every
            // install and every change, so it cannot be carried to another
            // device or used on a policy installed after it was signed.
            let subject = match stored {
                Some(bundle)
                    if bundle.verify_signature().is_ok()
                        && bundle.verify_hash().is_ok()
                        && bundle.verify_trusted_warden(&set.wardens).is_ok() =>
                {
                    bundle.digest()
                }
                _ => warden_auth::unreadable_policy_subject(),
            };
            let revocation = revocation.ok_or_else(|| KeepMobileError::InvalidPolicy {
                msg: "Removing the policy needs a revocation signed by a trusted warden".into(),
            })?;
            warden_auth::WardenAuthorization::from_hex(&revocation)?.authorize(
                warden_auth::WardenAction::RevokePolicy,
                &subject,
                &device,
                set.epoch,
                &set.wardens,
            )?;

            // Consumed before it is acted on. If the deletion below fails, the
            // revocation is spent and a new one is needed, which is the safe
            // way round: acting first and failing to advance the epoch would
            // leave a revocation that could be used again.
            persistence::persist_warden_set(
                &self.storage,
                &persistence::WardenSet {
                    wardens: set.wardens,
                    epoch: Self::next_epoch(set.epoch)?,
                    device: Some(device),
                    restored: false,
                },
            )?;

            // The mark first, then the record, each error surfaced. A mark
            // left with no record would refuse as a missing policy, so a
            // record that will not delete gets back the mark it had, rather
            // than waiting for a load to raise it again, during which a
            // rollback of the record would go unseen. Clearing memory on a
            // delete that did not happen reports success, opens the gate for
            // this process, and faults again at the next launch.
            let mark = persistence::load_policy_high_water(&self.storage);
            for key in [POLICY_HIGH_WATER_STORAGE_KEY, POLICY_STORAGE_KEY] {
                match self.storage.delete_share_by_key(key.into()) {
                    Ok(()) | Err(KeepMobileError::StorageNotFound) => {}
                    Err(e) => {
                        if let (
                            POLICY_STORAGE_KEY,
                            Ok(persistence::PolicyHighWaterRead::Found(m)),
                        ) = (key, &mark)
                        {
                            if let Err(restore) =
                                persistence::persist_policy_high_water(&self.storage, m)
                            {
                                tracing::warn!(error = %restore, "Policy high-water mark not restored");
                            }
                        }
                        return Err(e);
                    }
                }
            }
        }
        // Also when nothing was stored: memory then holds a policy storage no
        // longer has, such as one another instance revoked, and reporting
        // success while still enforcing it would be false.
        policy.clear_policy();

        // The time floor goes with it, and needs no revocation when no policy
        // is stored because then it guards nothing. A floor is seeded from the
        // wall clock when first written, before any monotonic reading can bound
        // it, so a device whose clock was far ahead at that moment holds a floor
        // in the future that nothing lowers: every bundle reads as expired, and
        // no first policy could be installed until real time caught up.
        match self
            .storage
            .delete_share_by_key(CLOCK_FLOOR_STORAGE_KEY.into())
        {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => {}
            Err(_) => tracing::warn!(
                "The time floor could not be reset; call delete_policy again, which needs no \
                 revocation once no policy is stored"
            ),
        }
        Ok(())
    }

    /// `now_elapsed_ms` is the platform's monotonic clock; see
    /// [`Self::policy_status`].
    pub fn evaluate_policy(
        &self,
        ctx: TransactionContext,
        now_elapsed_ms: Option<u64>,
    ) -> Result<PolicyDecision, KeepMobileError> {
        self.reload_velocity_if_unknown()?;
        // As in `policy_status`: advanced before any early return, so the floor
        // tracks on an install where nothing is faulted.
        let clock = match self.policy_now(now_elapsed_ms) {
            Ok(clock) => clock,
            // A refusal, not an error. The contract on `evaluate` says an error
            // is not a decision, so a floor that cannot be read would leave the
            // guarantee resting on the foreign caller honoring that; answering
            // `Deny` here keeps it on this side of the boundary. Only when
            // there is a policy to protect, for the reason given on
            // `floor_fault_status`.
            Err(e) => return self.floor_fault_decision(e),
        };
        self.reload_policy_if_transient(clock)?;
        self.policy_read_lock()?.evaluate(&ctx, clock)
    }

    /// Counts a spend against the velocity limits.
    ///
    /// Call this before the spend completes, and do not complete it when this
    /// returns an error. A spend that happened without being counted is one the
    /// daily and weekly limits will not see again, so the limits under-count
    /// from then on; refusing the spend is the only thing that keeps the
    /// counters and reality in agreement. There is no caller yet, so the
    /// contract is stated here before one exists rather than inferred later.
    ///
    /// The count lands in memory first and is persisted second, which is
    /// deliberate and the opposite of what the policy record does. A failed
    /// write leaves this process counting a spend that storage does not hold,
    /// which enforces too strictly rather than too loosely; committing to
    /// storage first would leave a failed write counting nothing anywhere, so
    /// the live process would under-count immediately instead of only after a
    /// restart. Neither ordering makes an uncounted spend safe, which is why
    /// the caller has to refuse it.
    pub fn record_policy_transaction(&self, amount_sats: u64) -> Result<(), KeepMobileError> {
        self.reload_velocity_if_unknown()?;
        // Dated no earlier than the stored floor, so a spend made with the
        // clock set back behind it does not leave the limit windows early. Read
        // without a monotonic reading, which leaves the floor where it is, and
        // before the policy lock, as everywhere.
        //
        // A floor that cannot be used refuses while a policy depends on it, as
        // every other policy path does: this runs before the spend completes,
        // and dating it by the device clock instead would bring back the early
        // dating this exists to stop. With no policy there are no limits to
        // date anything against, so the device clock is fine.
        let floored = self
            .policy_now(None)
            .ok()
            .and_then(|clock| chrono::DateTime::from_timestamp(clock.effective_secs, 0));
        let stamp = match floored {
            Some(stamp) => stamp,
            None if self.policy_configured()? => {
                return Err(KeepMobileError::InvalidPolicy {
                    msg: "The time floor is unusable, so the spend cannot be dated".into(),
                })
            }
            None => chrono::Utc::now(),
        };
        self.policy_read_lock()?
            .record_transaction_at(amount_sats, stamp)?;
        let velocity = self.velocity_lock()?;
        let tracker = velocity
            .as_ref()
            .ok_or_else(|| KeepMobileError::StorageError {
                msg: "Velocity counters went unknown between recording and persisting".into(),
            })?;
        persistence::persist_velocity(&self.storage, tracker)
    }

    /// Resets the spending counters, and is one of the two ways back from
    /// counters that could not be read: it overwrites the unreadable record, so
    /// the limits go from refusing to enforcing a known-empty history. The other
    /// is [`Self::reload_velocity_if_unknown`], which keeps the real history and
    /// so is tried first on every decision.
    ///
    /// The write lands before the counters change. Nothing here may leave them
    /// reading as empty on a path that returns an error, because that is the
    /// refusal lifted against a history still unknown.
    pub fn clear_velocity_tracker(&self) -> Result<(), KeepMobileError> {
        let mut velocity = self.velocity_lock()?;
        let fresh = VelocityTracker::new();
        persistence::persist_velocity(&self.storage, &fresh)?;
        *velocity = Some(fresh);
        Ok(())
    }

    /// Trusts another warden, on the authority of one already trusted.
    ///
    /// `authorization` is a [`warden_auth::WardenAuthorization`] for adding
    /// this key, signed by a trusted warden at the current warden epoch. It is
    /// required because whoever could add a warden could add their own and
    /// then sign any revocation or replacement policy they liked.
    ///
    /// The one exception is the first warden on a device that has never had
    /// one and holds no policy: there is no one yet to authorize it, and such a
    /// device has nothing to protect. A device that holds a policy and has no
    /// warden left in its set accepts no new one; wiping the app data is the
    /// way out. One whose wardens record was lost outright gets the stored
    /// policy's signer back instead.
    ///
    /// Trusting a warden re-runs the stored policy against the new set, which
    /// is how a policy faulted for an untrusted signer comes back into force
    /// after a key rotation without its rules being discarded.
    pub fn add_trusted_warden(
        &self,
        pubkey_hex: String,
        authorization: Option<String>,
    ) -> Result<(), KeepMobileError> {
        let pubkey = network::parse_warden_pubkey(&pubkey_hex)?;
        self.mutate_trusted_wardens(pubkey, true, authorization)
    }

    /// Stops trusting a warden, on the authority of one trusted, which may be
    /// the warden being removed.
    ///
    /// The signer of the stored policy cannot be removed while that policy is
    /// stored; a rotation installs a replacement signed by another warden
    /// first, or revokes the policy.
    pub fn remove_trusted_warden(
        &self,
        pubkey_hex: String,
        authorization: String,
    ) -> Result<(), KeepMobileError> {
        // Length only, not the curve check, so a key stored before keys were
        // checked can still be removed.
        let pubkey = network::parse_warden_pubkey_bytes(&pubkey_hex)?;
        self.mutate_trusted_wardens(pubkey, false, Some(authorization))
    }

    /// The device id and warden epoch an authorization has to name. A warden
    /// reads them to sign the next change; the epoch advances with every change
    /// authorized and every policy installed.
    pub fn warden_governance(&self) -> Result<WardenGovernance, KeepMobileError> {
        let _governance = GOVERNANCE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (set, device) = Self::governance_set(&self.storage)?;
        Ok(WardenGovernance {
            device_id: hex::encode(device),
            epoch: set.epoch,
            restored: set.restored,
        })
    }

    pub fn list_trusted_wardens(&self) -> Result<Vec<String>, KeepMobileError> {
        let policy = self.policy_read_lock()?;
        Ok(policy.trusted_wardens().iter().map(hex::encode).collect())
    }

    /// Hosts whose last certificate pin the user removed. No connection
    /// learns a key for one of them on first use, whoever makes it, until the
    /// user stages a new pin for it or calls `release_certificate_pin_hold`.
    pub fn certificate_pin_holds(&self) -> Result<CertificatePinHolds, KeepMobileError> {
        let holds = persistence::load_pin_store(&self.storage)?.holds;
        Ok(CertificatePinHolds {
            hosts: holds.hosts.into_iter().collect(),
            every_unpinned_host: holds.every_unpinned_host,
            released: self.pin_releases.live_hosts(),
        })
    }

    /// Let a probe of `hostname` in the next ten minutes learn its key on
    /// first use. After that, or once the app restarts, the host is held
    /// again until a probe learned a pin for it. A connection that is not
    /// probed first never reaches a held host, released or not. Releasing a
    /// hold trusts whatever key the relay shows, so the caller MUST gate it
    /// behind explicit user confirmation and connect right after. Returns the
    /// host as it is held, so the caller can show the user exactly what was
    /// released.
    pub fn release_certificate_pin_hold(
        &self,
        hostname: String,
    ) -> Result<String, KeepMobileError> {
        let hostname = normalize_pin_host(&hostname)?;
        let released = {
            let _guard = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let store = persistence::load_pin_store(&self.storage)?;
            // A pinned host is never waiting on the user, even when every
            // unpinned host is held.
            let held = store.holds.holds(&hostname) && !store.pins.is_pinned(&hostname);
            if held {
                self.pin_releases.release(hostname.clone());
            }
            held
        };
        if released {
            self.restart_for_lifted_hold(&hostname);
        }
        Ok(hostname)
    }

    /// Make `spki_hash` the only pin for `hostname`, retiring every other
    /// one, for when the user chose to trust the key a relay showed in a pin
    /// mismatch (`CertificatePinMismatch::actual`). The exact key the user saw
    /// is pinned in one step, so nothing learns a different one in between,
    /// and the host is no longer held. Gate it behind explicit user
    /// confirmation.
    pub fn replace_certificate_pins(
        &self,
        hostname: String,
        spki_hash: String,
    ) -> Result<(), KeepMobileError> {
        let hostname = normalize_pin_host(&hostname)?;
        let hash = parse_spki_hash(&spki_hash)?;
        {
            let _guard = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut store = persistence::load_pin_store(&self.storage)?;
            store.pins.remove_pin(&hostname);
            store.pins.add_pin(hostname.clone(), hash);
            store.holds.hosts.remove(&hostname);
            persistence::persist_pin_store(&self.storage, &store)?;
            self.pin_releases.end(&hostname);
        }
        // See `clear_certificate_pins`.
        self.restart_for_pin_change();
        self.resume_live_approver(&hostname);
        Ok(())
    }

    /// Which of `relays` wait on the user for a pin: held and with no pin.
    /// A host whose release is still live is not listed, and is held again
    /// once the release lapses. An unpinned relay that is not held is not
    /// listed either, though a restart nobody asked for still refuses it. A
    /// snapshot for display, not a trust decision.
    pub fn held_relays(&self, relays: Vec<String>) -> Result<Vec<String>, KeepMobileError> {
        let persistence::PinStore { pins, holds } = persistence::load_pin_store(&self.storage)?;
        Ok(relays
            .into_iter()
            .filter(|r| {
                wss_relay_lacks_pin(r, &pins)
                    && relay_host_held(r, &holds)
                    && !self.relay_released(r)
            })
            .collect())
    }

    /// Whether removing `spki_hash` from `hostname` would leave it with no
    /// pin, which holds it.
    pub fn pin_removal_would_hold(
        &self,
        hostname: String,
        spki_hash: String,
    ) -> Result<bool, KeepMobileError> {
        let hostname = normalize_pin_host(&hostname)?;
        let hash = parse_spki_hash(&spki_hash)?;
        let pins = persistence::load_cert_pins(&self.storage)?.unwrap_or_default();
        Ok(pins.get_pins(&hostname) == [hash])
    }

    pub fn get_certificate_pins(&self) -> Result<Vec<CertificatePin>, KeepMobileError> {
        Ok(persistence::load_cert_pins(&self.storage)?
            .unwrap_or_default()
            .pins()
            .iter()
            .flat_map(|(hostname, hashes)| {
                hashes.iter().map(move |hash| CertificatePin {
                    hostname: hostname.clone(),
                    spki_hash: hex::encode(hash),
                })
            })
            .collect())
    }

    pub fn clear_certificate_pins(&self) -> Result<(), KeepMobileError> {
        {
            let _guard = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // Read leniently: this is also the way out of a malformed pin
            // record, so it must not refuse one. Hosts that cannot be named
            // are all held instead.
            let (hosts, mut holds) = persistence::load_pin_store_leniently(&self.storage)?;
            match hosts {
                Some(hosts) => holds.hosts.extend(hosts),
                None => holds.every_unpinned_host = true,
            }
            persistence::persist_pin_store(
                &self.storage,
                &persistence::PinStore {
                    pins: Default::default(),
                    holds,
                },
            )?;
            self.pin_releases.end_all();
        }
        // A live node holds the pin set it loaded when it was built, and the
        // relay pool reconnects on a timer, so without this a pin edit would not
        // reach it: a cleared pin would stay accepted on the next reconnect and a
        // staged one would not be honored until re-init. Tearing the node down is
        // also the right answer for a removal specifically, since the existing
        // socket was authenticated with a pin the user no longer trusts.
        // The approver holds its own copy of the pin set for the same reason,
        // so it is stopped too: a removed pin is often a compromised key.
        // Called after the cert-pin guard drops: lock order is
        // node_lifecycle_lock -> cert_pin_lock, so taking them the other way
        // round here would deadlock against `do_initialize`.
        self.restart_for_pin_change();
        Ok(())
    }

    fn restart_for_pin_change(&self) {
        self.invalidate_live_node();
        self.stop_live_approver(approver::CERT_PIN_CHANGE_STOP);
    }

    pub fn clear_certificate_pin(&self, hostname: String) -> Result<(), KeepMobileError> {
        let hostname = normalize_pin_host(&hostname)?;
        {
            let _guard = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut store = persistence::load_pin_store(&self.storage)?;
            let removed = store.pins.remove_pin(&hostname).is_some();
            if removed {
                store.holds.hosts.insert(hostname.clone());
            }
            persistence::persist_pin_store(&self.storage, &store)?;
            if removed {
                self.pin_releases.end(&hostname);
            }
        }
        // See `clear_certificate_pins`.
        self.restart_for_pin_change();
        Ok(())
    }

    /// Stage an additional accepted SPKI pin for `hostname` (RFC 7469 backup pin)
    /// so the next relay key can be pre-pinned before rotation without a
    /// hard-fail during the key overlap. Additive and de-duplicated, bounded per
    /// host. Adding a trusted pin is a sensitive operator action; the caller MUST
    /// gate it behind explicit user confirmation.
    pub fn stage_certificate_pin(
        &self,
        hostname: String,
        spki_hash: String,
    ) -> Result<(), KeepMobileError> {
        let hostname = normalize_pin_host(&hostname)?;
        let hash = parse_spki_hash(&spki_hash)?;
        {
            let _guard = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut store = persistence::load_pin_store(&self.storage)?;
            // The user supplied the key, so the host no longer waits on them.
            store.holds.hosts.remove(&hostname);
            store.pins.add_pin(hostname.clone(), hash);
            persistence::persist_pin_store(&self.storage, &store)?;
            self.pin_releases.end(&hostname);
        }
        // See `clear_certificate_pins`.
        self.restart_for_pin_change();
        self.resume_live_approver(&hostname);
        Ok(())
    }

    /// Remove a single SPKI pin from `hostname`, retiring a rotated-out key while
    /// keeping the host's remaining pins active (unlike `clear_certificate_pin`,
    /// which unpins the whole host). Returns whether a pin was actually removed and
    /// whether the host is now fully unpinned. A host left with no pins is
    /// held: nothing learns a key for it until the user stages one or calls
    /// `release_certificate_pin_hold`.
    pub fn remove_certificate_pin(
        &self,
        hostname: String,
        spki_hash: String,
    ) -> Result<CertPinRemovalResult, KeepMobileError> {
        let hostname = normalize_pin_host(&hostname)?;
        let hash = parse_spki_hash(&spki_hash)?;
        let result = {
            let _guard = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut store = persistence::load_pin_store(&self.storage)?;
            let pin_removed = store.pins.remove_specific_pin(&hostname, &hash);
            let host_now_unpinned = !store.pins.is_pinned(&hostname);
            if pin_removed && host_now_unpinned {
                store.holds.hosts.insert(hostname.clone());
            }
            persistence::persist_pin_store(&self.storage, &store)?;
            if pin_removed && host_now_unpinned {
                self.pin_releases.end(&hostname);
            }
            CertPinRemovalResult {
                pin_removed,
                host_now_unpinned,
            }
        };
        // See `clear_certificate_pins`.
        self.restart_for_pin_change();
        Ok(result)
    }

    /// List the stored wallet descriptors.
    ///
    /// Every returned `DeviceRegistrationInfo` has its `hmac` field cleared, as
    /// `wallet_register_on_device` does, so no caller of this list receives a
    /// raw registration token. A foreign `SecureStorage` implementation still
    /// holds the token at rest inside the descriptor record it persists, which
    /// is why that trait requires platform secure storage.
    pub fn wallet_descriptor_list(&self) -> Vec<WalletDescriptorInfo> {
        // The exported signature cannot carry the error, so an unreadable index
        // still shows as an empty list. What it no longer does is drive a write:
        // neither this call nor a later save rewrites the index from a partial
        // read. Making the failure visible here needs a fallible signature,
        // which is a binding change for the Android consumer.
        persistence::load_descriptors(&self.storage)
            .map(|load| {
                // Strip the raw registration tokens, as `wallet_register_on_device`
                // does: no list caller needs a value it could log or display, and
                // the generated binding gives the foreign record its own
                // `toString` over every field. The strip cannot move into
                // `stored_to_info`, because `create_backup` reads `hmac` from
                // that same value, and a backup without the tokens restores
                // registrations stripped of the opaque value the device
                // returned, which nothing can regenerate.
                load.loaded
                    .into_iter()
                    .map(|mut d| {
                        for reg in &mut d.device_registrations {
                            reg.hmac = None;
                        }
                        d
                    })
                    .collect()
            })
            .unwrap_or_else(|e| {
                tracing::warn!("Cannot read the descriptor index, reporting no descriptors: {e}");
                Vec::new()
            })
    }

    /// Every stored version of `group_pubkey`'s wallet descriptor, replaced
    /// ones included, with the wallet chain the FROST co-signer signs on for
    /// each, and the chain of the group's own share. Read from the
    /// co-signer's own source and resolved the way it resolves them, so each
    /// id is one it accepts. Stored versions that leave
    /// the chains unknown set `chains_unavailable` rather than failing, so the
    /// versions still show. A store that cannot be read is an error.
    ///
    /// A co-signer running for the group answers for its share. Otherwise the
    /// stored share is read, and one that cannot be, as on a phone without the
    /// user's unlock, sets `share_chain_unknown`. Call this outside a request
    /// that holds an unlock, since the read would use it up.
    pub fn wallet_descriptor_versions(
        &self,
        group_pubkey: String,
    ) -> Result<WalletDescriptorVersions, KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        let mut group = [0u8; 32];
        hex::decode_to_slice(&group_pubkey, &mut group).map_err(|_| {
            KeepMobileError::InvalidShare {
                msg: "Group pubkey must be valid hex".into(),
            }
        })?;
        let versions = self.stored_wallet_versions(&group)?;
        // A running node of the group resolves the same snapshot, without a
        // read of its own or a change to the chains it last read. The Arc is
        // cloned out so the node lock is not held while it resolves.
        let node = self
            .runtime
            .block_on(async { self.node.read().await.clone() })
            .filter(|node| node.group_pubkey() == &group);
        let mut share_chain_unknown = false;
        let ids = match node {
            Some(node) => node.wallet_chain_ids_for(&versions).ok(),
            None => {
                let own = self.held_share_chaincode(&group).unwrap_or_else(|e| {
                    tracing::warn!("Cannot read the share's wallet chain: {e}");
                    share_chain_unknown = true;
                    None
                });
                let own = own.flatten().map(Zeroizing::new);
                keep_bitcoin::frost_psbt::group_wallet_chaincodes(&group, &versions, own.as_deref())
                    .ok()
                    .map(|chains| keep_frost_net::WalletChainIds {
                        chain_ids: chains.iter().map(keep_frost_net::wallet_chain_id).collect(),
                        share_chain_id: own.as_deref().map(keep_frost_net::wallet_chain_id),
                    })
            }
        };
        let latest = versions.len().checked_sub(1);
        let versions: Vec<WalletDescriptorVersionInfo> = versions
            .into_iter()
            .enumerate()
            .map(|(i, mut d)| {
                let chaincode = keep_bitcoin::parse_network(&d.network)
                    .ok()
                    .and_then(|network| {
                        keep_bitcoin::frost_psbt::bip86_wallet_chaincode(
                            &group,
                            &d.external_descriptor,
                            network,
                        )
                    })
                    .map(Zeroizing::new);
                let wallet_chain_id_hex = chaincode
                    .map(|c| keep_frost_net::wallet_chain_id(&c))
                    .filter(|id| ids.as_ref().is_some_and(|ids| ids.chain_ids.contains(id)))
                    .map(hex::encode);
                d.external_descriptor.zeroize();
                d.internal_descriptor.zeroize();
                WalletDescriptorVersionInfo {
                    version: d.version,
                    network: d.network,
                    created_at: d.created_at,
                    is_latest: Some(i) == latest,
                    wallet_chain_id_hex,
                }
            })
            .collect();
        let legacy =
            keep_frost_net::wallet_chain_id(&keep_core::frost_bip32::legacy_chaincode(&group));
        let legacy_hex = hex::encode(legacy);
        let on_a_version = |id: &str| {
            versions
                .iter()
                .any(|v| v.wallet_chain_id_hex.as_deref() == Some(id))
        };
        let share_chain_id_hex = ids
            .as_ref()
            .and_then(|ids| ids.share_chain_id)
            .map(hex::encode)
            .filter(|id| *id != legacy_hex && !on_a_version(id));
        // A share that cannot be read may carry its own chain, so the legacy
        // one is then named only through a stored version on it.
        let on_legacy = ids
            .as_ref()
            .is_some_and(|ids| ids.chain_ids.contains(&legacy));
        let legacy_chain_id_hex =
            (on_legacy && !share_chain_unknown && !on_a_version(&legacy_hex)).then_some(legacy_hex);
        Ok(WalletDescriptorVersions {
            versions,
            legacy_chain_id_hex,
            share_chain_id_hex,
            share_chain_unknown,
            chains_unavailable: ids.is_none(),
        })
    }

    pub fn wallet_descriptor_export(
        &self,
        group_pubkey: String,
        format: String,
    ) -> Result<String, KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;

        let desc = persistence::load_descriptor(&self.storage, &group_pubkey)?;

        match format.as_str() {
            "sparrow" => {
                let json = serde_json::json!({
                    "descriptor": desc.external_descriptor,
                    "internal_descriptor": desc.internal_descriptor,
                    "network": desc.network,
                });
                serde_json::to_string_pretty(&json)
                    .map_err(|e| KeepMobileError::Serialization { msg: e.to_string() })
            }
            "raw" => Ok(desc.external_descriptor),
            _ => Err(KeepMobileError::NotSupported {
                msg: format!("Unknown export format: {format}"),
            }),
        }
    }

    /// Repairs the descriptor index, which every descriptor save and delete
    /// refuses while it cannot be read. Each group this device holds a share
    /// of whose descriptor record is stored is added, and nothing is removed,
    /// so running it again once more shares read back recovers what an earlier
    /// run missed. Refused when no shares are listed. Returns how many
    /// descriptors the index lists afterwards.
    ///
    /// An index that cannot be read or parsed is replaced only with
    /// `replace_unreadable`, since the share list can under-report and a
    /// failed read may succeed later; otherwise its error is returned, which
    /// for one that will not parse starts with "Descriptor index is
    /// unreadable". Replacing leaves the
    /// descriptors it listed for groups not held here stored but unlisted
    /// until saved again, so the app passes `replace_unreadable` only after
    /// the user confirms, having retried first.
    pub fn wallet_descriptor_repair_index(
        &self,
        replace_unreadable: bool,
    ) -> Result<u32, KeepMobileError> {
        let _guard =
            self.descriptor_write_lock
                .lock()
                .map_err(|_| KeepMobileError::StorageError {
                    msg: "descriptor lock poisoned".into(),
                })?;
        let held = held_groups(&self.storage).ok_or_else(|| KeepMobileError::StorageError {
            msg: "The share registry cannot be read, so the held groups are unknown".into(),
        })?;
        let index = persistence::repair_descriptor_index(&self.storage, held, replace_unreadable)?;
        Ok(u32::try_from(index.len()).unwrap_or(u32::MAX))
    }

    pub fn wallet_descriptor_delete(&self, group_pubkey: String) -> Result<(), KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        persistence::delete_descriptor(&self.storage, &group_pubkey)
    }

    /// Register a wallet on a hardware NIP-46 signer and persist the result.
    ///
    /// On success the returned `DeviceRegistrationInfo` has its `hmac` field
    /// cleared so the raw registration token never crosses the UniFFI boundary
    /// into foreign code (Kotlin/Swift), where it could be inadvertently
    /// logged or displayed. The token itself is persisted on the wallet
    /// descriptor in secure storage.
    pub fn wallet_register_on_device(
        &self,
        group_pubkey: String,
        device_uri: String,
        wallet_name: Option<String>,
    ) -> Result<DeviceRegistrationInfo, KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;

        let name = wallet_name.unwrap_or_else(|| format!("keep-{}", &group_pubkey[..8]));
        if name.is_empty() {
            return Err(KeepMobileError::InvalidInput {
                msg: "wallet name must not be empty".into(),
            });
        }
        if name.len() > keep_nip46::MAX_WALLET_NAME_LEN {
            return Err(KeepMobileError::InvalidInput {
                msg: format!(
                    "wallet name exceeds {} bytes",
                    keep_nip46::MAX_WALLET_NAME_LEN
                ),
            });
        }

        let desc_initial = persistence::load_descriptor(&self.storage, &group_pubkey)?;

        let multipath = keep_bitcoin::multipath_from_external(&desc_initial.external_descriptor)
            .map_err(|e| KeepMobileError::InvalidInput {
                msg: format!("build multipath descriptor: {e}"),
            })?;

        // The relay list comes from the device URI, so it is attacker-
        // influenceable: pin it before anything is sent. Resolved here, off the
        // async block, so the probe and the live socket get the same proxy.
        let proxy = self.pinnable_proxy()?;
        let (device_signer, uri_relays, uri_secret) = keep_nip46::parse_bunker_url(&device_uri)
            .map_err(|e| KeepMobileError::InvalidInput {
                msg: format!("invalid device URI: {e}"),
            })?;
        // Only the pin read-modify-write needs the lock, so it is released
        // before the session below: that waits on a remote human pressing a
        // button (REGISTER_WALLET_TIMEOUT), and holding `cert_pin_lock` across
        // it would block every cert-pin FFI call, init and bunker start for
        // minutes on a URI naming unreachable relays. `live_pinning` snapshots
        // the pins into its own handle, so a later edit cannot reach this
        // socket whether the lock is held or not. Connect only to what the
        // probe verified: under strict pinning it drops an un-pinned relay
        // from the set rather than failing the whole call.
        let (verified_relays, pinning) = {
            let _cert = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let relays = self
                .runtime
                .block_on(self.verify_and_pin_relays(&uri_relays, proxy))?;
            (relays, self.live_pinning()?)
        };

        let (signer_hex, hmac_hex, device_info) = self.runtime.block_on(async {
            let client = keep_nip46::Nip46Client::connect_with(
                device_signer,
                verified_relays,
                uri_secret,
                proxy,
                Some(pinning),
            )
            .await
            .map_err(nip46_to_mobile_error)?;
            let signer_hex = hex::encode(client.signer_pubkey().to_bytes());

            let outcome: Result<(Option<String>, Option<keep_nip46::DeviceInfo>), KeepMobileError> =
                async {
                    client.connect().await.map_err(nip46_to_mobile_error)?;
                    // Best-effort: failure must not block registration.
                    let device_info = match client.get_device_info().await {
                        Ok(info) => Some(info),
                        Err(e) => {
                            tracing::warn!("get_device_info failed (best-effort): {e}");
                            None
                        }
                    };
                    if let Some(ref info) = device_info {
                        tracing::warn!(
                            kind = info.kind.as_str(),
                            "device metadata is self-reported by signer and not cryptographically verified",
                        );
                    }
                    let response = client
                        .register_wallet(&name, &multipath)
                        .await
                        .map_err(nip46_to_mobile_error)?;
                    Ok((
                        response.hmac.as_deref().map(|h| hex::encode(h.as_slice())),
                        device_info,
                    ))
                }
                .await;

            client.disconnect().await;
            outcome.map(|(hmac_hex, info)| (signer_hex, hmac_hex, info))
        })?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Atomically reload the descriptor under the storage lock so a
        // concurrent register/edit cannot drop our update.
        let persisted = {
            let _guard =
                self.descriptor_write_lock
                    .lock()
                    .map_err(|_| KeepMobileError::StorageError {
                        msg: "descriptor lock poisoned".into(),
                    })?;
            let mut desc = persistence::load_descriptor(&self.storage, &group_pubkey)?;
            let registration = DeviceRegistrationInfo {
                signer_pubkey: signer_hex,
                wallet_name: name,
                hmac: hmac_hex,
                registered_at: now,
                device_kind: device_info.as_ref().map(|d| d.kind.as_str().to_string()),
                fingerprint_hex: device_info
                    .as_ref()
                    .and_then(|d| d.fingerprint_bytes())
                    .map(hex::encode),
                firmware_version: device_info
                    .as_ref()
                    .and_then(|d| d.firmware_version.clone()),
            };
            if let Some(slot) = desc
                .device_registrations
                .iter_mut()
                .find(|r| r.signer_pubkey == registration.signer_pubkey)
            {
                *slot = registration.clone();
            } else {
                desc.device_registrations.push(registration.clone());
            }
            persistence::persist_descriptor(&self.storage, &desc)?;
            registration
        };

        // Strip the raw token before crossing the UniFFI boundary.
        Ok(DeviceRegistrationInfo {
            hmac: None,
            ..persisted
        })
    }

    pub fn wallet_descriptor_set_callbacks(&self, callbacks: Arc<dyn DescriptorCallbacks>) {
        self.runtime.block_on(async {
            *self.descriptor_callbacks.write().await = Some(callbacks);
        });
    }

    pub fn set_health_callbacks(&self, callbacks: Arc<dyn HealthCallbacks>) {
        self.runtime.block_on(async {
            *self.health_callbacks.write().await = Some(callbacks);
        });
    }

    pub fn set_state_callback(&self, callback: Arc<dyn KeepStateCallback>) {
        self.runtime.block_on(async {
            *self.state_callback.write().await = Some(callback);
        });
    }

    pub fn health_check(&self, timeout_secs: u64) -> Result<Vec<u16>, KeepMobileError> {
        if timeout_secs == 0 || timeout_secs > 300 {
            return Err(KeepMobileError::InvalidInput {
                msg: format!("timeout_secs must be between 1 and 300, got {timeout_secs}"),
            });
        }
        self.runtime.block_on(async {
            let (node, group_pubkey, result) = {
                // Clone the handle and drop the guard before the ping. The ping
                // sleeps out its full timeout unconditionally, up to 300s, and
                // tokio's RwLock is write-preferring, so a pending writer also
                // blocks new readers: holding this guard across the ping stalled
                // `invalidate_live_node` and every `node.read()` caller for the
                // whole window, on a healthy group. A share delete, an
                // active-share switch and each cert-pin edit all tear the node
                // down while holding their own locks, so the stall spread to
                // those too. Taking a handle lets the teardown proceed under us,
                // which is what the staleness check after the ping is for.
                let node = {
                    let node_guard = self.node.read().await;
                    Arc::clone(node_guard.as_ref().ok_or(KeepMobileError::NotInitialized)?)
                };
                let gp = hex::encode(node.group_pubkey());
                let r = node
                    .health_check(Duration::from_secs(timeout_secs))
                    .await
                    .map_err(|e| KeepMobileError::NetworkError { msg: e.to_string() })?;
                (node, gp, r)
            };

            // Pongs are only processed by the node's run task, so a teardown
            // during the ping means nothing could answer and every peer comes
            // back unresponsive. Reporting that would persist "all co-signers
            // dead" for a healthy group, which in a multisig pushes a user
            // toward recovery or rotation. Dropping the guard above is what
            // allows the teardown, so the result has to be checked against the
            // node that is live now before it is believed.
            let still_current = match self.node.read().await.as_ref() {
                Some(current) => Arc::ptr_eq(current, &node),
                None => false,
            };
            if !still_current {
                return Err(KeepMobileError::NetworkError {
                    msg: "node was replaced during the health check".into(),
                });
            }

            if let Some(cb) = self.health_callbacks.read().await.as_ref() {
                if let Err(e) = cb.on_health_check_complete(
                    result.responsive.clone(),
                    result.unresponsive.clone(),
                ) {
                    tracing::warn!("Health check callback failed: {e}");
                }
            }

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            for (idx, responsive) in result
                .responsive
                .iter()
                .map(|&idx| (idx, true))
                .chain(result.unresponsive.iter().map(|&idx| (idx, false)))
            {
                let existing_created_at =
                    persistence::existing_created_at(&self.storage, &group_pubkey, idx);
                if let Err(e) = persistence::persist_health_status(
                    &self.storage,
                    &KeyHealthStatusInfo {
                        group_pubkey: group_pubkey.clone(),
                        share_index: idx,
                        last_check_timestamp: now,
                        responsive,
                        created_at: existing_created_at.unwrap_or(now),
                        is_stale: false,
                        is_critical: false,
                    },
                ) {
                    tracing::warn!(
                        group_pubkey = %group_pubkey,
                        share_index = %idx,
                        error = %e,
                        "Failed to persist health status"
                    );
                }
            }

            Ok(result.responsive)
        })
    }

    pub fn health_status_list(&self) -> Vec<KeyHealthStatusInfo> {
        persistence::load_health_statuses(&self.storage)
    }

    pub fn wallet_descriptor_propose(
        &self,
        network: String,
        tiers: Vec<RecoveryTierConfig>,
    ) -> Result<String, KeepMobileError> {
        self.wallet_descriptor_propose_with_timeout(network, tiers, None)
    }

    pub fn wallet_descriptor_propose_with_timeout(
        &self,
        network: String,
        tiers: Vec<RecoveryTierConfig>,
        timeout_secs: Option<u64>,
    ) -> Result<String, KeepMobileError> {
        if !keep_frost_net::VALID_NETWORKS.contains(&network.as_str()) {
            return Err(KeepMobileError::NetworkError {
                msg: format!("Invalid network: {network}"),
            });
        }
        if let Some(t) = timeout_secs {
            if t == 0 || t > keep_frost_net::DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS {
                return Err(KeepMobileError::InvalidInput {
                    msg: format!(
                        "timeout_secs must be between 1 and {}, got {t}",
                        keep_frost_net::DESCRIPTOR_SESSION_MAX_TIMEOUT_SECS
                    ),
                });
            }
        }

        self.runtime.block_on(async {
            let session_id = {
                let node_guard = self.node.read().await;
                let node = node_guard.as_ref().ok_or(KeepMobileError::NotInitialized)?;

                let share_info = self
                    .storage
                    .get_share_metadata()
                    .ok_or(KeepMobileError::NotInitialized)?;

                let policy = build_wallet_policy(&tiers, share_info.total_shares)?;

                let (xpub, fingerprint) = node
                    .derive_account_xpub(&network)
                    .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;

                validate_xpub_network(&xpub, &network)?;

                node.request_descriptor_with_timeout(
                    policy,
                    &network,
                    &xpub,
                    &fingerprint,
                    timeout_secs,
                )
                .await
                .map_err(|e| KeepMobileError::NetworkError { msg: e.to_string() })?
            };

            self.descriptor_networks
                .lock()
                .map_err(|_| KeepMobileError::StorageError {
                    msg: "Descriptor networks lock poisoned".into(),
                })?
                .insert(session_id, network);

            Ok(hex::encode(session_id))
        })
    }

    pub fn wallet_descriptor_cancel(&self, session_id: String) -> Result<(), KeepMobileError> {
        let id = parse_session_id(&session_id)?;
        clear_descriptor_state(&self.descriptor_networks, &self.pending_contributions, &id);

        self.runtime.block_on(async {
            let node_guard = self.node.read().await;
            if let Some(node) = node_guard.as_ref() {
                node.cancel_descriptor_session(&id);
            }
        });
        Ok(())
    }

    pub fn wallet_descriptor_approve_contribution(
        &self,
        session_id: String,
    ) -> Result<(), KeepMobileError> {
        let id = parse_session_id(&session_id)?;

        let pending = {
            let guard =
                self.pending_contributions
                    .lock()
                    .map_err(|_| KeepMobileError::StorageError {
                        msg: "Pending contributions lock poisoned".into(),
                    })?;
            guard
                .get(&id)
                .filter(|c| c.created_at.elapsed() < DESCRIPTOR_SESSION_TIMEOUT)
                .cloned()
                .ok_or(KeepMobileError::Timeout)?
        };

        self.runtime.block_on(async {
            let node_guard = self.node.read().await;
            let node = node_guard.as_ref().ok_or(KeepMobileError::NotInitialized)?;

            let (xpub, fingerprint) = node
                .derive_account_xpub(&pending.network)
                .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;

            validate_xpub_network(&xpub, &pending.network)?;

            node.contribute_descriptor(id, &pending.initiator_pubkey, &xpub, &fingerprint)
                .await
                .map_err(|e| KeepMobileError::NetworkError { msg: e.to_string() })?;

            Ok::<(), KeepMobileError>(())
        })?;

        self.pending_contributions
            .lock()
            .map_err(|_| KeepMobileError::StorageError {
                msg: "Pending contributions lock poisoned".into(),
            })?
            .remove(&id);

        Ok(())
    }

    pub fn wallet_announce_xpubs(
        &self,
        xpubs: Vec<AnnouncedXpubInfo>,
    ) -> Result<(), KeepMobileError> {
        if xpubs.is_empty() {
            return Err(KeepMobileError::InvalidPolicy {
                msg: "empty xpub list".into(),
            });
        }
        let announced: Vec<keep_frost_net::AnnouncedXpub> = xpubs
            .into_iter()
            .map(|x| keep_frost_net::AnnouncedXpub {
                xpub: x.xpub,
                fingerprint: x.fingerprint,
                label: x.label,
            })
            .collect();

        self.runtime.block_on(async {
            let node_guard = self.node.read().await;
            let node = node_guard.as_ref().ok_or(KeepMobileError::NotInitialized)?;
            node.announce_xpubs(announced)
                .await
                .map_err(|e| KeepMobileError::NetworkError { msg: e.to_string() })?;
            Ok(())
        })
    }

    pub fn wallet_get_peer_recovery_xpubs(
        &self,
        share_index: u16,
    ) -> Result<Option<Vec<AnnouncedXpubInfo>>, KeepMobileError> {
        self.runtime.block_on(async {
            let node_guard = self.node.read().await;
            let node = node_guard.as_ref().ok_or(KeepMobileError::NotInitialized)?;
            Ok(node.get_peer_recovery_xpubs(share_index).map(|xpubs| {
                xpubs
                    .into_iter()
                    .map(|x| AnnouncedXpubInfo {
                        xpub: x.xpub,
                        fingerprint: x.fingerprint,
                        label: x.label,
                    })
                    .collect()
            }))
        })
    }

    pub fn get_relay_config(
        &self,
        group_pubkey: Option<String>,
    ) -> Result<RelayConfigInfo, KeepMobileError> {
        if let Some(ref pk) = group_pubkey {
            validate_hex_pubkey(pk)?;
        }
        let key = relay_config_key(group_pubkey.as_deref());
        let stored = persistence::load_relay_config(&self.storage, &key)?;
        // No saved config yet: pre-populate the reliable default relay so it
        // shows in the UI and is used immediately, rather than an empty list the
        // user has to fill in. An explicitly-saved empty list is left as-is.
        let config = stored.unwrap_or_else(unsaved_relay_config);
        Ok(RelayConfigInfo {
            frost_relays: config.frost_relays,
            profile_relays: config.profile_relays,
            bunker_relays: config.bunker_relays,
        })
    }

    pub fn save_relay_config(
        &self,
        group_pubkey: Option<String>,
        config: RelayConfigInfo,
    ) -> Result<(), KeepMobileError> {
        if let Some(ref pk) = group_pubkey {
            validate_hex_pubkey(pk)?;
        }
        let normalize_relays =
            |urls: Vec<String>, label: &str| -> Result<Vec<String>, KeepMobileError> {
                if urls.len() > keep_core::relay::MAX_RELAYS {
                    return Err(KeepMobileError::InvalidRelayUrl {
                        msg: format!(
                            "Too many {label} relays (max {})",
                            keep_core::relay::MAX_RELAYS
                        ),
                    });
                }
                let normalized = dedup_stable(
                    urls.iter()
                        .map(|u| keep_core::relay::normalize_relay_url(u)),
                );
                for url in &normalized {
                    network::validate_relay_url(url)?;
                }
                Ok(normalized)
            };
        let key = relay_config_key(group_pubkey.as_deref());
        let _guard = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let existing = match persistence::load_relay_config(&self.storage, &key) {
            Ok(Some(c)) => c,
            Ok(None) => persistence::StoredRelayConfig::default(),
            Err(e) => {
                return Err(KeepMobileError::StorageError {
                    msg: format!("failed to load existing relay config: {e}"),
                });
            }
        };
        let stored = persistence::StoredRelayConfig {
            frost_relays: normalize_relays(config.frost_relays, "FROST")?,
            profile_relays: normalize_relays(config.profile_relays, "profile")?,
            bunker_relays: normalize_relays(config.bunker_relays, "bunker")?,
            peer_policies: existing.peer_policies,
            kfp_v1_peer_policies: existing.kfp_v1_peer_policies,
            bunker_permissions: existing.bunker_permissions,
            bunker_permissions_scope: existing.bunker_permissions_scope,
        };
        persistence::persist_relay_config(&self.storage, &key, &stored)
    }

    pub fn delete_relay_config(&self, group_pubkey: Option<String>) -> Result<(), KeepMobileError> {
        if let Some(ref pk) = group_pubkey {
            validate_hex_pubkey(pk)?;
        }
        let key = relay_config_key(group_pubkey.as_deref());
        // Serialize against save_relay_config / persist_bunker_permissions, which
        // do a read-modify-write on this same key; without the lock a concurrent
        // persist could resurrect the record after the delete.
        let _guard = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.storage
            .delete_share_by_key(key)
            .map_err(|e| KeepMobileError::StorageError {
                msg: format!("failed to delete relay config: {e}"),
            })?;
        Ok(())
    }

    /// Replace a group's relay config that cannot be read. The lost record may
    /// have blocked peers, so the replacement blocks sending to and receiving
    /// from every share index this device does not hold. Those blocks travel
    /// with a backup, and a peer can only be allowed again where peer policies
    /// are edited. Relays start at the defaults an absent record reads, and
    /// NIP-46 grants start empty. A record a storage fault made unreadable is
    /// replaced too, so its relays are lost. A readable record is refused and
    /// an absent one is left absent. When no share of the group is
    /// listed, the reset is refused too, since a storage fault can hide a held
    /// share. `delete_relay_config` removes a record whose group is gone.
    pub fn reset_unreadable_relay_config(
        &self,
        group_pubkey: String,
    ) -> Result<(), KeepMobileError> {
        validate_hex_pubkey(&group_pubkey)?;
        let key = relay_config_key(Some(&group_pubkey));
        let _guard = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match persistence::load_relay_config(&self.storage, &key) {
            Ok(Some(_)) => {
                return Err(KeepMobileError::InvalidInput {
                    msg: "the relay config is readable".into(),
                })
            }
            Ok(None) => return Ok(()),
            Err(_) => {}
        }
        let group = group_pubkey.to_ascii_lowercase();
        let held: Vec<(u16, u16)> = self
            .storage
            .list_all_shares()
            .into_iter()
            .filter(|m| hex::encode(&m.group_pubkey) == group)
            .map(|m| (m.identifier, m.total_shares))
            .collect();
        let stored = blocking_relay_config(&held)?;
        persistence::persist_relay_config(&self.storage, &key, &stored)
    }

    pub fn get_kill_switch(&self) -> Result<bool, KeepMobileError> {
        if self
            .kill_switch_unsaved
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(true);
        }
        persistence::load_kill_switch(&self.storage, KILL_SWITCH_STORAGE_KEY)
    }

    pub fn set_kill_switch(&self, enabled: bool) -> Result<(), KeepMobileError> {
        self.write_kill_switch(enabled)
    }

    /// Engaging takes effect in memory before the write, so every signing
    /// path stops while it runs and after it fails. Releasing waits for the
    /// write to succeed.
    fn write_kill_switch(&self, enabled: bool) -> Result<(), KeepMobileError> {
        use std::sync::atomic::Ordering;
        let _write = self
            .kill_switch_write
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if enabled {
            self.kill_switch_unsaved.store(true, Ordering::Release);
            self.kill_switch.store(true, Ordering::Release);
        }
        persistence::persist_kill_switch(&self.storage, KILL_SWITCH_STORAGE_KEY, enabled)?;
        self.kill_switch_unsaved.store(false, Ordering::Release);
        self.kill_switch.store(enabled, Ordering::Release);
        Ok(())
    }

    /// Reread the stored switch into the flag, engaged when unreadable, so a
    /// read that failed at startup does not hold the flag engaged for good. An
    /// engagement that failed to save holds until a release saves.
    pub(crate) fn reload_kill_switch(&self) {
        let _write = self
            .kill_switch_write
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let engaged = self
            .kill_switch_unsaved
            .load(std::sync::atomic::Ordering::Acquire)
            || persistence::load_kill_switch(&self.storage, KILL_SWITCH_STORAGE_KEY)
                .unwrap_or(true);
        self.kill_switch
            .store(engaged, std::sync::atomic::Ordering::Release);
    }

    pub fn get_proxy_config(&self) -> Result<ProxyConfigInfo, KeepMobileError> {
        let stored = persistence::load_proxy_config(&self.storage, PROXY_CONFIG_STORAGE_KEY)?;
        let config = stored.unwrap_or_default();
        Ok(ProxyConfigInfo {
            enabled: config.enabled,
            port: config.port,
        })
    }

    /// Save the proxy setting. Returns whether it differs from the one
    /// stored, which is when the live node is torn down and the approver
    /// restarted under it. An unreadable stored setting counts as changed.
    pub fn save_proxy_config(&self, config: ProxyConfigInfo) -> Result<bool, KeepMobileError> {
        if config.port == 0 {
            return Err(KeepMobileError::InvalidInput {
                msg: "proxy port must be non-zero".into(),
            });
        }
        let stored = persistence::StoredProxyConfig {
            enabled: config.enabled,
            port: config.port,
        };
        self.store_proxy_config(&stored)
    }

    /// Whether strict certificate pinning is enabled. When true, connecting to a
    /// relay that has no pre-provisioned pin is rejected (fail-closed) instead of
    /// trusted-on-first-use, closing the first-connection MitM window that plain
    /// TOFU leaves open. Opt-in and disabled by default: enable it only after
    /// staging each relay's pin via `stage_certificate_pin`, or new connections
    /// to un-pinned relays will fail until their pins are provisioned.
    pub fn get_strict_cert_pinning(&self) -> Result<bool, KeepMobileError> {
        Ok(
            persistence::load_strict_pin_config(&self.storage, STRICT_PIN_CONFIG_STORAGE_KEY)?
                .unwrap_or_default()
                .enabled,
        )
    }

    /// Enable or disable strict certificate pinning (see `get_strict_cert_pinning`).
    ///
    /// A live node or approver captured the old setting when it was built, so
    /// a change tears it down here rather than leaving it running with the
    /// previous policy until the next start. An old setting that cannot be
    /// read may differ, so it counts as a change.
    pub fn set_strict_cert_pinning(&self, enabled: bool) -> Result<(), KeepMobileError> {
        let changed = {
            // Every relay probe and live pin read runs under this lock, so
            // taking it waits out one in flight. Once this returns, no probe
            // that read the old setting can still trust a relay on first use.
            // Released before the teardown below, which takes the lifecycle
            // lock, to keep the order node_lifecycle_lock -> cert_pin_lock.
            let _cert = self
                .cert_pin_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let changed = match persistence::load_strict_pin_config(
                &self.storage,
                STRICT_PIN_CONFIG_STORAGE_KEY,
            ) {
                Ok(old) => old.unwrap_or_default().enabled != enabled,
                Err(_) => true,
            };
            let config = persistence::StoredStrictPinConfig { enabled };
            persistence::persist_strict_pin_config(
                &self.storage,
                STRICT_PIN_CONFIG_STORAGE_KEY,
                &config,
            )?;
            changed
        };
        self.invalidate_live_node();
        if changed {
            self.stop_live_approver(approver::STRICT_PIN_CHANGE_STOP);
        }
        Ok(())
    }

    /// The active account's bunker config, or the default when no account is
    /// selected.
    pub fn get_bunker_config(&self) -> Result<BunkerConfigInfo, KeepMobileError> {
        let Some(group) = self.active_bunker_group()? else {
            return Ok(BunkerConfigInfo {
                enabled: false,
                authorized_clients: Vec::new(),
                revision: Some(0),
                account: None,
            });
        };
        nip46::with_bunker_config(self, &group, |config| {
            Ok(BunkerConfigInfo {
                enabled: config.enabled,
                authorized_clients: std::mem::take(&mut config.authorized_clients),
                revision: Some(config.client_list_revision),
                account: Some(group.clone()),
            })
        })
    }

    /// Saves the active account's bunker config. Refused when no account is
    /// selected, and with `BunkerConfigChanged` when `config.account` names
    /// another account than the active one.
    pub fn save_bunker_config(&self, config: BunkerConfigInfo) -> Result<(), KeepMobileError> {
        // Kept as one entry per key, the form a pairing counts and adds to.
        let mut config = config;
        config.authorized_clients = nip46::distinct_clients(&config.authorized_clients);
        // A listed client is always admitted only while the list fits the
        // engine's app table.
        if config.authorized_clients.len() > keep_nip46::PermissionManager::MAX_CONNECTED_APPS {
            return Err(KeepMobileError::TooManyAuthorizedClients {
                max: keep_nip46::PermissionManager::MAX_CONNECTED_APPS as u32,
            });
        }
        let group = self.require_bunker_group(config.account.as_deref())?;
        // Preserve the persisted transport key + connect secret so toggling the
        // bunker off/on (or any other config save) does not rotate the bunker://
        // URL out from under already-paired clients. The whole read-modify-write
        // runs under bunker_config_lock so a save that loaded a stale snapshot
        // (transport_secret: None) cannot clobber keys freshly generated and
        // persisted by a concurrent load_or_create_bunker_keys.
        nip46::with_bunker_config(self, &group, |stored| {
            // Again under the config lock, which a share delete erases under,
            // so a save that resolved an account since deleted or switched
            // away from writes nothing back for it.
            if self.active_bunker_group()?.as_deref() != Some(group.as_str()) {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
            if config
                .revision
                .is_some_and(|read| read != stored.client_list_revision)
            {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
            let listed: std::collections::HashSet<nostr_sdk::PublicKey> = config
                .authorized_clients
                .iter()
                .filter_map(|c| nostr_sdk::PublicKey::parse(c).ok())
                .collect();
            stored.nostrconnect_relays.retain(|client, _| {
                nostr_sdk::PublicKey::from_hex(client).is_ok_and(|pk| listed.contains(&pk))
            });
            let was_listed: std::collections::HashSet<nostr_sdk::PublicKey> = stored
                .authorized_clients
                .iter()
                .filter_map(|c| nostr_sdk::PublicKey::parse(c).ok())
                .collect();
            if config.revision.is_none() && !was_listed.is_subset(&listed) {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
            // Only a pairing or an accept lists a client together with its
            // grant, so one listed here has none. A grant stored for it, as a
            // pairing refused after its grant was written leaves, is dropped
            // under the relay config lock in this section, so listing the
            // client never restores it.
            let added: std::collections::HashSet<&nostr_sdk::PublicKey> =
                listed.difference(&was_listed).collect();
            if !added.is_empty() {
                let _relays = self
                    .relay_config_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                self.retain_bunker_permissions_locked(&group, |pk| {
                    !pk.is_some_and(|pk| added.contains(pk))
                })?;
            }
            stored.enabled = config.enabled;
            stored.authorized_clients = config.authorized_clients;
            stored.client_list_revision = stored.client_list_revision.wrapping_add(1);
            stored.retain_metadata(|client| listed.contains(client));
            for client in listed.difference(&was_listed) {
                stored.note_listed(client, || nip46::fallback_client_name(client));
            }
            persistence::persist_bunker_config(&self.storage, &bunker_config_key(&group), stored)
        })
    }

    pub fn create_backup(&self, passphrase: String) -> Result<Vec<u8>, KeepMobileError> {
        use keep_core::backup::{self, BackupConfig, BackupShare as CoreBackupShare};
        let passphrase = Zeroizing::new(passphrase);

        if passphrase.chars().count() < backup::MIN_PASSPHRASE_LEN {
            return Err(KeepMobileError::InvalidInput {
                msg: format!(
                    "Passphrase must be at least {} characters",
                    backup::MIN_PASSPHRASE_LEN
                ),
            });
        }

        let all_share_meta = match self.storage.read_share_registry() {
            ShareRegistryRead::Readable { shares, unreadable } if unreadable.is_empty() => shares,
            _ => {
                return Err(KeepMobileError::StorageError {
                    msg: "A stored share cannot be read, so the backup would be missing it".into(),
                })
            }
        };
        let mut backup_shares = Vec::with_capacity(all_share_meta.len());

        for meta in &all_share_meta {
            let group_hex = hex::encode(&meta.group_pubkey);
            let data = self.storage.load_share_by_key(group_hex.clone())?;
            let stored: StoredShareData =
                serde_json::from_slice(&data).map_err(|e| KeepMobileError::StorageError {
                    msg: format!("Failed to deserialize share data: {e}"),
                })?;
            let share_meta: keep_core::frost::ShareMetadata =
                serde_json::from_str(&stored.metadata_json).map_err(|e| {
                    KeepMobileError::StorageError {
                        msg: format!("Failed to deserialize share metadata: {e}"),
                    }
                })?;
            backup_shares.push(CoreBackupShare {
                identifier: share_meta.identifier,
                threshold: share_meta.threshold,
                total_shares: share_meta.total_shares,
                group_pubkey: hex::encode(share_meta.group_pubkey),
                name: share_meta.name.clone(),
                created_at: share_meta.created_at,
                last_used: share_meta.last_used,
                sign_count: share_meta.sign_count,
                did_backup: share_meta.did_backup,
                key_package: hex::encode(&stored.key_package_bytes),
                pubkey_package: hex::encode(&stored.pubkey_package_bytes),
                ciphersuite: stored.ciphersuite,
                group_subkey_secret: share_meta.group_subkey_secret.map(hex::encode),
                wallet_chaincode: share_meta.wallet_chaincode.map(hex::encode),
            });
        }

        // Reported, not refused. A backup missing a descriptor is a real hazard,
        // because the user restores from it elsewhere and then wipes the device
        // trusting it, but refusing the whole backup denies the shares too, and
        // the shares are the irreplaceable part while a descriptor is public
        // xpub data. Refusing also has no exit on the shipped consumer: the
        // error text is replaced by a static string and the one
        // `wallet_descriptor_delete` call site can only pass a group the list
        // returned, which by construction excludes the entry that is blocking.
        // So a single unreadable record would permanently deny every backup of
        // the share material behind a generic failure. The app learns of the
        // omission from `backup_descriptor_gaps` instead.
        // The same holds for an index that cannot be read, which no save or
        // delete gets past until `wallet_descriptor_repair_index` runs: the
        // descriptors of the groups held here are read without it, and any
        // other group's is left out.
        let (load, _) = descriptors_for_backup(
            &self.storage,
            all_share_meta
                .iter()
                .map(|meta| hex::encode(&meta.group_pubkey))
                .collect(),
        );
        if !load.unreadable.is_empty() {
            tracing::warn!(
                unreadable = %load.unreadable.join(", "),
                "backup omits descriptors whose records could not be read"
            );
        }
        let descriptors = load.loaded;
        let mut core_descriptors = Vec::with_capacity(descriptors.len());
        for d in &descriptors {
            let bytes = decode_hex(&d.group_pubkey, "descriptor group_pubkey")?;
            let group_pubkey = bytes_to_32(&bytes, "descriptor group_pubkey")?;
            let mut device_registrations = Vec::with_capacity(d.device_registrations.len());
            for reg in &d.device_registrations {
                let signer_bytes =
                    decode_hex(&reg.signer_pubkey, "device_registration signer_pubkey")?;
                let signer_pubkey =
                    bytes_to_32(&signer_bytes, "device_registration signer_pubkey")?;
                let hmac = match reg.hmac.as_deref() {
                    Some(h) => {
                        if !persistence::is_valid_hmac_hex(h) {
                            return Err(KeepMobileError::BackupError {
                                msg: "device_registration hmac has invalid hex length or format"
                                    .into(),
                            });
                        }
                        Some(Zeroizing::new(decode_hex(h, "device_registration hmac")?))
                    }
                    None => None,
                };
                let fingerprint = match reg.fingerprint_hex.as_deref() {
                    Some(s) => {
                        let bytes = decode_hex(s, "device_registration.fingerprint_hex")?;
                        if bytes.len() != 4 {
                            return Err(KeepMobileError::BackupError {
                                msg: format!(
                                    "device_registration.fingerprint_hex must decode to 4 bytes, got {}",
                                    bytes.len()
                                ),
                            });
                        }
                        let mut arr = [0u8; 4];
                        arr.copy_from_slice(&bytes);
                        if arr == [0u8; 4] {
                            return Err(KeepMobileError::BackupError {
                                msg: "device_registration.fingerprint_hex 00000000 is reserved by BIP32 for 'no parent'".into(),
                            });
                        }
                        Some(arr)
                    }
                    None => None,
                };
                if let Some(ref k) = reg.device_kind {
                    keep_nip46::validate_metadata_field(
                        "device_registration.device_kind",
                        k,
                        0,
                        keep_nip46::MAX_DEVICE_KIND_LEN,
                    )
                    .map_err(|e| KeepMobileError::BackupError { msg: e.to_string() })?;
                }
                if let Some(ref fw) = reg.firmware_version {
                    keep_nip46::validate_metadata_field(
                        "device_registration.firmware_version",
                        fw,
                        0,
                        keep_nip46::MAX_FIRMWARE_VERSION_LEN,
                    )
                    .map_err(|e| KeepMobileError::BackupError { msg: e.to_string() })?;
                }
                device_registrations.push(keep_core::DeviceRegistration {
                    signer_pubkey,
                    wallet_name: reg.wallet_name.clone(),
                    hmac,
                    registered_at: reg.registered_at,
                    device_kind: reg.device_kind.clone(),
                    fingerprint,
                    firmware_version: reg.firmware_version.clone(),
                });
            }
            let policy_hash = match d.policy_hash_hex.as_deref() {
                Some(h) => {
                    let bytes = decode_hex(h, "descriptor policy_hash")?;
                    bytes_to_32(&bytes, "descriptor policy_hash")?
                }
                None => [0u8; 32],
            };
            if d.version == 0 {
                return Err(KeepMobileError::BackupError {
                    msg: "descriptor version must be >= 1".into(),
                });
            }
            let previous_descriptor_hash = match d.previous_descriptor_hash_hex.as_deref() {
                Some(h) => {
                    let bytes = decode_hex(h, "descriptor previous_descriptor_hash")?;
                    Some(bytes_to_32(&bytes, "descriptor previous_descriptor_hash")?)
                }
                None => None,
            };
            let policy = match d.policy_json.as_deref() {
                Some(s) => Some(serde_json::from_str::<serde_json::Value>(s).map_err(|e| {
                    KeepMobileError::BackupError {
                        msg: format!("descriptor policy_json is not valid JSON: {e}"),
                    }
                })?),
                None => None,
            };
            core_descriptors.push(keep_core::wallet::WalletDescriptor {
                group_pubkey,
                external_descriptor: d.external_descriptor.clone(),
                internal_descriptor: d.internal_descriptor.clone(),
                network: d.network.clone(),
                created_at: d.created_at,
                device_registrations,
                policy_hash,
                version: d.version,
                previous_descriptor_hash,
                policy,
            });
        }

        let mut relay_configs = Vec::new();
        // `backup_shares` holds one entry per `all_share_meta` entry, in order.
        for (meta, share) in all_share_meta.iter().zip(&backup_shares) {
            let group_hex = hex::encode(&meta.group_pubkey);
            let key = relay_config_key(Some(&group_hex));
            let stored = match persistence::load_relay_config(&self.storage, &key) {
                Ok(stored) => stored,
                // Left out, a restore would enforce no peer blocks for this
                // group. The record that replaces it blocks every peer it
                // could have blocked, as `reset_unreadable_relay_config`
                // writes, and `backup_relay_config_gaps` reports it. Built from
                // the backed-up share's own metadata, which bounds the peers
                // after a restore.
                Err(e) => {
                    tracing::warn!(
                        group = %group_hex,
                        "backup blocks every peer of a group whose relay config cannot be read: {e}"
                    );
                    Some(
                        blocking_relay_config(&[(share.identifier, share.total_shares)])
                            .map_err(|e| KeepMobileError::BackupError { msg: e.to_string() })?,
                    )
                }
            };
            if let Some(stored) = stored {
                let group_pubkey = bytes_to_32(&meta.group_pubkey, "relay group_pubkey")?;
                relay_configs.push(keep_core::relay::RelayConfig {
                    group_pubkey,
                    frost_relays: stored.frost_relays,
                    profile_relays: stored.profile_relays,
                    bunker_relays: stored.bunker_relays,
                    peer_policies: stored.peer_policies,
                    kfp_v1_peer_policies: stored.kfp_v1_peer_policies,
                    // A grant is bound to this device's bunker transport
                    // key, which a backup does not carry.
                    bunker_permissions: Vec::new(),
                    auto_approve_kinds: Vec::new(),
                });
            }
        }

        let health_infos = persistence::load_health_statuses(&self.storage);
        let mut core_health = Vec::with_capacity(health_infos.len());
        for h in &health_infos {
            let bytes = decode_hex(&h.group_pubkey, "health group_pubkey")?;
            let group_pubkey = bytes_to_32(&bytes, "health group_pubkey")?;
            core_health.push(keep_core::wallet::KeyHealthStatus {
                group_pubkey,
                share_index: h.share_index,
                last_check_timestamp: h.last_check_timestamp,
                responsive: h.responsive,
                created_at: Some(h.created_at),
            });
        }

        let proxy = persistence::load_proxy_config(&self.storage, PROXY_CONFIG_STORAGE_KEY)?
            .unwrap_or_default();
        let core_proxy = if proxy.enabled {
            Some(keep_core::storage::ProxyConfig {
                enabled: proxy.enabled,
                port: proxy.port,
            })
        } else {
            None
        };

        let kill_switch = self.get_kill_switch()?;

        let config = BackupConfig {
            kill_switch,
            proxy: core_proxy,
        };

        backup::create_backup_from_data(
            Vec::new(),
            backup_shares,
            core_descriptors,
            relay_configs,
            core_health,
            config,
            Vec::new(),
            &passphrase,
        )
        .map_err(|e| KeepMobileError::BackupError { msg: e.to_string() })
    }

    /// The wallet descriptors `create_backup` would leave out right now, as far
    /// as this side can tell.
    ///
    /// A backup proceeds without a descriptor it cannot read, so the shares are
    /// never held hostage to one bad record, but a user who restores from it and
    /// wipes this device loses what locates the funds. Call this before offering
    /// the backup and show any gap.
    ///
    /// With `index_unreadable`, only the descriptors of groups held here are
    /// backed up and any other group's is left out, and every descriptor
    /// delete fails until `wallet_descriptor_repair_index` runs. Otherwise each
    /// group in `unreadable_groups` can be passed to `wallet_descriptor_delete`.
    /// A record stored but not listed in the index, which nothing here
    /// enumerates, is left out of a backup without showing up here, so an
    /// empty result is not proof the backup is complete.
    pub fn backup_descriptor_gaps(&self) -> BackupDescriptorGaps {
        let (load, index_unreadable) = descriptors_for_backup(
            &self.storage,
            held_groups(&self.storage).unwrap_or_default(),
        );
        BackupDescriptorGaps {
            index_unreadable,
            unreadable_groups: load.unreadable,
        }
    }

    /// The groups whose relay config `create_backup` would replace right now,
    /// because the stored record cannot be read.
    ///
    /// The backup carries default relays, no NIP-46 grants and every peer not
    /// held here blocked in its place, so a restore from it never lifts a
    /// block, but the relays and grants of the lost record are not in it. A
    /// storage fault that clears up is worth retrying, otherwise
    /// `reset_unreadable_relay_config` writes the same record on this device.
    /// Call this before offering the backup and show any gap. Refused when
    /// the share registry cannot be read, since the held groups are unknown.
    pub fn backup_relay_config_gaps(&self) -> Result<Vec<String>, KeepMobileError> {
        let mut groups =
            held_groups(&self.storage).ok_or_else(|| KeepMobileError::StorageError {
                msg: "The share registry cannot be read, so the held groups are unknown".into(),
            })?;
        groups.sort();
        groups.dedup();
        groups.retain(|group| {
            persistence::load_relay_config(&self.storage, &relay_config_key(Some(group))).is_err()
        });
        Ok(groups)
    }

    pub fn verify_backup(
        &self,
        data: Vec<u8>,
        passphrase: String,
    ) -> Result<BackupInfo, KeepMobileError> {
        let file_size = data.len();
        let decrypted = decrypt_backup_data(&data, &passphrase)?;
        check_backup_keys_on_legacy_chain(&decrypted)?;
        Ok(backup_info(&decrypted, file_size))
    }

    /// Restore a backup into the current mobile storage.
    ///
    /// Persistence is **not atomic**: shares, descriptors, relay configs, and
    /// health statuses are written sequentially via `SecureStorage`. A failure
    /// partway through may leave partial state. Callers should treat a
    /// returned error as "possibly partially restored" and retry or clean up.
    ///
    /// A backup's relay configs and health statuses are written only for the
    /// groups whose share or key it restores. Its descriptors are written for
    /// those groups and for groups neither held nor holding a descriptor here.
    /// Its proxy and kill switch are written only onto a device that held no
    /// share.
    pub fn restore_backup(
        &self,
        data: Vec<u8>,
        passphrase: String,
    ) -> Result<BackupInfo, KeepMobileError> {
        let file_size = data.len();
        let decrypted = decrypt_backup_data(&data, &passphrase)?;
        check_backup_keys_on_legacy_chain(&decrypted)?;
        let info = backup_info(&decrypted, file_size);

        let mut first_group_hex: Option<String> = None;

        let mut prepared_shares: Vec<(String, Vec<u8>, ShareMetadataInfo)> = Vec::new();
        let mut prepared_keys: Vec<(String, Vec<u8>, ShareMetadataInfo)> = Vec::new();
        let mut prepared_descriptors: Vec<WalletDescriptorInfo> = Vec::new();
        let mut prepared_relays: Vec<(String, persistence::StoredRelayConfig)> = Vec::new();
        let mut prepared_health: Vec<KeyHealthStatusInfo> = Vec::new();
        let mut prepared_chains: Vec<([u8; 32], Option<[u8; 32]>)> = Vec::new();

        for bs in &decrypted.shares {
            if bs.ciphersuite != keep_core::frost::Ciphersuite::Secp256k1Tr {
                tracing::warn!(
                    name = %bs.name,
                    "skipping non-secp256k1 share during restore: unsupported on mobile"
                );
                continue;
            }
            let mut key_package_bytes = Zeroizing::new(decode_hex(&bs.key_package, "key_package")?);
            let pubkey_package_bytes = decode_hex(&bs.pubkey_package, "pubkey_package")?;
            let group_pubkey_bytes = decode_hex(&bs.group_pubkey, "group_pubkey")?;
            let group_pubkey_32 = bytes_to_32(&group_pubkey_bytes, "group pubkey")?;

            let group_hex = bs.group_pubkey.to_ascii_lowercase();
            if first_group_hex.is_none() {
                first_group_hex = Some(group_hex.clone());
            }
            let name = cleaned_name(&bs.name, || fallback_name("Restored", &group_hex));

            let metadata = ShareMetadataInfo {
                name: name.clone(),
                identifier: bs.identifier,
                threshold: bs.threshold,
                total_shares: bs.total_shares,
                group_pubkey: group_pubkey_bytes,
                // Preserve what the backup recorded rather than asserting it.
                // Marking a share backed up when it was not suppresses the
                // prompt telling the user to back it up, and keep-core's own
                // restore already carries the recorded value through.
                did_backup: bs.did_backup,
            };

            let share_meta = keep_core::frost::ShareMetadata {
                identifier: bs.identifier,
                threshold: bs.threshold,
                total_shares: bs.total_shares,
                group_pubkey: group_pubkey_32,
                name: name.clone(),
                created_at: bs.created_at,
                last_used: bs.last_used,
                sign_count: bs.sign_count,
                did_backup: bs.did_backup,
                group_subkey_secret: bs
                    .group_subkey_secret
                    .as_deref()
                    .map(|s| {
                        bytes_to_32(
                            &decode_hex(s, "group_subkey_secret")?,
                            "group subkey secret",
                        )
                    })
                    .transpose()?,
                wallet_chaincode: bs
                    .wallet_chaincode
                    .as_deref()
                    .map(|s| {
                        let bytes = Zeroizing::new(decode_hex(s, "wallet_chaincode")?);
                        bytes_to_32(&bytes, "wallet chaincode")
                    })
                    .transpose()?,
            };

            let stored = StoredShareData {
                metadata_json: serde_json::to_string(&share_meta)
                    .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?,
                key_package_bytes: std::mem::replace(
                    &mut key_package_bytes,
                    Zeroizing::new(Vec::new()),
                ),
                pubkey_package_bytes,
                plaintext_mnemonic: None,
                ciphersuite: bs.ciphersuite,
            };

            let serialized = serde_json::to_vec(&stored)
                .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

            prepared_chains.push((group_pubkey_32, share_meta.wallet_chaincode));
            prepared_shares.push((group_hex, serialized, metadata));
        }

        for bk in &decrypted.keys {
            let secret_bytes = Zeroizing::new(decode_hex(&bk.secret, "key secret")?);
            // A key and a share of one group would land in the same slot, and
            // the share carries the group's wallet chaincode, so it is kept.
            if backup_key_shares_its_group(&decrypted, &secret_bytes)? {
                tracing::warn!("restore keeps a group's threshold share over its original key");
                continue;
            }

            let (key_package, pubkey_package, vk_bytes) = Self::build_nsec_packages(&secret_bytes)
                .map_err(|e| KeepMobileError::BackupError {
                    msg: format!("nsec conversion: {e}"),
                })?;

            let name = cleaned_name(&bk.name, || {
                fallback_name("Restored", &hex::encode(&vk_bytes[1..5]))
            });
            let (metadata_info, stored) = Self::build_nsec_share_data(
                key_package,
                pubkey_package,
                vk_bytes,
                name,
                None,
                // Keys carry no recorded flag to preserve, so this is a choice
                // rather than a restoration. It matches `import_nsec`, and it is
                // the safe direction: the flag tracks whether the user has saved
                // this key's seed words, which restoring a vault file does not
                // establish. Claiming otherwise hides the prompt to save them.
                false,
            )
            .map_err(|e| KeepMobileError::BackupError {
                msg: format!("nsec share data: {e}"),
            })?;

            let group_hex = hex::encode(&metadata_info.group_pubkey);
            if first_group_hex.is_none() {
                first_group_hex = Some(group_hex.clone());
            }

            let serialized = serde_json::to_vec(&stored)
                .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

            prepared_chains.push((
                bytes_to_32(&metadata_info.group_pubkey, "group pubkey")?,
                None,
            ));
            prepared_keys.push((group_hex, serialized, metadata_info));
        }

        // A backup's relay configs and health statuses are written only for
        // the groups whose share or key it writes. A restore refuses any group
        // already listed, so this keeps a backup from rewriting a held
        // account's peer policies or bunker permissions while bringing no share
        // for it.
        let restored: std::collections::HashSet<String> = prepared_shares
            .iter()
            .chain(prepared_keys.iter())
            .map(|(group_hex, _, _)| group_hex.clone())
            .collect();
        let mut skipped = 0usize;

        for wd in &decrypted.wallet_descriptors {
            let policy_hash_hex = if wd.policy_hash == [0u8; 32] {
                None
            } else {
                Some(hex::encode(wd.policy_hash))
            };
            let policy_json =
                match wd.policy.as_ref() {
                    Some(v) => Some(serde_json::to_string(v).map_err(|e| {
                        KeepMobileError::BackupError {
                            msg: format!("failed to serialize descriptor policy: {e}"),
                        }
                    })?),
                    None => None,
                };
            prepared_descriptors.push(WalletDescriptorInfo {
                group_pubkey: hex::encode(wd.group_pubkey),
                external_descriptor: wd.external_descriptor.clone(),
                internal_descriptor: wd.internal_descriptor.clone(),
                network: wd.network.clone(),
                created_at: wd.created_at,
                device_registrations: wd
                    .device_registrations
                    .iter()
                    .map(|r| DeviceRegistrationInfo {
                        signer_pubkey: hex::encode(r.signer_pubkey),
                        wallet_name: r.wallet_name.clone(),
                        hmac: r.hmac.as_deref().map(hex::encode),
                        registered_at: r.registered_at,
                        device_kind: r.device_kind.clone(),
                        fingerprint_hex: r.fingerprint.map(hex::encode),
                        firmware_version: r.firmware_version.clone(),
                    })
                    .collect(),
                policy_hash_hex,
                version: wd.version,
                previous_descriptor_hash_hex: wd.previous_descriptor_hash.map(hex::encode),
                policy_json,
            });
        }

        for rc in &decrypted.relay_configs {
            let group_hex = hex::encode(rc.group_pubkey);
            if !restored.contains(&group_hex) {
                skipped += 1;
                continue;
            }
            let stored_relay = persistence::StoredRelayConfig {
                frost_relays: rc.frost_relays.clone(),
                profile_relays: rc.profile_relays.clone(),
                bunker_relays: rc.bunker_relays.clone(),
                peer_policies: rc.peer_policies.clone(),
                kfp_v1_peer_policies: rc.kfp_v1_peer_policies.clone(),
                bunker_permissions: Vec::new(),
                bunker_permissions_scope: None,
            };
            prepared_relays.push((group_hex, stored_relay));
        }

        for hs in &decrypted.health_statuses {
            if !restored.contains(&hex::encode(hs.group_pubkey)) {
                skipped += 1;
                continue;
            }
            prepared_health.push(KeyHealthStatusInfo {
                group_pubkey: hex::encode(hs.group_pubkey),
                share_index: hs.share_index,
                last_check_timestamp: hs.last_check_timestamp,
                responsive: hs.responsive,
                created_at: hs.created_at.unwrap_or(hs.last_check_timestamp),
                is_stale: false,
                is_critical: false,
            });
        }
        if skipped > 0 {
            tracing::warn!(
                skipped,
                "restore skips settings of groups it restores no share or key for"
            );
        }

        let write = self
            .share_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Read under the lock, so an import or restore running alongside is
        // seen. A device with one share runs on it with no pointer written, so
        // an absent pointer alone does not mean no account is in use, and nor
        // does a share or registry that cannot be read. A share set aside is
        // still held, and a set of marks that cannot be read refuses.
        let had_shares = !self.storage.list_quarantined_share_keys()?.is_empty()
            || self.storage.has_share()
            || !matches!(
                self.storage.read_share_registry(),
                ShareRegistryRead::Readable { shares, unreadable }
                    if shares.is_empty() && unreadable.is_empty()
            );
        for (group_hex, _, _) in prepared_shares.iter().chain(prepared_keys.iter()) {
            if self.listed_share_identifier(group_hex)?.is_some() {
                return Err(KeepMobileError::BackupError {
                    msg: format!("key/share already exists for group {group_hex}"),
                });
            }
        }
        // Against the wallet versions stored here before this restore writes
        // any, so a share never joins a group whose stored wallet is on
        // another chain.
        // A stored version this backup holds as the same wallet version is one
        // an interrupted restore of it wrote, or the same wallet stored before,
        // and the backup's versions are checked against its shares and keys,
        // so it does not refuse the restore.
        for (group, chaincode) in &prepared_chains {
            let mut stored = self.stored_wallet_versions(group)?;
            stored.retain(|d| {
                !decrypted.wallet_descriptors.iter().any(|b| {
                    b.group_pubkey == d.group_pubkey
                        && b.version == d.version
                        && b.network == d.network
                        && b.external_descriptor == d.external_descriptor
                        && b.internal_descriptor == d.internal_descriptor
                })
            });
            keep_core::frost_bip32::check_share_on_versions_chain(group, &stored, *chaincode)
                .map_err(|e| wallet_chain_mismatch(group, &e))?;
        }

        // The proxy and kill switch govern every account on the device, so a
        // restore onto a device already holding one keeps its own: otherwise
        // restoring a backup could turn off the kill switch or the proxy the
        // device's accounts run under. Written before the shares, so no node
        // or bunker started from a restored share runs under the default, and
        // a failure here leaves nothing for the retry to refuse.
        if !had_shares {
            if let Some(proxy) = &decrypted.config.proxy {
                let stored_proxy = persistence::StoredProxyConfig {
                    enabled: proxy.enabled,
                    port: proxy.port,
                };
                self.store_proxy_config(&stored_proxy)?;
            }

            self.write_kill_switch(decrypted.config.kill_switch)?;
        }

        // Descriptors before the shares and keys. Only the share and key writes
        // are covered by the duplicate guard above, so a failure after them is
        // terminal: the retry sees the shares it wrote and refuses. Running the
        // descriptor writes first means a descriptor failure leaves nothing
        // behind, and `persist_descriptor` is idempotent for a group already in
        // the index, so the retry completes instead of being rejected.
        // A descriptor is kept for a group with no share, since a backup carries
        // every descriptor the device stored and the descriptor is what locates
        // the funds. So one for a group this restore does not write is written
        // only when that group is not held and has no descriptor stored, and
        // none is when the held groups cannot be read.
        let held = self.held_groups_with_legacy();
        let before = prepared_descriptors.len();
        prepared_descriptors.retain(|desc| {
            restored.contains(&desc.group_pubkey)
                || held.as_ref().is_some_and(|held| {
                    !held.contains(&desc.group_pubkey)
                        && matches!(
                            persistence::load_descriptor(&self.storage, &desc.group_pubkey),
                            Err(KeepMobileError::StorageNotFound)
                        )
                })
        });
        if prepared_descriptors.len() < before {
            tracing::warn!(
                skipped = before - prepared_descriptors.len(),
                "restore skips descriptors of groups held here or already described"
            );
        }
        // The backup's copy of a version stored here as the same wallet version
        // replaces it in place, so the device registrations stored with it are
        // merged in, the stored one kept for a device both name. Versions that
        // cannot be read leave the backup's row as it is, as before.
        for mut desc_info in prepared_descriptors {
            match persistence::load_descriptor_versions(&self.storage, &desc_info.group_pubkey) {
                Ok(stored) => {
                    if let Some(local) = stored.iter().find(|d| {
                        d.version == desc_info.version
                            && d.network == desc_info.network
                            && d.external_descriptor == desc_info.external_descriptor
                            && d.internal_descriptor == desc_info.internal_descriptor
                    }) {
                        let mut merged = local.device_registrations.clone();
                        for registration in desc_info.device_registrations.drain(..) {
                            if !merged.iter().any(|r| {
                                r.signer_pubkey
                                    .eq_ignore_ascii_case(&registration.signer_pubkey)
                            }) {
                                merged.push(registration);
                            }
                        }
                        desc_info.device_registrations = merged;
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "restore writes a descriptor whose stored versions cannot be read");
                }
            }
            persistence::persist_descriptor(&self.storage, &desc_info)?;
        }

        for (group_hex, _, _) in prepared_shares.iter().chain(prepared_keys.iter()) {
            self.erase_pending_before_import(group_hex)?;
        }

        // Before the shares, so a relay config that cannot be read or written
        // fails the restore while a retry is still accepted, and no node or
        // bunker on a restored share runs without the backup's peer policies.
        // Under the relay config lock, never writing the backup's grants. The
        // erase above has cleared any stored for a group no share holds, so
        // only those of a legacy single share of the group are kept.
        for (group_hex, mut stored_relay) in prepared_relays {
            let key = relay_config_key(Some(&group_hex));
            let _relays = self
                .relay_config_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = persistence::load_relay_config(&self.storage, &key)? {
                stored_relay.bunker_permissions = existing.bunker_permissions;
                stored_relay.bunker_permissions_scope = existing.bunker_permissions_scope;
            }
            persistence::persist_relay_config(&self.storage, &key, &stored_relay)?;
        }

        for (group_hex, serialized, metadata) in prepared_shares {
            self.storage
                .store_share_by_key(group_hex, serialized, metadata)?;
        }

        for (group_hex, serialized, metadata_info) in prepared_keys {
            self.storage
                .store_share_by_key(group_hex, serialized, metadata_info)?;
        }
        drop(write);

        for health_info in prepared_health {
            persistence::persist_health_status(&self.storage, &health_info)?;
        }

        // The pointer is set only on a device that held no share: setting it
        // anywhere else switches accounts without the cleanup a switch needs,
        // whether it names another account or could not be read.
        let _active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match self.storage.read_active_share_key() {
            signing_policy::StorageRead::Absent if !had_shares => {
                if let Some(group_hex) = first_group_hex {
                    let _ = self.storage.set_active_share_key(Some(group_hex));
                }
            }
            signing_policy::StorageRead::Unavailable => {
                tracing::warn!("active share unreadable; restore leaves it as it is");
            }
            _ => {}
        }

        Ok(info)
    }
}

/// The group of a backup's key, the x-only key of its secret, unless the
/// backup holds a secp256k1 share of that group, which is restored in its
/// place. `None` also for a secret that is not a valid key. A share the key
/// would give way to must have a key package and a public key package that
/// both read as that group's, a stricter check than loading a share makes, or
/// a usable key would be left out for a share that cannot load or sign.
fn backup_key_group(
    decrypted: &keep_core::backup::DecryptedBackup,
    secret: &[u8],
) -> Result<Option<[u8; 32]>, KeepMobileError> {
    let Ok(secret) = bitcoin::secp256k1::SecretKey::from_slice(secret) else {
        return Ok(None);
    };
    let secp = bitcoin::secp256k1::Secp256k1::signing_only();
    let group = secret.x_only_public_key(&secp).0.serialize();
    let group_hex = hex::encode(group);
    let mut shared = false;
    for share in decrypted.shares.iter().filter(|s| {
        s.ciphersuite == keep_core::frost::Ciphersuite::Secp256k1Tr
            && s.group_pubkey.eq_ignore_ascii_case(&group_hex)
    }) {
        let of_group = |vk: Option<Vec<u8>>| {
            vk.as_deref().and_then(|vk| vk.get(1..33)) == Some(group.as_slice())
        };
        let public = decode_hex(&share.pubkey_package, "pubkey_package")
            .ok()
            .and_then(|bytes| frost_secp256k1_tr::keys::PublicKeyPackage::deserialize(&bytes).ok())
            .and_then(|package| package.verifying_key().serialize().ok());
        let secret = decode_hex(&share.key_package, "key_package")
            .ok()
            .map(Zeroizing::new)
            .and_then(|bytes| frost_secp256k1_tr::keys::KeyPackage::deserialize(&bytes).ok())
            .and_then(|package| package.verifying_key().serialize().ok());
        if !of_group(public) || !of_group(secret) {
            return Err(KeepMobileError::BackupError {
                msg: format!(
                    "A share in this backup names group {group_hex} but is not a readable share \
                     of that group"
                ),
            });
        }
        shared = true;
    }
    Ok((!shared).then_some(group))
}

/// Whether a backup's key with `secret` gives way to a share of its group.
fn backup_key_shares_its_group(
    decrypted: &keep_core::backup::DecryptedBackup,
    secret: &[u8],
) -> Result<bool, KeepMobileError> {
    Ok(bitcoin::secp256k1::SecretKey::from_slice(secret).is_ok()
        && backup_key_group(decrypted, secret)?.is_none())
}

fn wallet_chain_mismatch(group: &[u8; 32], cause: &keep_core::error::KeepError) -> KeepMobileError {
    tracing::warn!("wallet chain mismatch: {cause}");
    KeepMobileError::WalletChainMismatch {
        group_pubkey: hex::encode(group),
    }
}

/// Refuse a backup holding a key whose secret is not 32 bytes of hex, or a
/// key beside a version of the key's group on another chain than its legacy
/// one. A key is restored here as a 1-of-1 share on that chain, which
/// keep-core's check of the backup does not assume, so verify and restore
/// hold it to the chain alike.
fn check_backup_keys_on_legacy_chain(
    decrypted: &keep_core::backup::DecryptedBackup,
) -> Result<(), KeepMobileError> {
    for key in &decrypted.keys {
        let secret = Zeroizing::new(decode_hex(&key.secret, "key secret")?);
        if secret.len() != 32 {
            return Err(KeepMobileError::BackupError {
                msg: "A key in this backup does not hold a 32-byte secret".into(),
            });
        }
        if let Some(group) = backup_key_group(decrypted, &secret)? {
            keep_core::frost_bip32::check_held_share_versions(
                &group,
                &decrypted.wallet_descriptors,
                None,
            )
            .map_err(|_| KeepMobileError::BackupError {
                msg: format!(
                    "This backup holds the key of group {} beside a wallet of that group on \
                     another wallet chain, so the key cannot be restored on its own chain",
                    hex::encode(group)
                ),
            })?;
        }
    }
    Ok(())
}

fn decrypt_backup_data(
    data: &[u8],
    passphrase: &str,
) -> Result<keep_core::backup::DecryptedBackup, KeepMobileError> {
    let passphrase = Zeroizing::new(passphrase.to_owned());
    if data.len() > keep_core::backup::MAX_BACKUP_SIZE {
        return Err(KeepMobileError::BackupError {
            msg: format!(
                "backup too large ({} bytes, max {})",
                data.len(),
                keep_core::backup::MAX_BACKUP_SIZE
            ),
        });
    }
    keep_core::backup::decrypt_backup(data, &passphrase)
        .map_err(|e| KeepMobileError::BackupError { msg: e.to_string() })
}

fn backup_info(decrypted: &keep_core::backup::DecryptedBackup, file_size: usize) -> BackupInfo {
    BackupInfo {
        key_count: decrypted.keys.len() as u32,
        share_count: decrypted.shares.len() as u32,
        descriptor_count: decrypted.wallet_descriptors.len() as u32,
        created_at: decrypted.created_at.clone(),
        file_size: file_size as u64,
    }
}

/// What a relay pin check admitted.
struct CheckedRelays {
    verified: Vec<String>,
    /// No relay could be connected to, as opposed to one skipped for its pin or
    /// refused for its certificate.
    none_reachable: bool,
    /// A probe completed for one of `verified`, rather than only finding a pin
    /// on record for it.
    any_confirmed: bool,
}

impl CheckedRelays {
    fn require_any(self) -> Result<Vec<String>, KeepMobileError> {
        if self.verified.is_empty() {
            return Err(keep_frost_net::FrostNetError::Transport(
                "No relays passed TLS certificate verification".into(),
            )
            .into());
        }
        Ok(self.verified)
    }

    /// For a DKG, whose key is spent once it starts: refuses a set in which every
    /// relay is unreachable or shows a certificate that is refused.
    fn require_any_confirmed(mut self) -> Result<Vec<String>, KeepMobileError> {
        if self.none_reachable {
            return Err(KeepMobileError::DkgNoRelayReachable);
        }
        if !self.any_confirmed {
            self.verified.clear();
        }
        self.require_any()
    }
}

fn decode_hex(hex_str: &str, label: &str) -> Result<Vec<u8>, KeepMobileError> {
    hex::decode(hex_str).map_err(|e| KeepMobileError::BackupError {
        msg: format!("hex decode {label}: {e}"),
    })
}

fn nip46_to_mobile_error(e: keep_core::error::KeepError) -> KeepMobileError {
    use keep_core::error::{KeepError, NetworkError};
    match e {
        KeepError::InvalidInput(msg) => KeepMobileError::InvalidInput { msg },
        KeepError::UserRejected => KeepMobileError::InvalidInput {
            msg: "request rejected".into(),
        },
        KeepError::RateLimited(_) => KeepMobileError::RateLimited,
        KeepError::CapacityExceeded(_) => KeepMobileError::RateLimited,
        KeepError::NetworkErr(NetworkError::Timeout { .. }) => KeepMobileError::Timeout,
        KeepError::NetworkErr(e) => KeepMobileError::NetworkError { msg: e.to_string() },
        KeepError::StorageErr(e) => KeepMobileError::StorageError { msg: e.to_string() },
        KeepError::CryptoErr(e) => KeepMobileError::FrostError { msg: e.to_string() },
        KeepError::Encryption(msg) => KeepMobileError::EncryptionError { msg },
        KeepError::Entropy(e) => KeepMobileError::EncryptionError { msg: e.to_string() },
        KeepError::Runtime(msg) => KeepMobileError::NotSupported { msg },
        other => KeepMobileError::NetworkError {
            msg: other.to_string(),
        },
    }
}

fn bytes_to_32(bytes: &[u8], label: &str) -> Result<[u8; 32], KeepMobileError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| KeepMobileError::BackupError {
        msg: format!("invalid {label} length: {} (expected 32)", bytes.len()),
    })
}

/// Parse a hex-encoded SHA-256 SPKI pin (64 hex chars) into its 32 bytes.
fn parse_spki_hash(spki_hash: &str) -> Result<[u8; 32], KeepMobileError> {
    bytes_to_32(&decode_hex(spki_hash, "SPKI hash")?, "SPKI hash")
}

/// Canonicalize an operator-supplied relay host to the exact key certificate pins
/// are stored and verified under, rejecting input that cannot be parsed to a host
/// (so a pin can never be stored under a scheme/port/case-variant that never
/// matches at verification time).
fn normalize_pin_host(hostname: &str) -> Result<String, KeepMobileError> {
    keep_frost_net::normalize_pin_hostname(hostname).ok_or_else(|| {
        KeepMobileError::InvalidRelayUrl {
            msg: "invalid relay hostname for certificate pin".into(),
        }
    })
}

/// How long a released hold lets a probe learn the host's key.
const PIN_RELEASE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Held hosts the user released, each with when, on both the monotonic clock
/// and the wall clock. A release is live only while both say less than
/// `PIN_RELEASE` has passed: the monotonic clock cannot be set back, and the
/// wall clock keeps counting while the device sleeps. Kept only in memory,
/// so a restart lapses every release.
#[derive(Default)]
struct PinReleases(std::sync::Mutex<HashMap<String, (std::time::Instant, std::time::SystemTime)>>);

impl PinReleases {
    fn map(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, (std::time::Instant, std::time::SystemTime)>>
    {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn release(&self, host: String) {
        self.map().insert(
            host,
            (std::time::Instant::now(), std::time::SystemTime::now()),
        );
    }

    fn live(&self, host: &str) -> bool {
        self.map().get(host).is_some_and(|(at, wall_at)| {
            at.elapsed() < PIN_RELEASE
                && std::time::SystemTime::now()
                    .duration_since(*wall_at)
                    .is_ok_and(|waited| waited < PIN_RELEASE)
        })
    }

    fn live_hosts(&self) -> Vec<String> {
        let hosts: Vec<String> = self.map().keys().cloned().collect();
        let mut live: Vec<String> = hosts.into_iter().filter(|h| self.live(h)).collect();
        live.sort();
        live
    }

    fn end(&self, host: &str) {
        self.map().remove(host);
    }

    fn end_all(&self) {
        self.map().clear();
    }
}

fn relay_host(relay: &str) -> Option<String> {
    url::Url::parse(relay)
        .ok()?
        .host_str()
        .and_then(keep_frost_net::normalize_pin_hostname)
}

/// Whether `relay`'s host waits on the user for a new pin.
fn relay_host_held(relay: &str, holds: &persistence::StoredPinHolds) -> bool {
    relay_host(relay).is_some_and(|host| holds.holds(&host))
}

/// Whether `relay` is a `wss` URL whose host has no provisioned certificate pin.
/// Uses the same host key as the verified-relay filter so strict mode skips
/// exactly the relays that filter would exclude. Non-`wss` or unparseable relays
/// are left to the normal verification path.
fn wss_relay_lacks_pin(relay: &str, pins: &keep_frost_net::CertificatePinSet) -> bool {
    match url::Url::parse(relay) {
        Ok(u) if u.scheme() == "wss" => u.host_str().map(|h| !pins.is_pinned(h)).unwrap_or(true),
        _ => false,
    }
}

/// The relay config a key with no saved config is shown and run with, so a
/// write that creates the config keeps those relays.
fn unsaved_relay_config() -> persistence::StoredRelayConfig {
    persistence::StoredRelayConfig {
        frost_relays: keep_core::relay::default_frost_relays(),
        bunker_relays: keep_core::relay::default_frost_relays(),
        ..Default::default()
    }
}

fn relay_config_key(group_pubkey: Option<&str>) -> String {
    match group_pubkey {
        Some(pk) => {
            let canonical = pk.to_ascii_lowercase();
            format!("{RELAY_CONFIG_KEY_PREFIX}{canonical}")
        }
        None => RELAY_CONFIG_GLOBAL_KEY.into(),
    }
}

/// What the active account resolves to for the bunker. See
/// `KeepMobile::resolve_bunker_account`.
pub(crate) enum BunkerAccount {
    /// A share held here, lowercase hex.
    Held(String),
    /// A share set aside, lowercase hex.
    SetAside(String),
    /// A key naming no share held here.
    NotHeld,
    /// No account is selected.
    None,
}

/// A move of the device-wide bunker record that could not finish, with the
/// account it goes to once that is known.
struct MigrationBlocked {
    owner: Option<String>,
    error: KeepMobileError,
}

/// Whether an unfinished move of the device-wide bunker record refuses an
/// access to `group`'s bunker state: unless its account is known to be
/// another, since the record can then never reach `group`.
fn migration_blocks(owner: Option<&str>, group: &str) -> bool {
    owner.is_none_or(|owner| owner.eq_ignore_ascii_case(group))
}

fn bunker_config_key(group_pubkey: &str) -> String {
    format!(
        "{BUNKER_CONFIG_STORAGE_KEY}:{}",
        group_pubkey.to_ascii_lowercase()
    )
}

/// The group a bunker grant scope names, as lowercase hex, when it parses.
fn scope_group(scope: &str) -> Option<String> {
    let (_, group) = scope.split_once(':')?;
    let group = group.to_ascii_lowercase();
    validate_hex_pubkey(&group).is_ok().then_some(group)
}

fn dedup_stable(iter: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    iter.filter(|s| seen.insert(s.clone())).collect()
}

fn clear_descriptor_state(
    nets: &std::sync::Mutex<HashMap<[u8; 32], String>>,
    pending: &std::sync::Mutex<HashMap<[u8; 32], PendingContribution>>,
    session_id: &[u8; 32],
) {
    if let Ok(mut n) = nets.lock() {
        n.remove(session_id);
    }
    if let Ok(mut p) = pending.lock() {
        p.remove(session_id);
    }
}

fn parse_session_id(hex: &str) -> Result<[u8; 32], KeepMobileError> {
    let bytes = hex::decode(hex).map_err(|_| KeepMobileError::InvalidSession)?;
    bytes
        .try_into()
        .map_err(|_| KeepMobileError::InvalidSession)
}

fn validate_xpub_network(xpub: &str, network: &str) -> Result<(), KeepMobileError> {
    let expected_prefix = match network {
        "bitcoin" => "xpub",
        "testnet" | "signet" | "regtest" => "tpub",
        _ => return Ok(()),
    };
    if !xpub.starts_with(expected_prefix) {
        return Err(KeepMobileError::FrostError {
            msg: format!("xpub prefix mismatch: expected {expected_prefix}* for network {network}"),
        });
    }
    Ok(())
}

fn build_wallet_policy(
    tiers: &[RecoveryTierConfig],
    total_shares: u16,
) -> Result<keep_frost_net::WalletPolicy, KeepMobileError> {
    use keep_frost_net::{KeySlot, PolicyTier, WalletPolicy};

    if tiers.is_empty() {
        return Err(KeepMobileError::FrostError {
            msg: "At least one recovery tier is required".into(),
        });
    }

    for tier in tiers {
        if tier.threshold == 0 {
            return Err(KeepMobileError::FrostError {
                msg: "Recovery tier threshold must be > 0".into(),
            });
        }
        if tier.threshold > u32::from(total_shares) {
            return Err(KeepMobileError::FrostError {
                msg: format!(
                    "Recovery tier threshold {} exceeds total shares {}",
                    tier.threshold, total_shares
                ),
            });
        }
        if tier.timelock_months == 0 {
            return Err(KeepMobileError::FrostError {
                msg: "Recovery tier timelock_months must be > 0".into(),
            });
        }
    }

    let recovery_tiers = tiers
        .iter()
        .map(|tier| {
            let key_slots = (1..=total_shares)
                .map(|i| KeySlot::Participant { share_index: i })
                .collect();
            PolicyTier {
                threshold: tier.threshold,
                key_slots,
                timelock_months: tier.timelock_months,
            }
        })
        .collect();

    Ok(WalletPolicy {
        recovery_tiers,
        version: keep_core::wallet::INITIAL_DESCRIPTOR_VERSION,
    })
}

impl KeepMobile {
    fn signing_hooks(
        &self,
        request_tx: mpsc::Sender<(SessionInfo, mpsc::Sender<bool>)>,
        own_identifier: u16,
    ) -> MobileSigningHooks {
        MobileSigningHooks {
            request_tx,
            pre_approved_hashes: self.pre_approved_hashes.clone(),
            own_identifier,
            own_requests_in_flight: self.own_requests_in_flight.clone(),
            storage: self.storage.clone(),
            kill_switch_unsaved: self.kill_switch_unsaved.clone(),
        }
    }

    /// The one implementation of both warden mutations, because the ordering is
    /// what is being protected and it was written out twice.
    ///
    /// The record goes before memory: a set committed to memory that storage
    /// never accepted would trust a signer across this process and not the
    /// next, and on the insert side that is a bundle attributed to a warden the
    /// device has no record of trusting. The reload comes last, so the stored
    /// policy is re-attributed against the set that actually persisted.
    fn mutate_trusted_wardens(
        &self,
        pubkey: [u8; POLICY_PUBKEY_LEN],
        trust: bool,
        authorization: Option<String>,
    ) -> Result<(), KeepMobileError> {
        let _governance = GOVERNANCE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let clock = self.policy_now(None)?;
        let mut policy = self.policy_write_lock()?;

        // Read from storage under the lock, because the epoch checked has to be
        // the one written, and memory does not hold it.
        let (set, device) = Self::governance_set(&self.storage)?;

        let first_warden = trust
            && set.wardens.is_empty()
            && matches!(
                persistence::load_policy_unless_missing(&self.storage),
                Err(KeepMobileError::StorageNotFound)
            );
        if !first_warden {
            if set.wardens.is_empty() {
                return Err(KeepMobileError::InvalidPolicy {
                    msg: "A policy is stored and no trusted warden remains to authorize this; \
                          wipe the app data to recover"
                        .into(),
                });
            }
            let authorization = authorization.ok_or_else(|| KeepMobileError::InvalidPolicy {
                msg: "Changing the trusted wardens needs an authorization from a trusted warden"
                    .into(),
            })?;
            let action = if trust {
                warden_auth::WardenAction::AddWarden
            } else {
                warden_auth::WardenAction::RemoveWarden
            };
            warden_auth::WardenAuthorization::from_hex(&authorization)?.authorize(
                action,
                &pubkey,
                &device,
                set.epoch,
                &set.wardens,
            )?;
        }

        // Checked after the authorization, so a change that would not happen
        // still never accepts one that does not verify.
        if set.wardens.contains(&pubkey) == trust {
            return Ok(());
        }

        let mut wardens = set.wardens;
        if trust {
            wardens.insert(pubkey);
        } else {
            wardens.remove(&pubkey);
            let stored = match persistence::load_policy_unless_missing(&self.storage) {
                Ok(bundle) => Some(Some(bundle)),
                Err(KeepMobileError::StorageNotFound) => None,
                Err(KeepMobileError::InvalidPolicy { .. }) => Some(None),
                Err(e) => return Err(e),
            };
            // The signer of the stored policy stays while it is stored, which
            // is what lets a lost wardens record be rebuilt from that signer
            // without trusting a warden that was taken out. A rotation away
            // from a compromised key installs a replacement signed by another
            // warden first. A record that cannot be read now may verify later,
            // so it refuses above; one that will never parse names no signer.
            if let Some(Some(bundle)) = &stored {
                if bundle.warden_pubkey == pubkey
                    && bundle.verify_signature().is_ok()
                    && bundle.verify_hash().is_ok()
                {
                    return Err(KeepMobileError::InvalidPolicy {
                        msg: "The stored policy's signer stays trusted while that policy is \
                              stored; install a replacement signed by another warden, or \
                              revoke the policy first"
                            .into(),
                    });
                }
            }
            // Emptying the set under a stored policy leaves nothing able to
            // revoke it, so the only way out is a wipe that loses the share.
            // A rotation adds the new key first and never gets here; the way
            // to disengage entirely is to revoke the policy first. Only keys
            // that can sign count, since one stored before keys were checked
            // as curve points keeps the set non-empty and revokes nothing.
            if stored.is_some()
                && !wardens
                    .iter()
                    .any(|key| k256::schnorr::VerifyingKey::from_bytes(key).is_ok())
            {
                return Err(KeepMobileError::InvalidPolicy {
                    msg: "Removing the last trusted warden would leave the stored policy with \
                          nothing able to revoke it; revoke the policy first"
                        .into(),
                });
            }
        }
        // The set and the advanced epoch land in one write, so the
        // authorization is spent exactly when the change takes effect.
        let next = persistence::WardenSet {
            wardens,
            epoch: Self::next_epoch(set.epoch)?,
            device: Some(device),
            restored: false,
        };
        persistence::persist_warden_set(&self.storage, &next)?;
        policy.set_trusted_wardens(next.wardens);
        Self::load_policy_into(&self.storage, &mut policy, clock);
        Ok(())
    }

    /// The stored warden set, or an empty one at epoch 0 when none was ever
    /// written, with its device id generated and stored first if it has none.
    /// A set that cannot be read is an error: without its epoch there is
    /// nothing to stop an authorization being replayed. Called only under
    /// `GOVERNANCE_LOCK`, so two callers cannot each generate a different id.
    ///
    /// A record from before the id existed gets one here, and an authorization
    /// signed before that cannot name it, so it is refused; the warden reads
    /// the id with [`Self::warden_governance`] and signs again.
    fn governance_set(
        storage: &Arc<dyn SecureStorage>,
    ) -> Result<(persistence::WardenSet, [u8; 32]), KeepMobileError> {
        let mut set =
            Self::stored_or_restored_wardens(storage)?.unwrap_or(persistence::WardenSet {
                wardens: std::collections::HashSet::new(),
                epoch: 0,
                device: None,
                restored: false,
            });
        let device = match set.device {
            Some(device) => device,
            None => {
                let device = keep_core::crypto::try_random_bytes::<32>()?;
                set.device = Some(device);
                persistence::persist_warden_set(storage, &set)?;
                device
            }
        };
        Ok((set, device))
    }

    /// The stored warden set, or `None` on a device that has never had one.
    ///
    /// A wardens record absent beside a stored policy was lost, not never
    /// written, since a policy only installs against a trusted warden. Storage
    /// that keeps each record in its own file can roll one back to nothing on a
    /// power loss while the policy survives. Writing an empty set there would
    /// leave the policy with nothing able to revoke it, and refusing would
    /// leave a wipe that loses the share as the only way out, so the set is
    /// rebuilt from the signer of the policy in force. That warden already
    /// governs the device through that policy; any others, and any removal of
    /// it, have to be made again. The rebuilt set gets a new device id, so no
    /// authorization signed before the loss applies at its epoch 0.
    ///
    /// A policy that does not verify names no signer to rebuild from, so that
    /// is refused and the device is recovered by wiping. Called only under
    /// `GOVERNANCE_LOCK`, for the same reason as [`Self::governance_set`].
    fn stored_or_restored_wardens(
        storage: &Arc<dyn SecureStorage>,
    ) -> Result<Option<persistence::WardenSet>, KeepMobileError> {
        match persistence::load_warden_set(storage) {
            Err(KeepMobileError::StorageNotFound) => {}
            other => return other.map(Some),
        }
        let signer = match persistence::load_policy_unless_missing(storage) {
            Err(KeepMobileError::StorageNotFound) => return Ok(None),
            Ok(bundle) if bundle.verify_signature().is_ok() && bundle.verify_hash().is_ok() => {
                bundle.warden_pubkey
            }
            Ok(_) | Err(KeepMobileError::InvalidPolicy { .. }) => {
                return Err(KeepMobileError::StorageError {
                    msg: "The trusted wardens record is missing beside a stored policy that \
                          does not verify, or whose record is missing too; wipe the app data \
                          to recover"
                        .into(),
                })
            }
            // A read that failed may succeed on the next call, so it is
            // reported as it is rather than as a reason to wipe.
            Err(e) => return Err(e),
        };
        let set = persistence::WardenSet {
            wardens: std::collections::HashSet::from([signer]),
            epoch: 0,
            device: Some(keep_core::crypto::try_random_bytes::<32>()?),
            restored: true,
        };
        persistence::persist_warden_set(storage, &set)?;
        tracing::warn!("Trusted wardens record was lost; restored from the stored policy's signer");
        Ok(Some(set))
    }

    fn next_epoch(epoch: u64) -> Result<u64, KeepMobileError> {
        epoch
            .checked_add(1)
            .ok_or_else(|| KeepMobileError::InvalidPolicy {
                msg: "The warden epoch is exhausted".into(),
            })
    }

    /// The account the bunker state of a call with no running server belongs
    /// to, resolved as `load_share_package` resolves the share a node is
    /// built from, but without writing anything: the platform's active key,
    /// else the one share the registry lists when none is unreadable, which
    /// is what a node is built on then, else the stored pointer. A key that
    /// names no share held here is `NotHeld`, and a set-aside one
    /// `SetAside`.
    pub(crate) fn resolve_bunker_account(&self) -> Result<BunkerAccount, KeepMobileError> {
        let key = match self.storage.get_active_share_key() {
            Some(key) => key,
            None => match self.storage.read_active_share_key() {
                signing_policy::StorageRead::Found { value } => {
                    self.single_held_share()?.unwrap_or(value)
                }
                signing_policy::StorageRead::Unavailable => {
                    return Err(KeepMobileError::StorageError {
                        msg: "The active account could not be read".into(),
                    })
                }
                signing_policy::StorageRead::Absent => match self.single_held_share()? {
                    Some(key) => key,
                    None => return Ok(BunkerAccount::None),
                },
            },
        };
        let key = key.to_ascii_lowercase();
        validate_hex_pubkey(&key).map_err(|_| KeepMobileError::StorageError {
            msg: "The active account pointer is malformed".into(),
        })?;
        self.held_account(key)
    }

    /// Whether `group`, lowercase hex, is a share held here, set aside, or
    /// neither. An error when the shares held cannot be read.
    fn held_account(&self, group: String) -> Result<BunkerAccount, KeepMobileError> {
        if self.is_quarantined(&group)? {
            return Ok(BunkerAccount::SetAside(group));
        }
        let held = self.read_held_groups_with_legacy()?;
        Ok(if held.contains(&group) {
            BunkerAccount::Held(group)
        } else {
            BunkerAccount::NotHeld
        })
    }

    /// The share `resolve_active_share` falls back to with no pointer
    /// stored, without the pointer or legacy-share writes it makes: the one
    /// share the registry lists when none is unreadable, or the legacy
    /// single share when it lists none. `None` when several are listed or
    /// none is held.
    fn single_held_share(&self) -> Result<Option<String>, KeepMobileError> {
        let ShareRegistryRead::Readable { shares, unreadable } = self.storage.read_share_registry()
        else {
            return Err(KeepMobileError::StorageError {
                msg: "The share registry cannot be read".into(),
            });
        };
        match (shares.as_slice(), unreadable.is_empty()) {
            ([only], true) => Ok(Some(hex::encode(&only.group_pubkey))),
            ([], true) if self.storage.has_share() => Ok(self
                .storage
                .get_share_metadata()
                .map(|meta| hex::encode(&meta.group_pubkey))),
            ([], false) => Err(KeepMobileError::StorageError {
                msg: "The stored share cannot be read".into(),
            }),
            _ => Ok(None),
        }
    }

    /// The active account's group as lowercase hex, `None` when no account
    /// is selected or the one selected is not held here. A set-aside account
    /// is refused, as a node is not built on it.
    pub(crate) fn active_bunker_group(&self) -> Result<Option<String>, KeepMobileError> {
        match self.resolve_bunker_account()? {
            BunkerAccount::Held(group) => Ok(Some(group)),
            BunkerAccount::SetAside(_) => Err(KeepMobileError::StorageError {
                msg: "The active share is set aside, select another account or restore it".into(),
            }),
            BunkerAccount::NotHeld | BunkerAccount::None => Ok(None),
        }
    }

    /// `active_bunker_group`, refusing when no account is selected, and with
    /// `BunkerConfigChanged` when `expected` names another account than the
    /// active one.
    pub(crate) fn require_bunker_group(
        &self,
        expected: Option<&str>,
    ) -> Result<String, KeepMobileError> {
        let active = self.active_bunker_group()?;
        if let Some(expected) = expected {
            if active.as_deref() != Some(expected.to_ascii_lowercase().as_str()) {
                return Err(KeepMobileError::BunkerConfigChanged);
            }
        }
        active.ok_or_else(|| KeepMobileError::StorageError {
            msg: "No active share set".into(),
        })
    }

    /// Moves the device-wide bunker config and grants from before bunker
    /// state was kept per account to one account, before an access to
    /// `group`'s bunker state, and refuses that access while the move blocks
    /// it, as `migration_blocks` decides.
    pub(crate) fn migrate_bunker_config(&self, group: &str) -> Result<(), KeepMobileError> {
        match self.run_bunker_migration() {
            Err(blocked) if migration_blocks(blocked.owner.as_deref(), group) => Err(blocked.error),
            _ => Ok(()),
        }
    }

    /// The move `migrate_bunker_config` makes, to the account the grants'
    /// scope names, or with no scope the account `resolve_bunker_account`
    /// finds. State whose account is not held here goes to no other account,
    /// and a record that loads but cannot be parsed never can, so both are
    /// deleted. Each step can be repeated, and once the account is recorded
    /// in the old record a later run finishes for it whatever is active by
    /// then. Callers hold `bunker_config_lock`; this takes
    /// `relay_config_lock` inside it.
    fn run_bunker_migration(&self) -> Result<(), MigrationBlocked> {
        use std::sync::atomic::Ordering;
        if self.bunker_config_migrated.load(Ordering::Acquire) {
            return Ok(());
        }
        let unknown = |error| MigrationBlocked { owner: None, error };
        let _relays = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let global_relays = persistence::load_relay_config(&self.storage, &relay_config_key(None));
        let old = match self
            .storage
            .load_share_by_key(BUNKER_CONFIG_STORAGE_KEY.into())
        {
            Ok(data) => {
                let data = Zeroizing::new(data);
                match serde_json::from_slice::<persistence::StoredBunkerConfig>(&data) {
                    Ok(old) => Some(old),
                    // The error is not logged as text, which can quote the
                    // secrets it failed on.
                    Err(e) => {
                        tracing::warn!(category = ?e.classify(), "deleting a bunker config from before accounts that cannot be parsed");
                        self.drop_old_bunker_config(global_relays.ok().flatten().as_mut())
                            .map_err(unknown)?;
                        self.bunker_config_migrated.store(true, Ordering::Release);
                        return Ok(());
                    }
                }
            }
            Err(KeepMobileError::StorageNotFound) => None,
            Err(e) => {
                tracing::warn!(error = %e, "the bunker config from before accounts cannot be read");
                return Err(unknown(KeepMobileError::BunkerLegacyRecordUnreadable));
            }
        };
        let Some(mut old) = old else {
            self.forget_disowned_groups();
            // Steps 1 to 3 are done, or there was never a record. A grant
            // left behind is moved to the held account its scope names, if
            // that account holds none yet, and cleared.
            let mut global = match global_relays {
                Ok(Some(global)) => global,
                Ok(None) => {
                    self.bunker_config_migrated.store(true, Ordering::Release);
                    return Ok(());
                }
                // With no bunker config left, any grant in it was moved
                // before that config was deleted, or was made under a
                // transport key that is gone and can never be restored.
                Err(e) => {
                    tracing::warn!(error = %e, "the global relay config cannot be read; leaving any bunker grants in it");
                    self.bunker_config_migrated.store(true, Ordering::Release);
                    return Ok(());
                }
            };
            let mut owner = None;
            if let Some(group) = global
                .bunker_permissions_scope
                .as_deref()
                .and_then(scope_group)
            {
                match self.held_account(group) {
                    Ok(BunkerAccount::Held(group) | BunkerAccount::SetAside(group)) => {
                        self.move_global_grants(&group, &global).map_err(|error| {
                            MigrationBlocked {
                                owner: Some(group.clone()),
                                error,
                            }
                        })?;
                        owner = Some(group);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "global bunker grants left in place until the shares held can be read");
                        return Ok(());
                    }
                }
            }
            self.clear_global_grants(&mut global)
                .map_err(|error| MigrationBlocked { owner, error })?;
            self.bunker_config_migrated.store(true, Ordering::Release);
            return Ok(());
        };
        let moved = self.move_old_bunker_config(&mut old, global_relays);
        for secret in [old.transport_secret.as_mut(), old.connect_secret.as_mut()]
            .into_iter()
            .flatten()
        {
            secret.zeroize();
        }
        moved?;
        self.forget_disowned_groups();
        self.bunker_config_migrated.store(true, Ordering::Release);
        Ok(())
    }

    /// The account the device-wide record goes to when it names none yet,
    /// read with the global relay config `global`: `Some(group)` to move it
    /// there, `None` to delete it, or `Err` to wait. A scope's account wins.
    /// Without one, a stored pointer naming a share not held or set aside
    /// decides, else the resolved account. A set-aside account keeps what is
    /// its own.
    fn old_bunker_config_owner(
        &self,
        global: Option<&persistence::StoredRelayConfig>,
    ) -> Result<Option<String>, ()> {
        let scope = global
            .and_then(|g| g.bunker_permissions_scope.as_deref())
            .and_then(scope_group);
        let account = match scope {
            Some(group) => self.held_account(group),
            // A stored pointer naming an account no longer held, or set
            // aside, is the account the old state may be from, whatever the
            // platform infers in its place: given to that other account, the
            // old clients would reach its key.
            None => match self.storage.read_active_share_key() {
                signing_policy::StorageRead::Found { value }
                    if validate_hex_pubkey(&value).is_ok() =>
                {
                    match self.held_account(value.to_ascii_lowercase()) {
                        Ok(BunkerAccount::Held(_)) => self.resolve_bunker_account(),
                        other => other,
                    }
                }
                _ => self.resolve_bunker_account(),
            },
        };
        match account {
            Ok(BunkerAccount::Held(group) | BunkerAccount::SetAside(group)) => Ok(Some(group)),
            Ok(BunkerAccount::NotHeld) => Ok(None),
            Ok(BunkerAccount::None) => Err(()),
            Err(e) => {
                tracing::warn!(error = %e, "the bunker config is not moved yet: its account cannot be told");
                Err(())
            }
        }
    }

    /// Steps 1 to 4 of `run_bunker_migration` for the device-wide record
    /// `old`, which still exists.
    fn move_old_bunker_config(
        &self,
        old: &mut persistence::StoredBunkerConfig,
        global_relays: Result<Option<persistence::StoredRelayConfig>, KeepMobileError>,
    ) -> Result<(), MigrationBlocked> {
        let unknown = |error| MigrationBlocked { owner: None, error };
        let readable = global_relays.is_ok();
        let mut global = global_relays.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "the global relay config cannot be read; its bunker grants are not moved");
            None
        });
        let group = match old.migrated_to.as_deref() {
            Some(group) => {
                let group = group.to_ascii_lowercase();
                validate_hex_pubkey(&group).map_err(|_| {
                    tracing::warn!("the bunker config from before accounts names a malformed account to move to");
                    unknown(KeepMobileError::BunkerLegacyRecordUnreadable)
                })?;
                // Resumed only for a share still here. One confirmed gone
                // takes the record with it rather than leave it for a share
                // imported again.
                match self.held_account(group.clone()) {
                    Ok(BunkerAccount::Held(_) | BunkerAccount::SetAside(_)) => group,
                    Ok(_) => {
                        tracing::warn!("deleting the bunker config of an account no longer held");
                        return self
                            .drop_old_bunker_config(global.as_mut())
                            .map_err(|error| MigrationBlocked {
                                owner: Some(group),
                                error,
                            });
                    }
                    Err(error) => {
                        return Err(MigrationBlocked {
                            owner: Some(group),
                            error,
                        })
                    }
                }
            }
            // A scope that cannot be read may name another account than the
            // one resolved, which would then take its credentials for good,
            // so this waits. `discard_unreadable_bunker_record` is the way
            // out when the global relay config never reads.
            None if !readable => {
                return Err(unknown(KeepMobileError::BunkerLegacyRecordUnreadable))
            }
            None => match self.old_bunker_config_owner(global.as_ref()) {
                Ok(Some(group)) => {
                    old.migrated_to = Some(group.clone());
                    persistence::persist_bunker_config(
                        &self.storage,
                        BUNKER_CONFIG_STORAGE_KEY,
                        old,
                    )
                    .map_err(unknown)?;
                    group
                }
                // Made under the transport key and connect secret of an
                // account no longer held: no other account may serve them.
                Ok(None) => {
                    tracing::warn!("deleting the bunker config of an account no longer held");
                    return self
                        .drop_old_bunker_config(global.as_mut())
                        .map_err(unknown);
                }
                Err(()) => {
                    return Err(unknown(KeepMobileError::StorageError {
                        msg: "The bunker config from before accounts cannot be given to one yet: select an account".into(),
                    }))
                }
            },
        };
        let owned = |error| MigrationBlocked {
            owner: Some(group.clone()),
            error,
        };
        // An account whose state was erased while this waited may be a
        // share imported again, which the record's clients must not reach.
        // A list that cannot be read keeps the move waiting.
        match self.disowned_groups() {
            Ok(disowned) if disowned.contains(&group) => {
                tracing::warn!("deleting the bunker config from before accounts: the account it would go to had its bunker state erased while it waited");
                return self.drop_old_bunker_config(global.as_mut()).map_err(owned);
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "the bunker config from before accounts is not moved: the accounts it may not go to cannot be read");
                return Err(owned(KeepMobileError::BunkerLegacyRecordUnreadable));
            }
        }
        let key = bunker_config_key(&group);
        let exists = match self.storage.load_share_by_key(key.clone()) {
            Ok(data) => {
                drop(Zeroizing::new(data));
                true
            }
            Err(KeepMobileError::StorageNotFound) => false,
            Err(e) => return Err(owned(e)),
        };
        if !exists {
            old.migrated_to = None;
            persistence::persist_bunker_config(&self.storage, &key, old).map_err(owned)?;
        }
        if let Some(global) = global.as_ref() {
            self.move_global_grants(&group, global).map_err(owned)?;
        }
        // Before the old record goes, so a crash between the two cannot
        // lose which account it went to.
        persistence::persist_group_set(
            &self.storage,
            BUNKER_LEGACY_OWNER_KEY,
            std::slice::from_ref(&group),
        )
        .map_err(owned)?;
        self.drop_old_bunker_config(global.as_mut()).map_err(owned)
    }

    /// The account the bunker record from before per-account state moved
    /// to, until `clear_legacy_bunker_owner` or that account's bunker state
    /// is erased. The blocking error while the record is there and not
    /// moved yet, even when its account is known, since a clear could not
    /// stop that account being reported again once the move completes.
    /// `None` when there was no such record, or it went to no account.
    pub(crate) fn legacy_bunker_owner(&self) -> Result<Option<String>, KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Err(blocked) = self.run_bunker_migration() {
            return Err(blocked.error);
        }
        self.read_legacy_bunker_owner()
    }

    /// The recorded owner as `legacy_bunker_owner` reports it, once the move
    /// is done. Any failure but not-found, a record that will not decrypt as
    /// much as one that will not parse, is `BunkerLegacyOwnerUnreadable`.
    /// Callers hold `bunker_config_lock`.
    fn read_legacy_bunker_owner(&self) -> Result<Option<String>, KeepMobileError> {
        match persistence::load_group_set(&self.storage, BUNKER_LEGACY_OWNER_KEY) {
            Ok(Some(groups)) => Ok(groups.into_iter().next()),
            Ok(None) => Err(KeepMobileError::BunkerLegacyOwnerUnreadable),
            Err(e) => {
                tracing::warn!(error = %e, "the account the bunker config from before accounts moved to cannot be read");
                Err(KeepMobileError::BunkerLegacyOwnerUnreadable)
            }
        }
    }

    /// The accounts `adopt_legacy_bunker_marks` applies to, sorted: the
    /// recorded owner while it is held or set aside, or every account held
    /// or set aside, the legacy single share included, when the owner cannot
    /// be read. An owner no longer held has its bunker state erased instead,
    /// and an error when that erase fails and it cannot be marked to erase
    /// either. Callers hold the share locks. Empty when
    /// there is nothing to apply to. The blocking error while the move is
    /// blocked, and an error when the accounts held cannot be read, which
    /// includes a legacy single share reported present whose group does not
    /// read.
    pub(crate) fn legacy_mark_targets(&self) -> Result<Vec<String>, KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Err(blocked) = self.run_bunker_migration() {
            return Err(blocked.error);
        }
        self.finish_pending_erases_locked();
        match self.read_legacy_bunker_owner() {
            Ok(Some(owner)) => match self.held_account(owner.clone())? {
                BunkerAccount::Held(group) | BunkerAccount::SetAside(group) => Ok(vec![group]),
                BunkerAccount::NotHeld | BunkerAccount::None => {
                    self.erase_unowned_bunker_config(&owner)?;
                    Ok(Vec::new())
                }
            },
            Ok(None) => Ok(Vec::new()),
            Err(KeepMobileError::BunkerLegacyOwnerUnreadable) => self.every_bunker_account(),
            Err(e) => Err(e),
        }
    }

    /// Every account held or set aside, the legacy single share included,
    /// sorted. An error when they cannot all be read, which includes a
    /// legacy single share reported present whose group does not read.
    fn every_bunker_account(&self) -> Result<Vec<String>, KeepMobileError> {
        let mut held = self.read_held_groups_with_legacy()?;
        for key in self.storage.list_quarantined_share_keys()? {
            if validate_hex_pubkey(&key).is_ok() {
                held.insert(key.to_ascii_lowercase());
            }
        }
        let mut held: Vec<String> = held
            .into_iter()
            .filter(|group| validate_hex_pubkey(group).is_ok())
            .collect();
        held.sort();
        Ok(held)
    }

    /// The plan `adopt_legacy_bunker_marks` left to finish, `None` when there
    /// is none. One that loads but does not parse is replaced by a plan of
    /// both marks over every account held or set aside, since any of them
    /// may be one it named, and is left as it is when those cannot be read.
    /// One that will not load is `BunkerLegacyMarksUnreadable`, as the fault
    /// may pass.
    pub(crate) fn legacy_marks_plan_or_widened(
        &self,
    ) -> Result<Option<persistence::StoredLegacyMarks>, KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match persistence::load_legacy_marks(&self.storage, BUNKER_LEGACY_MARKS_KEY) {
            Ok(persistence::LegacyMarksRead::Absent) => return Ok(None),
            Ok(persistence::LegacyMarksRead::Plan(plan)) => return Ok(Some(plan)),
            Ok(persistence::LegacyMarksRead::Corrupt) => {}
            Err(e) => {
                tracing::warn!(error = %e, "the bunker marks from before accounts still to apply cannot be read");
                return Err(KeepMobileError::BunkerLegacyMarksUnreadable);
            }
        }
        let plan = persistence::StoredLegacyMarks {
            revoke_all: true,
            rotate: true,
            groups: self.every_bunker_account()?,
        };
        tracing::warn!("the bunker marks from before accounts still to apply do not parse; revoking and rotating every account instead");
        persistence::persist_legacy_marks(&self.storage, BUNKER_LEGACY_MARKS_KEY, &plan)?;
        Ok(Some(plan))
    }

    /// `BunkerLegacyMarksPending` while the plan `adopt_legacy_bunker_marks`
    /// left names `group` or does not parse, and `BunkerLegacyMarksUnreadable`
    /// while it does not load, since its marks may not be in force for it
    /// yet.
    pub(crate) fn refuse_legacy_marks_pending(&self, group: &str) -> Result<(), KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match persistence::load_legacy_marks(&self.storage, BUNKER_LEGACY_MARKS_KEY) {
            Ok(persistence::LegacyMarksRead::Absent) => Ok(()),
            Ok(persistence::LegacyMarksRead::Plan(plan))
                if !plan.groups.iter().any(|g| g == group) =>
            {
                Ok(())
            }
            Ok(persistence::LegacyMarksRead::Plan(_)) => {
                Err(KeepMobileError::BunkerLegacyMarksPending)
            }
            Ok(persistence::LegacyMarksRead::Corrupt) => {
                tracing::warn!("refusing a bunker start: the bunker marks from before accounts still to apply do not parse");
                Err(KeepMobileError::BunkerLegacyMarksPending)
            }
            Err(e) => {
                tracing::warn!(error = %e, "refusing a bunker start: the bunker marks from before accounts still to apply cannot be read");
                Err(KeepMobileError::BunkerLegacyMarksUnreadable)
            }
        }
    }

    /// Erases the bunker state of `group`, whose share is confirmed gone, as
    /// a delete does: no account owns it, so an import or restore of the
    /// group starts afresh whatever becomes of the plan. An erase that fails
    /// leaves the group marked to erase, and an error when that mark cannot
    /// be written either. Callers hold the share locks and
    /// `bunker_config_lock`.
    fn erase_unowned_bunker_config(&self, group: &str) -> Result<(), KeepMobileError> {
        match self.erase_bunker_state_locked(group) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(error = %e, "the bunker state of an account no longer held is not erased yet; it is left to erase")
            }
        }
        self.mark_erase_pending_strict(group)
    }

    /// `mark_erase_pending`, but an error, writing nothing, when the list
    /// cannot be read or does not parse, so the caller keeps what would
    /// otherwise be the only record of the group. Callers hold
    /// `bunker_config_lock`.
    fn mark_erase_pending_strict(&self, group: &str) -> Result<(), KeepMobileError> {
        self.bunker_erase_pending_none
            .store(false, std::sync::atomic::Ordering::Release);
        let mut pending = persistence::load_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY)?
            .ok_or_else(|| KeepMobileError::StorageError {
                msg: "The list of bunker states left to erase cannot be parsed".into(),
            })?;
        if !pending.iter().any(|g| g == group) {
            pending.push(group.to_owned());
        }
        persistence::persist_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY, &pending)
    }

    /// For `reset_unreadable_legacy_marks`, the user's explicit reset:
    /// replaces a plan that is stored but will not load or parse with both
    /// marks over every account held or set aside. `StorageNotFound` when no
    /// plan is stored, and `InvalidInput` when it loads, writing nothing,
    /// as with an error reading the accounts held.
    pub(crate) fn reset_unreadable_legacy_marks_plan(&self) -> Result<(), KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match persistence::load_legacy_marks(&self.storage, BUNKER_LEGACY_MARKS_KEY) {
            Ok(persistence::LegacyMarksRead::Absent) => {
                return Err(KeepMobileError::StorageNotFound)
            }
            Ok(persistence::LegacyMarksRead::Plan(_)) => {
                return Err(KeepMobileError::InvalidInput {
                    msg: "The bunker changes from before accounts load; adopt them instead".into(),
                })
            }
            Ok(persistence::LegacyMarksRead::Corrupt) | Err(_) => {}
        }
        let plan = persistence::StoredLegacyMarks {
            revoke_all: true,
            rotate: true,
            groups: self.every_bunker_account()?,
        };
        tracing::warn!("resetting the bunker marks from before accounts that cannot be read: revoking and rotating every account");
        persistence::persist_legacy_marks(&self.storage, BUNKER_LEGACY_MARKS_KEY, &plan)
    }

    /// Whether `adopt_legacy_bunker_marks` writes its marks to `group`, an
    /// account in its plan: `true` while the share is held or set aside. A
    /// share gone has its bunker state erased, as a delete does, and is
    /// `false`. An error when that cannot be told, or the erase fails and it
    /// cannot be marked to erase either. Callers hold the share locks.
    pub(crate) fn legacy_mark_writes_to(&self, group: &str) -> Result<bool, KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.finish_pending_erases_locked();
        match self.share_gone(group) {
            Some(false) => return Ok(true),
            Some(true) => {}
            None => {
                return Err(KeepMobileError::StorageError {
                    msg: "The shares held cannot be read".into(),
                })
            }
        }
        self.erase_unowned_bunker_config(group)?;
        Ok(false)
    }

    /// Stores `plan`, deleting it once no account is left in it.
    pub(crate) fn persist_legacy_marks_plan(
        &self,
        plan: &persistence::StoredLegacyMarks,
    ) -> Result<(), KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        persistence::persist_legacy_marks(&self.storage, BUNKER_LEGACY_MARKS_KEY, plan)
    }

    /// Holds `active_share_lock` and `share_write_lock`, in that order, so
    /// no share is added, deleted, set aside or restored meanwhile.
    pub(crate) fn share_locks(
        &self,
    ) -> (std::sync::MutexGuard<'_, ()>, std::sync::MutexGuard<'_, ()>) {
        let active = self
            .active_share_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let write = self
            .share_write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        (active, write)
    }

    pub(crate) fn clear_legacy_bunker_owner(&self) -> Result<(), KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        persistence::persist_group_set(&self.storage, BUNKER_LEGACY_OWNER_KEY, &[])
    }

    /// Deletes the device-wide record and clears the grants from `global`,
    /// the global relay config when it could be read. Callers hold
    /// `relay_config_lock`.
    fn drop_old_bunker_config(
        &self,
        global: Option<&mut persistence::StoredRelayConfig>,
    ) -> Result<(), KeepMobileError> {
        match self
            .storage
            .delete_share_by_key(BUNKER_CONFIG_STORAGE_KEY.into())
        {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => {}
            Err(e) => return Err(e),
        }
        match global {
            Some(global) => self.clear_global_grants(global),
            None => Ok(()),
        }
    }

    /// For `discard_unreadable_bunker_record`, the user's explicit reset: deletes
    /// an old device-wide record that is there but does not load, names a
    /// malformed account, or names none while the global relay config that
    /// would name it does not load, or while the accounts it may not go to
    /// cannot be read, and the global grants when they can be read and are
    /// not scoped to another account, so it holds no account back. With
    /// `active`, the account active for the
    /// discard, a record that loads and goes to another account held or set
    /// aside is refused with `BunkerDiscardRefused`, writing nothing.
    pub(crate) fn discard_unreadable_old_bunker_config(
        &self,
        active: Option<&str>,
    ) -> Result<(), KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _relays = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match self
            .storage
            .load_share_by_key(BUNKER_CONFIG_STORAGE_KEY.into())
        {
            Ok(data) => {
                let data = Zeroizing::new(data);
                let global = persistence::load_relay_config(&self.storage, &relay_config_key(None));
                let migrated_to =
                    match serde_json::from_slice::<persistence::StoredBunkerConfig>(&data) {
                        Ok(mut old) => {
                            for secret in
                                [old.transport_secret.as_mut(), old.connect_secret.as_mut()]
                                    .into_iter()
                                    .flatten()
                            {
                                secret.zeroize();
                            }
                            Some(old.migrated_to)
                        }
                        Err(_) => None,
                    };
                let stuck = match &migrated_to {
                    Some(Some(group)) => validate_hex_pubkey(group).is_err(),
                    Some(None) => global.is_err(),
                    None => true,
                } || self.disowned_groups().is_err();
                if !stuck {
                    return Ok(());
                }
                if let (Some(active), Some(migrated_to)) = (active, &migrated_to) {
                    self.refuse_discard_of_another_accounts_record(
                        active,
                        migrated_to.as_deref(),
                        global.as_ref().ok().map(Option::as_ref),
                    )?;
                }
                tracing::warn!("discarding the bunker config from before accounts, which cannot be given to an account");
                self.drop_old_bunker_record_for_discard(global.ok().flatten(), active)
            }
            Err(KeepMobileError::StorageNotFound) => Ok(()),
            // Unreadable cannot be told apart from a transient fault, so it is discarded only on this explicit reset.
            Err(e) => {
                tracing::warn!(error = %e, "discarding the unreadable bunker config from before accounts");
                let global = persistence::load_relay_config(&self.storage, &relay_config_key(None))
                    .ok()
                    .flatten();
                self.drop_old_bunker_record_for_discard(global, active)
            }
        }
    }

    /// The deletes of `discard_unreadable_old_bunker_config`: the old record,
    /// and the grants in `global` unless their scope names an account held
    /// or set aside other than `active`, or one that cannot be told. Grants
    /// left are for `run_bunker_migration` to move to the account their
    /// scope names, so it is not marked done then. Callers hold
    /// `bunker_config_lock` and `relay_config_lock`.
    fn drop_old_bunker_record_for_discard(
        &self,
        mut global: Option<persistence::StoredRelayConfig>,
        active: Option<&str>,
    ) -> Result<(), KeepMobileError> {
        let scoped_elsewhere = global
            .as_ref()
            .and_then(|g| g.bunker_permissions_scope.as_deref())
            .and_then(scope_group)
            .filter(|group| Some(group.as_str()) != active)
            .is_some_and(|group| {
                !matches!(
                    self.held_account(group),
                    Ok(BunkerAccount::NotHeld | BunkerAccount::None)
                )
            });
        if scoped_elsewhere {
            tracing::warn!("leaving the global bunker grants for the account their scope names");
            global = None;
        }
        self.drop_old_bunker_config(global.as_mut())?;
        self.forget_disowned_groups();
        if !scoped_elsewhere {
            self.bunker_config_migrated
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    /// For a discard of the device-wide bunker record that loads, with
    /// `active` the account active for it: refuses when the record goes to
    /// another account held or set aside, as its move would decide from
    /// `migrated_to`, else from `global`, the global relay config when it
    /// reads. An owner that cannot be told while it could be is refused too.
    /// Callers hold `bunker_config_lock` and `relay_config_lock`.
    fn refuse_discard_of_another_accounts_record(
        &self,
        active: &str,
        migrated_to: Option<&str>,
        global: Option<Option<&persistence::StoredRelayConfig>>,
    ) -> Result<(), KeepMobileError> {
        let owner = match (migrated_to, global) {
            (Some(group), _) if validate_hex_pubkey(group).is_ok() => group.to_ascii_lowercase(),
            (Some(_), _) | (None, None) => return Ok(()),
            (None, Some(global)) => match self.old_bunker_config_owner(global) {
                Ok(Some(group)) => group,
                Ok(None) => return Ok(()),
                Err(()) => return Err(KeepMobileError::StorageError {
                    msg:
                        "The account the bunker settings from before accounts go to cannot be told"
                            .into(),
                }),
            },
        };
        if owner.eq_ignore_ascii_case(active) {
            return Ok(());
        }
        let reason = match self.held_account(owner)? {
            BunkerAccount::Held(_) => BunkerDiscardRefusal::OtherAccountHeld,
            BunkerAccount::SetAside(_) => BunkerDiscardRefusal::OtherShareSetAside,
            BunkerAccount::NotHeld | BunkerAccount::None => return Ok(()),
        };
        Err(KeepMobileError::BunkerDiscardRefused { reason })
    }

    /// Before `group`'s share is deleted, moves the device-wide bunker record
    /// while `group` is still held and still the account it may resolve to,
    /// so that record is erased with the share rather than reaching the share
    /// left. When the move is blocked and its account cannot be told, the
    /// record is bound to `group` if it can be read. One that cannot be
    /// read while `group` may own it refuses the delete with
    /// `BunkerLegacyRecordUnreadable`, since it could reach the share left
    /// once it reads, unless `lost`: a share confirmed lost is discarded
    /// with the record. Callers hold `active_share_lock`.
    fn settle_old_bunker_record_for(&self, group: &str, lost: bool) -> Result<(), KeepMobileError> {
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Err(blocked) = self.run_bunker_migration() else {
            return Ok(());
        };
        if blocked.owner.is_some() {
            return Ok(());
        }
        // Only the stored pointer, never the platform's inference: an
        // unknown owner may be a passing fault while it names another
        // account, which would then lose its old clients to `group`.
        let deleting_the_pointed = match self.storage.read_active_share_key() {
            signing_policy::StorageRead::Absent => true,
            signing_policy::StorageRead::Found { value } => value.eq_ignore_ascii_case(group),
            signing_policy::StorageRead::Unavailable => false,
        };
        if !deleting_the_pointed {
            tracing::warn!(error = %blocked.error, "the bunker config from before accounts is left in place: the active account is another or cannot be read");
            return Ok(());
        }
        let _relays = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match persistence::load_bunker_config(&self.storage, BUNKER_CONFIG_STORAGE_KEY) {
            Ok(Some(mut old)) => {
                let bound = if old.migrated_to.is_some() {
                    Ok(())
                } else {
                    match persistence::load_relay_config(&self.storage, &relay_config_key(None)) {
                        // The grant scope it would hold may name another
                        // account than the pointer.
                        Err(e) => {
                            tracing::warn!(error = %e, "refusing a share delete: the account the bunker config from before accounts belongs to cannot be read");
                            Err(KeepMobileError::BunkerLegacyRecordUnreadable)
                        }
                        // A scope names the account it was made for, which
                        // wins over the pointer.
                        Ok(global) => {
                            let owner = global
                                .as_ref()
                                .and_then(|g| g.bunker_permissions_scope.as_deref())
                                .and_then(scope_group)
                                .unwrap_or_else(|| group.to_ascii_lowercase());
                            old.migrated_to = Some(owner);
                            persistence::persist_bunker_config(
                                &self.storage,
                                BUNKER_CONFIG_STORAGE_KEY,
                                &old,
                            )
                        }
                    }
                };
                for secret in [old.transport_secret.as_mut(), old.connect_secret.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    secret.zeroize();
                }
                bound?;
            }
            Ok(None) => {}
            Err(e) if lost => {
                tracing::warn!(error = %e, "discarding the unreadable bunker config from before accounts with a lost share");
                let mut global =
                    persistence::load_relay_config(&self.storage, &relay_config_key(None))
                        .ok()
                        .flatten();
                self.drop_old_bunker_config(global.as_mut())?;
                self.bunker_config_migrated
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            Err(e) => {
                tracing::warn!(error = %e, "refusing a share delete: the bunker config from before accounts cannot be read");
                return Err(KeepMobileError::BunkerLegacyRecordUnreadable);
            }
        }
        Ok(())
    }

    /// Erases `group`'s bunker state before one of its shares is deleted,
    /// unless `kept` says a share of the group stays held, so no delete
    /// leaves the state behind, and an error, deleting nothing, when it
    /// cannot. `kept` is `None` when that cannot be read, which leaves the
    /// erase to the check after the delete. The group is marked to erase
    /// first, so a delete cut short still leaves the erase to a later bunker
    /// access, delete, or import of the group. The node is torn down before
    /// the erase, so a bunker serving the group writes back neither grants
    /// nor keys after it.
    fn erase_bunker_state_before_delete(
        &self,
        group: &str,
        kept: Option<bool>,
    ) -> Result<(), KeepMobileError> {
        let group = group.to_ascii_lowercase();
        {
            let _bunker = self
                .bunker_config_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.mark_erase_pending(&group)?;
        }
        match kept {
            Some(true) => return Ok(()),
            Some(false) => {}
            None => {
                tracing::warn!("erasing the bunker state of a share to delete: whether another share of its group stays held cannot be read");
            }
        }
        self.invalidate_live_node();
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.erase_bunker_state_locked(&group).map(|_| ())
    }

    /// After a delete that `erase_bunker_state_before_delete` let go ahead,
    /// `erase_bunker_state` once `group`'s share is gone: no longer held, as
    /// the legacy slot or under its key, and not set aside. A share still
    /// held keeps its state. `finish_pending_erases_locked` then lets go of
    /// the mark, which stays while that cannot be read.
    fn erase_bunker_state_if_gone(&self, group: &str) -> Result<(), KeepMobileError> {
        let group = group.to_ascii_lowercase();
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let result = match self.share_gone(&group) {
            Some(true) => self.erase_bunker_state_locked(&group).map(|_| ()),
            Some(false) => Ok(()),
            // Marked again, as an access since the mark before the delete
            // may have let it go while the share was still held.
            None => {
                tracing::warn!("the bunker state of a deleted share is left to erase: the shares held cannot be read");
                self.mark_erase_pending(&group)
            }
        };
        self.finish_pending_erases_locked();
        result
    }

    /// Whether `group`'s share is gone: held neither in the legacy slot nor
    /// under its key, and not set aside. `None` when that cannot be read.
    fn share_gone(&self, group: &str) -> Option<bool> {
        match (self.is_quarantined(group), self.held_groups_with_legacy()) {
            (Ok(set_aside), Some(held)) => Some(!set_aside && !held.contains(group)),
            _ => None,
        }
    }

    /// Adds `group` to the groups left to erase. Callers hold
    /// `bunker_config_lock`.
    fn mark_erase_pending(&self, group: &str) -> Result<(), KeepMobileError> {
        self.bunker_erase_pending_none
            .store(false, std::sync::atomic::Ordering::Release);
        // A list that does not parse is never written over, as the groups it
        // names would be lost, and one that cannot be read is not written
        // either. While it stays so, every import erases its own group's
        // state, which covers `group` too, so neither refuses a delete. A
        // write that fails on a list that read is returned: it is a passing
        // fault a retry clears.
        let mut pending = match persistence::load_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY)
        {
            Ok(Some(pending)) => pending,
            Ok(None) => {
                tracing::warn!(
                    "the list of bunker states left to erase cannot be parsed; it is left as it is"
                );
                return Ok(());
            }
            Err(e) => {
                tracing::warn!(error = %e, "the list of bunker states left to erase cannot be read; it is left as it is");
                return Ok(());
            }
        };
        if !pending.iter().any(|g| g == group) {
            pending.push(group.to_owned());
        }
        persistence::persist_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY, &pending)
    }

    /// Erases the bunker state of every group left to erase whose share is
    /// confirmed gone, and lets go of one held again once the grants an
    /// erase could not read are dropped. Callers hold `bunker_config_lock`.
    /// A fault leaves the rest for a later call.
    pub(crate) fn finish_pending_erases_locked(&self) {
        use std::sync::atomic::Ordering;
        if self.bunker_erase_pending_none.load(Ordering::Acquire) {
            return;
        }
        let pending = match persistence::load_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY) {
            Ok(Some(pending)) => pending,
            // Left in place, never dropped or written over: the groups it
            // names are still to erase, and while it does not parse every
            // import erases its own group's state first, so none of them
            // comes back with its old credentials.
            Ok(None) => {
                tracing::warn!(
                    "the list of bunker states left to erase cannot be parsed; it is left as it is"
                );
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "the bunker states left to erase cannot be read");
                return;
            }
        };
        let mut left = Vec::new();
        for group in &pending {
            match self.share_gone(group) {
                Some(true) => match self.erase_bunker_state_locked(group) {
                    Ok(true) => {}
                    Ok(false) => left.push(group.clone()),
                    Err(e) => {
                        tracing::warn!(error = %e, "a bunker state left to erase is not erased yet");
                        left.push(group.clone());
                    }
                },
                Some(false) => {
                    if !self.prune_stale_grants_locked(group) {
                        left.push(group.clone());
                    }
                }
                None => left.push(group.clone()),
            }
        }
        if left != pending {
            if let Err(e) =
                persistence::persist_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY, &left)
            {
                tracing::warn!(error = %e, "the bunker states left to erase are not updated");
                return;
            }
        }
        if left.is_empty() {
            self.bunker_erase_pending_none
                .store(true, Ordering::Release);
        }
    }

    /// For a group left to erase whose share is held again, drops the grants
    /// stored under any scope but that of its current transport key, which
    /// an erase that could not read them leaves behind. Nothing serves them,
    /// and a bunker's own grants keep the current scope. `false` while they
    /// cannot be read or written. Callers hold `bunker_config_lock`; this
    /// takes `relay_config_lock`.
    fn prune_stale_grants_locked(&self, group: &str) -> bool {
        let current = match persistence::load_bunker_config(
            &self.storage,
            &bunker_config_key(group),
        ) {
            Ok(Some(mut stored)) => {
                let scope = stored
                    .transport_secret
                    .as_deref()
                    .and_then(nip46::decode_transport_secret)
                    .zip(
                        hex::decode(group)
                            .ok()
                            .and_then(|g| <[u8; 32]>::try_from(g).ok()),
                    )
                    .and_then(|(transport, group)| nip46::grant_scope(&transport, &group).ok());
                for secret in [
                    stored.transport_secret.as_mut(),
                    stored.connect_secret.as_mut(),
                ]
                .into_iter()
                .flatten()
                {
                    secret.zeroize();
                }
                scope
            }
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(error = %e, "the grants an erase left are not dropped yet: the bunker config cannot be read");
                return false;
            }
        };
        let _relays = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = relay_config_key(Some(group));
        let written = match persistence::load_relay_config(&self.storage, &key) {
            Ok(Some(mut stored))
                if (!stored.bunker_permissions.is_empty()
                    || stored.bunker_permissions_scope.is_some())
                    && (current.is_none() || stored.bunker_permissions_scope != current) =>
            {
                stored.bunker_permissions.clear();
                stored.bunker_permissions_scope = None;
                persistence::persist_relay_config(&self.storage, &key, &stored)
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            tracing::warn!(error = %e, "the grants an erase left are not dropped yet");
            return false;
        }
        true
    }

    /// Before a share of `group` is written, erases the bunker state left
    /// for it, so the share imported again starts fresh. With the share
    /// neither held nor set aside, the state is nobody's and is erased
    /// whatever left it. Otherwise only the state a delete left to erase
    /// goes, and all of it while that list cannot be read or parsed. While
    /// whether the share is held cannot be read, as with a legacy single
    /// share whose metadata does not read, the state is erased too: a share
    /// still holding the group pairs its clients again, and none left by
    /// another reaches the import.
    fn erase_pending_before_import(&self, group: &str) -> Result<(), KeepMobileError> {
        let group = group.to_ascii_lowercase();
        let _bunker = self
            .bunker_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let gone = self.share_gone(&group);
        if gone.is_none() {
            tracing::warn!("erasing the bunker state of an imported group: whether a share holds it cannot be read");
        }
        if gone != Some(false) {
            if !self.erase_bunker_state_locked(&group)? {
                return Ok(());
            }
            return match persistence::load_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY) {
                Ok(Some(mut pending)) if pending.contains(&group) => {
                    pending.retain(|g| *g != group);
                    persistence::persist_group_set(
                        &self.storage,
                        BUNKER_ERASE_PENDING_KEY,
                        &pending,
                    )
                }
                _ => Ok(()),
            };
        }
        if self
            .bunker_erase_pending_none
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        match persistence::load_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY) {
            Ok(Some(mut pending)) => {
                if !pending.contains(&group) {
                    return Ok(());
                }
                if !self.erase_bunker_state_locked(&group)? {
                    return Ok(());
                }
                pending.retain(|g| *g != group);
                persistence::persist_group_set(&self.storage, BUNKER_ERASE_PENDING_KEY, &pending)
            }
            Ok(None) => {
                tracing::warn!("erasing the bunker state of an imported group: the list of states left to erase cannot be parsed");
                self.erase_bunker_state_locked(&group).map(|_| ())
            }
            Err(e) => {
                tracing::warn!(error = %e, "erasing the bunker state of an imported group: the list of states left to erase cannot be read");
                self.erase_bunker_state_locked(&group).map(|_| ())
            }
        }
    }

    /// The groups the device-wide bunker record may not move to, an error
    /// when they cannot be read or parsed.
    fn disowned_groups(&self) -> Result<Vec<String>, KeepMobileError> {
        persistence::load_group_set(&self.storage, BUNKER_OLD_RECORD_DISOWNED_KEY)?.ok_or_else(
            || KeepMobileError::StorageError {
                msg: "The accounts the bunker config from before accounts may not go to cannot be parsed"
                    .into(),
            },
        )
    }

    /// Lets go of the groups the device-wide bunker record may not move to,
    /// once that record is gone.
    fn forget_disowned_groups(&self) {
        match self
            .storage
            .delete_share_by_key(BUNKER_OLD_RECORD_DISOWNED_KEY.into())
        {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => {}
            Err(e) => {
                tracing::warn!(error = %e, "the accounts the bunker config from before accounts may not go to are not let go of")
            }
        }
    }

    /// For an erase of `group` while the device-wide bunker record waits to
    /// move with its account unknown: records `group` as one the record may
    /// not move to, unless the record is gone or names another account to
    /// move to. One that names `group` is deleted. When `group` cannot be
    /// recorded, the record is deleted instead, so no share of `group`
    /// imported later is given its clients, and an error when that fails
    /// too. Callers hold `bunker_config_lock` and `relay_config_lock`.
    fn disown_old_bunker_config(&self, group: &str) -> Result<(), KeepMobileError> {
        let bound = match self
            .storage
            .load_share_by_key(BUNKER_CONFIG_STORAGE_KEY.into())
        {
            Err(KeepMobileError::StorageNotFound) => return Ok(()),
            Ok(data) => {
                let data = Zeroizing::new(data);
                match serde_json::from_slice::<persistence::StoredBunkerConfig>(&data) {
                    Ok(mut old) => {
                        for secret in [old.transport_secret.as_mut(), old.connect_secret.as_mut()]
                            .into_iter()
                            .flatten()
                        {
                            secret.zeroize();
                        }
                        old.migrated_to.map(|to| to.to_ascii_lowercase())
                    }
                    Err(_) => None,
                }
            }
            Err(_) => None,
        };
        let marked = match bound {
            Some(to) if to != group => return Ok(()),
            Some(_) => Err(KeepMobileError::StorageError {
                msg: "The bunker config from before accounts is bound to an account being erased"
                    .into(),
            }),
            None => self.disowned_groups().and_then(|mut disowned| {
                if !disowned.iter().any(|g| g == group) {
                    disowned.push(group.to_owned());
                }
                persistence::persist_group_set(
                    &self.storage,
                    BUNKER_OLD_RECORD_DISOWNED_KEY,
                    &disowned,
                )
            }),
        };
        let Err(e) = marked else {
            return Ok(());
        };
        tracing::warn!(error = %e, "deleting the bunker config from before accounts rather than leave it to reach the account being erased");
        let mut global = persistence::load_relay_config(&self.storage, &relay_config_key(None))
            .ok()
            .flatten();
        self.drop_old_bunker_config(global.as_mut())?;
        self.forget_disowned_groups();
        Ok(())
    }

    /// Deletes `group`'s bunker config and clears its grants, leaving the
    /// rest of its relay config, along with its listings, so the share
    /// imported again starts with a new transport key and no clients. An
    /// old device-wide record bound for `group` goes too. `false` when the
    /// config is deleted but its relay config or the owner key cannot be
    /// read, which leaves the group marked to erase: grants left there are
    /// scoped to the deleted transport key and list no client, so none is
    /// served. Callers hold `bunker_config_lock`; this takes
    /// `relay_config_lock`.
    fn erase_bunker_state_locked(&self, group: &str) -> Result<bool, KeepMobileError> {
        let group = group.to_ascii_lowercase();
        let blocked = self.run_bunker_migration().err();
        let _relays = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut result = Ok(());
        if let Some(blocked) = blocked {
            if blocked.owner.as_deref() == Some(group.as_str()) {
                let mut global =
                    persistence::load_relay_config(&self.storage, &relay_config_key(None))
                        .ok()
                        .flatten();
                result = self.drop_old_bunker_config(global.as_mut());
            } else {
                tracing::warn!(error = %blocked.error, "the bunker config from before accounts is not moved yet");
                if blocked.owner.is_none() {
                    result = self.disown_old_bunker_config(&group);
                }
            }
        }
        let deleted = match self.storage.delete_share_by_key(bunker_config_key(&group)) {
            Ok(()) | Err(KeepMobileError::StorageNotFound) => Ok(()),
            Err(e) => Err(e),
        };
        let key = relay_config_key(Some(&group));
        let mut unread = false;
        let cleared = match persistence::load_relay_config(&self.storage, &key) {
            Ok(Some(mut stored))
                if !stored.bunker_permissions.is_empty()
                    || stored.bunker_permissions_scope.is_some() =>
            {
                stored.bunker_permissions.clear();
                stored.bunker_permissions_scope = None;
                persistence::persist_relay_config(&self.storage, &key, &stored)
            }
            Ok(_) => Ok(()),
            Err(e) => {
                tracing::warn!(error = %e, "the grants of an erased bunker state cannot be read; they are left to erase");
                unread = true;
                Ok(())
            }
        };
        self.nostrconnect_listings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(listed_under, _), _| *listed_under != group);
        // Only once the keys and clients they would revoke are gone, so a
        // delete that fails leaves them owed.
        if deleted.is_ok() {
            self.drop_owed_revokes_locked(&group);
        }
        result.and(deleted).and(cleared)?;
        // Last, and only once the rest is erased: while an erase that failed
        // is not marked anywhere, the owner key is what still names it.
        match persistence::load_group_set(&self.storage, BUNKER_LEGACY_OWNER_KEY) {
            Ok(Some(owners)) if owners.contains(&group) => {
                persistence::persist_group_set(&self.storage, BUNKER_LEGACY_OWNER_KEY, &[])?
            }
            Ok(Some(_)) => {}
            // A key that does not parse cannot say whether it names `group`.
            // It is kept, since deleting it would turn the error
            // `legacy_bunker_owner` reports into a `None` that drops the
            // app's markers.
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, "the account the bunker config from before accounts moved to cannot be read; the erase is left to finish");
                unread = true;
            }
        }
        if unread {
            self.mark_erase_pending(&group)?;
        }
        Ok(!unread)
    }

    /// Copies the global relay config's grants and their scope into
    /// `group`'s, unless that already holds grants. Callers hold
    /// `relay_config_lock`.
    fn move_global_grants(
        &self,
        group: &str,
        global: &persistence::StoredRelayConfig,
    ) -> Result<(), KeepMobileError> {
        if global.bunker_permissions.is_empty() {
            return Ok(());
        }
        let key = relay_config_key(Some(group));
        let mut stored = match persistence::load_relay_config(&self.storage, &key) {
            Ok(Some(stored)) if !stored.bunker_permissions.is_empty() => return Ok(()),
            Ok(Some(stored)) => stored,
            Ok(None) => unsaved_relay_config(),
            Err(e) => {
                return Err(KeepMobileError::StorageError {
                    msg: format!("failed to load existing relay config: {e}"),
                })
            }
        };
        stored.bunker_permissions = global.bunker_permissions.clone();
        stored.bunker_permissions_scope = global.bunker_permissions_scope.clone();
        persistence::persist_relay_config(&self.storage, &key, &stored)
    }

    /// Clears the grants and their scope from the global relay config,
    /// leaving its other fields. Callers hold `relay_config_lock`.
    fn clear_global_grants(
        &self,
        global: &mut persistence::StoredRelayConfig,
    ) -> Result<(), KeepMobileError> {
        if global.bunker_permissions.is_empty() && global.bunker_permissions_scope.is_none() {
            return Ok(());
        }
        global.bunker_permissions.clear();
        global.bunker_permissions_scope = None;
        persistence::persist_relay_config(&self.storage, &relay_config_key(None), global)
    }

    /// Load the persisted NIP-46 bunker permission grants from `group`'s relay
    /// config, returning them ready to seed `ServerConfig::pre_grants` so
    /// remembered grants survive a bunker restart. Only grants made under
    /// `scope` are returned: a client remembered before a credential rotation,
    /// or for another share, has to be approved again.
    pub(crate) fn load_bunker_permissions(
        &self,
        group: &str,
        scope: &str,
    ) -> Vec<keep_core::relay::StoredBunkerPermission> {
        match self.try_load_bunker_permissions(group, scope) {
            Ok(grants) => grants,
            // A real load error (decrypt/deserialize failure, corruption, or
            // tampering) is NOT the same as "no config yet". Seeding empty
            // grants is fail-safe (more prompting), but the next grant's persist
            // would then overwrite the durable store and erase the remembered
            // grants for good, so surface the error loudly rather than swallow it.
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "failed to load persisted bunker permissions; starting with \
                     none (a subsequent grant will overwrite the durable store)"
                );
                Vec::new()
            }
        }
    }

    /// [`Self::load_bunker_permissions`], with a load error returned.
    pub(crate) fn try_load_bunker_permissions(
        &self,
        group: &str,
        scope: &str,
    ) -> Result<Vec<keep_core::relay::StoredBunkerPermission>, KeepMobileError> {
        let key = relay_config_key(Some(group));
        Ok(match persistence::load_relay_config(&self.storage, &key)? {
            Some(c) if c.bunker_permissions_scope.as_deref() == Some(scope) => c.bunker_permissions,
            Some(c) => {
                if !c.bunker_permissions.is_empty() {
                    tracing::info!(
                        "not restoring bunker grants made under other bunker credentials or another share"
                    );
                }
                Vec::new()
            }
            None => Vec::new(),
        })
    }

    /// Replace the persisted NIP-46 bunker permission grants with `grants`, made
    /// under `scope` (see `load_bunker_permissions`), preserving the relay
    /// lists. Called from the engine's `persist_permissions` callback after
    /// every grant write or revoke, so the durable store mirrors the in-memory
    /// engine (the single source of truth). Nothing is written unless `serving`
    /// holds once the lock is taken: a server still winding down after a stop
    /// would otherwise write back grants a revoke cleared in the meantime.
    pub(crate) fn persist_bunker_permissions(
        &self,
        group: &str,
        grants: Vec<keep_core::relay::StoredBunkerPermission>,
        scope: &str,
        serving: impl FnOnce() -> bool,
    ) -> Result<(), KeepMobileError> {
        let _guard = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !serving() {
            tracing::debug!("not persisting bunker grants from a stopped server");
            return Ok(());
        }
        self.persist_bunker_permissions_locked(group, grants, scope)
    }

    /// [`Self::persist_bunker_permissions`] for a caller holding
    /// `relay_config_lock` that checked the server still serves.
    pub(crate) fn persist_bunker_permissions_locked(
        &self,
        group: &str,
        grants: Vec<keep_core::relay::StoredBunkerPermission>,
        scope: &str,
    ) -> Result<(), KeepMobileError> {
        let key = relay_config_key(Some(group));
        let mut stored = match persistence::load_relay_config(&self.storage, &key) {
            Ok(Some(c)) => c,
            Ok(None) => unsaved_relay_config(),
            Err(e) => {
                return Err(KeepMobileError::StorageError {
                    msg: format!("failed to load existing relay config: {e}"),
                });
            }
        };
        stored.bunker_permissions = grants;
        stored.bunker_permissions_scope = Some(scope.to_owned());
        persistence::persist_relay_config(&self.storage, &key, &stored)
    }

    /// Drop `group`'s persisted NIP-46 grants of `client`, or of every client
    /// when `None`, so a revoke holds when no bunker is running to persist it.
    pub(crate) fn forget_bunker_permissions(
        &self,
        group: &str,
        client: Option<&nostr_sdk::PublicKey>,
    ) -> Result<(), KeepMobileError> {
        self.retain_bunker_permissions(group, |pubkey| client.is_some_and(|c| pubkey != Some(c)))
    }

    /// Keep only `group`'s persisted NIP-46 grants whose client `keep`
    /// accepts. It gets `None` for a grant whose pubkey does not parse.
    pub(crate) fn retain_bunker_permissions(
        &self,
        group: &str,
        keep: impl Fn(Option<&nostr_sdk::PublicKey>) -> bool,
    ) -> Result<(), KeepMobileError> {
        let _guard = self
            .relay_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.retain_bunker_permissions_locked(group, keep)
    }

    /// [`Self::retain_bunker_permissions`] for a caller holding
    /// `relay_config_lock`.
    pub(crate) fn retain_bunker_permissions_locked(
        &self,
        group: &str,
        keep: impl Fn(Option<&nostr_sdk::PublicKey>) -> bool,
    ) -> Result<(), KeepMobileError> {
        let key = relay_config_key(Some(group));
        let mut stored = match persistence::load_relay_config(&self.storage, &key) {
            Ok(Some(c)) => c,
            Ok(None) => return Ok(()),
            Err(e) => {
                return Err(KeepMobileError::StorageError {
                    msg: format!("failed to load existing relay config: {e}"),
                });
            }
        };
        let before = stored.bunker_permissions.len();
        stored.bunker_permissions.retain(|grant| {
            keep(
                nostr_sdk::PublicKey::from_hex(&grant.pubkey_hex)
                    .ok()
                    .as_ref(),
            )
        });
        if stored.bunker_permissions.len() == before {
            return Ok(());
        }
        persistence::persist_relay_config(&self.storage, &key, &stored)
    }

    /// Abort any prior node's tasks and drop their pending sign requests before a
    /// replacement node starts. Must run before the new node's listener/run tasks
    /// spawn: clearing up front means the clear cannot race the fresh session,
    /// whose requests can only be enqueued once those tasks are live, so a
    /// replacement never loses the new session's requests. A first init has no
    /// prior tasks, so pending is left untouched. Mirrors invalidate_live_node
    /// minus nulling the node, which do_initialize overwrites immediately after.
    async fn retire_prior_node_tasks(&self) {
        let replaced_prior_node = {
            let mut tasks = self
                .node_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let had_prior = !tasks.is_empty();
            for handle in tasks.drain(..) {
                handle.abort();
            }
            had_prior
        };

        if replaced_prior_node {
            self.pending_requests.lock().await.clear();
        }
    }

    /// The loopback SOCKS proxy relay sockets go through, when one is enabled.
    pub(crate) fn configured_proxy(&self) -> Result<Option<std::net::SocketAddr>, KeepMobileError> {
        let stored = persistence::load_proxy_config(&self.storage, PROXY_CONFIG_STORAGE_KEY)?
            .unwrap_or_default();
        if stored.enabled {
            Ok(Some(parse_loopback_proxy("127.0.0.1", stored.port)?))
        } else {
            Ok(None)
        }
    }

    /// The stored proxy, refused under strict pinning. The pinned transport
    /// pins a socket the SOCKS proxy opens, and this refusal is kept as a
    /// conservative policy pending a separate decision.
    pub(crate) fn pinnable_proxy(&self) -> Result<Option<std::net::SocketAddr>, KeepMobileError> {
        let proxy = self.configured_proxy()?;
        if proxy.is_some() {
            self.refuse_strict_pinning_behind_proxy()?;
        }
        Ok(proxy)
    }

    /// Write the proxy setting. A running node, bunker or approver keeps the
    /// sockets it was started with, so a change stops all three and the next
    /// start takes the new setting: the app starts the node and bunker again,
    /// and the approver starts itself again. An old setting that cannot be
    /// read may differ, so it counts as a change.
    fn store_proxy_config(
        &self,
        stored: &persistence::StoredProxyConfig,
    ) -> Result<bool, KeepMobileError> {
        let _proxy = self
            .proxy_config_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let changed = match persistence::load_proxy_config(&self.storage, PROXY_CONFIG_STORAGE_KEY)
        {
            Ok(old) => old.unwrap_or_default() != *stored,
            Err(_) => true,
        };
        persistence::persist_proxy_config(&self.storage, PROXY_CONFIG_STORAGE_KEY, stored)?;
        if changed {
            self.invalidate_live_node();
            self.stop_live_approver(approver::PROXY_CHANGE_STOP);
        }
        Ok(changed)
    }

    /// `invalidate_live_node` for a caller already holding
    /// `node_lifecycle_lock`.
    fn invalidate_live_node_locked(&self, _lifecycle: &std::sync::MutexGuard<'_, ()>) {
        for handle in self
            .node_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .drain(..)
        {
            handle.abort();
        }
        self.runtime.block_on(async {
            self.pending_requests.lock().await.clear();
            *self.node.write().await = None;
        });
        self.node_relays
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        // After the node is gone, so a bunker start that read the old node
        // subscribed before this and sees it.
        self.live_generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// A hold on `host` was released: rebuild a live node that uses it, so
    /// its next start probes the host, and start an approver that waited on
    /// it. Anything that does not use the host is left alone.
    fn restart_for_lifted_hold(&self, host: &str) {
        {
            // Under the lock an init installs a node under, so the node
            // checked is the node torn down.
            let lifecycle = self
                .node_lifecycle_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let node_uses_host = self
                .node_relays
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|r| relay_host(r).as_deref() == Some(host));
            if node_uses_host {
                self.invalidate_live_node_locked(&lifecycle);
            }
        }
        self.resume_live_approver(host);
    }

    fn resume_live_approver(&self, host: &str) {
        let approver = self
            .live_approver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade();
        if let Some(approver) = approver {
            approver.resume_after_pin_change(host.to_string());
        }
    }

    /// Whether `relay`'s host has a release the user made that is still live.
    pub(crate) fn relay_released(&self, relay: &str) -> bool {
        relay_host(relay).is_some_and(|host| self.pin_releases.live(&host))
    }

    fn stop_live_approver(&self, reason: &'static str) {
        let approver = self
            .live_approver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade();
        if let Some(approver) = approver {
            approver.stop_for_setting_change(reason);
        }
    }

    fn refuse_strict_pinning_behind_proxy(&self) -> Result<(), KeepMobileError> {
        if self.get_strict_cert_pinning()? {
            return Err(KeepMobileError::InvalidInput {
                msg: "Strict certificate pinning cannot be used together with the proxy; turn one of them off".into(),
            });
        }
        Ok(())
    }

    /// `relays` without any whose host is held and unpinned. A release does
    /// not count here: it lets a probe learn a pin, and a relay reaching this
    /// filter was not probed, so its live socket would take any key for as
    /// long as it stays up. Callers hold `cert_pin_lock`.
    pub(crate) fn without_held_relays(
        &self,
        relays: Vec<String>,
    ) -> Result<Vec<String>, KeepMobileError> {
        let persistence::PinStore { pins, holds } = persistence::load_pin_store(&self.storage)?;
        Ok(relays
            .into_iter()
            .filter(|r| !(wss_relay_lacks_pin(r, &pins) && relay_host_held(r, &holds)))
            .collect())
    }

    /// Pin configuration for the live relay sockets.
    ///
    /// The stored pin set is handed to the transport, which only ever reads it:
    /// enforcing the pin on the live handshake is the transport's job, while
    /// learning one on first use stays with `verify_and_pin_relays` below,
    /// which runs under `cert_pin_lock` and is allowed to touch storage. Since
    /// the handshake records nothing, there is nothing to write back after
    /// connecting, and so no way for a connection to clobber a pin staged or
    /// cleared through the FFI while it was coming up.
    fn live_pinning(&self) -> Result<keep_frost_net::TlsPinning, KeepMobileError> {
        let require_pinned =
            persistence::load_strict_pin_config(&self.storage, STRICT_PIN_CONFIG_STORAGE_KEY)?
                .unwrap_or_default()
                .enabled;
        let pins = persistence::load_cert_pins(&self.storage)?.unwrap_or_default();
        Ok(keep_frost_net::TlsPinning::new(
            Arc::new(std::sync::Mutex::new(pins)),
            require_pinned,
        ))
    }

    /// Store the share of a DKG every participant has confirmed. A failed import
    /// leaves the share for `recover_dkg_share`, or fails as
    /// `DkgAbortedAfterConfirming` when it could not be stashed either.
    fn store_finished_dkg(
        &self,
        result: DkgResult,
        passphrase: &Zeroizing<String>,
        name: String,
    ) -> Result<ShareInfo, KeepMobileError> {
        // Stash the finalized share durably before import so a storage
        // failure here doesn't silently drop a share the peers already
        // treat as live, AND make it recoverable (§8): the ceremony
        // passphrase is ephemeral, so it is stashed inside the auth-gated
        // secret and the blob's at-rest protection is bound to the device
        // vault, not the passphrase. `recover_dkg_share` then needs only a
        // vault unlock. Write the auth-gated secret first, then the
        // non-sensitive marker: the marker is what gates recovery, so a
        // half-write that leaves a secret without a marker is the safe
        // failure (invisible, swept by the next run) rather than a
        // marker pointing at a secret that never landed. Best-effort — if
        // the stash write fails the import below still gets its chance.
        let secret = persistence::PendingDkgSecret {
            schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
            share_export: Zeroizing::new(result.share_export.clone()),
            vault_passphrase: Some(passphrase.clone()),
        };
        let marker = persistence::PendingDkgMarker {
            schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
            name: name.clone(),
            group_pubkey_hex: result.group_pubkey.clone(),
            vault_protected: true,
        };
        let stashed =
            persistence::persist_pending_dkg_secret(&self.storage, DKG_PENDING_SECRET_KEY, &secret)
                .and_then(|()| {
                    persistence::persist_pending_dkg_marker(
                        &self.storage,
                        DKG_PENDING_MARKER_KEY,
                        &marker,
                    )
                })
                .inspect_err(|e| {
                    tracing::warn!("failed to stash pending DKG share before import: {e}")
                })
                .is_ok();

        match self.import_share(result.share_export, passphrase.to_string(), name) {
            Ok(info) => {
                // Import confirmed; clear the stash (best-effort — a stale
                // stash is recovered idempotently, never lost).
                if let Err(e) = persistence::delete_pending_dkg_stash(
                    &self.storage,
                    DKG_PENDING_MARKER_KEY,
                    DKG_PENDING_SECRET_KEY,
                ) {
                    tracing::warn!("failed to clear pending DKG stash after import: {e}");
                }
                Ok(info)
            }
            // `recover_dkg_share` can finish the import on next launch.
            Err(e) if stashed => Err(e),
            Err(e) => Err(KeepMobileError::DkgAbortedAfterConfirming { msg: e.to_string() }),
        }
    }

    /// Verify each relay's TLS certificate against the stored pins (trust-on-
    /// first-use, or strict when configured), persist any newly learned pins,
    /// and return the subset that passed. Fails closed if none pass.
    ///
    /// The caller must hold `cert_pin_lock` across this call so the read-modify-
    /// write of the persisted pin set cannot lose an update to a concurrent
    /// stage/remove/clear FFI call.
    /// `proxy` MUST be the address the live sockets get: the probe is its own
    /// TCP connection, so one that dials direct reveals the host address on
    /// every connect even when the data socket is proxied.
    async fn verify_and_pin_relays(
        &self,
        relays: &[String],
        proxy: Option<std::net::SocketAddr>,
    ) -> Result<Vec<String>, KeepMobileError> {
        self.verify_relay_pins(relays, proxy, false).await
    }

    /// `verify_and_pin_relays`, but a pinned `wss://` relay is kept only when
    /// its probe confirmed the pin, rather than also when the probe could not
    /// reach it. For sockets that will not enforce the pin themselves: the
    /// pinned transport cannot pin one a proxy opens, and gives it CA-only
    /// validation. This only decides admission. It does not pin the socket.
    pub(crate) async fn verify_and_confirm_pins(
        &self,
        relays: &[String],
        proxy: Option<std::net::SocketAddr>,
    ) -> Result<Vec<String>, KeepMobileError> {
        self.verify_relay_pins(relays, proxy, true).await
    }

    async fn verify_relay_pins(
        &self,
        relays: &[String],
        proxy: Option<std::net::SocketAddr>,
        confirmed_only: bool,
    ) -> Result<Vec<String>, KeepMobileError> {
        self.check_relay_pins(relays, proxy, confirmed_only)
            .await?
            .require_any()
    }

    async fn check_relay_pins(
        &self,
        relays: &[String],
        proxy: Option<std::net::SocketAddr>,
        confirmed_only: bool,
    ) -> Result<CheckedRelays, KeepMobileError> {
        // Every relay is checked before any is dialed: the probe connects and
        // saves a pin, so a URL refused later would already have reached the
        // host it names.
        network::validate_relay_urls(relays)?;
        if relays.len() > keep_core::relay::MAX_RELAYS {
            return Err(KeepMobileError::InvalidRelayUrl {
                msg: format!(
                    "At most {} relays can be used",
                    keep_core::relay::MAX_RELAYS
                ),
            });
        }
        // Opt-in strict pinning: when enabled, an un-pinned relay is not
        // trusted-on-first-use; it is skipped (see the per-relay handling
        // below) rather than pinned. Disabled by default.
        let require_pinned =
            persistence::load_strict_pin_config(&self.storage, STRICT_PIN_CONFIG_STORAGE_KEY)?
                .unwrap_or_default()
                .enabled;
        let persistence::PinStore {
            mut pins,
            mut holds,
        } = persistence::load_pin_store(&self.storage)?;
        let mut pins_changed = false;
        let mut learned = Vec::new();
        let mut confirmed = std::collections::HashSet::new();
        let mut unreachable = 0;
        for relay in relays {
            // The user removed this host's pin: whatever key it shows now is
            // not learned, nor dialed, until they stage one or release it.
            if wss_relay_lacks_pin(relay, &pins)
                && relay_host_held(relay, &holds)
                && !relay_host(relay).is_some_and(|host| self.pin_releases.live(&host))
            {
                tracing::warn!(
                    relay = %relay,
                    "skipping relay whose pin the user removed until they supply or release one"
                );
                continue;
            }
            // Strict mode: skip an un-pinned relay rather than aborting for the
            // whole set. It is excluded from `verified_relays` below, and the
            // empty-set check there fails closed if none are pinned. A pinned
            // relay presenting a mismatched cert stays a fatal MitM.
            if require_pinned && wss_relay_lacks_pin(relay, &pins) {
                tracing::warn!(
                    relay = %relay,
                    "strict pinning: skipping relay with no provisioned pin"
                );
                continue;
            }
            match keep_frost_net::verify_relay_certificate(relay, &pins, require_pinned, proxy)
                .await
            {
                Ok((_hash, new_pin)) => {
                    confirmed.insert(relay.as_str());
                    if let Some((hostname, hash)) = new_pin {
                        if !pins.is_pinned(&hostname) {
                            holds.hosts.remove(&hostname);
                            learned.push(hostname.clone());
                            pins.add_pin(hostname, hash);
                            pins_changed = true;
                        }
                    }
                }
                Err(
                    e @ (keep_frost_net::FrostNetError::CertificatePinMismatch { .. }
                    | keep_frost_net::FrostNetError::CertificatePinMissing { .. }),
                ) => {
                    // Fail closed on both a changed pin and, under strict mode,
                    // an un-provisioned relay; do not silently skip.
                    return Err(e.into());
                }
                Err(e) => {
                    if matches!(
                        e,
                        keep_frost_net::FrostNetError::RelayUnreachable(_)
                            | keep_frost_net::FrostNetError::Timeout(_)
                    ) {
                        unreachable += 1;
                    }
                    tracing::warn!(relay = %relay, error = %e, "TLS certificate verification failed, skipping relay");
                }
            }
        }
        let pins = if pins_changed {
            let store = persistence::PinStore { pins, holds };
            persistence::persist_pin_store(&self.storage, &store)?;
            learned.iter().for_each(|host| self.pin_releases.end(host));
            store.pins
        } else {
            pins
        };

        let verified_relays: Vec<String> = relays
            .iter()
            .filter(|r| {
                let url = match url::Url::parse(r) {
                    Ok(u) => u,
                    Err(_) => return false,
                };
                if url.scheme() != "wss" {
                    return true;
                }
                url.host_str().map(|h| pins.is_pinned(h)).unwrap_or(false)
                    && (!confirmed_only || confirmed.contains(r.as_str()))
            })
            .cloned()
            .collect();

        // A `ws://` relay has no certificate to confirm.
        let any_confirmed = verified_relays
            .iter()
            .any(|r| confirmed.contains(r.as_str()) || !r.starts_with("wss://"));
        Ok(CheckedRelays {
            verified: verified_relays,
            none_reachable: unreachable > 0 && unreachable == relays.len(),
            any_confirmed,
        })
    }

    fn do_initialize(
        &self,
        relays: Vec<String>,
        proxy: ProxyChoice,
    ) -> Result<(), KeepMobileError> {
        // Serialize install against a concurrent teardown (invalidate_live_node)
        // so the (node, node_tasks) pair is swapped atomically. Held for the
        // whole fn; neither path nests the other, so this cannot self-deadlock.
        // The guard spans the relay I/O below (TLS pin verification, connect), so
        // a concurrent teardown waits out the whole init; acceptable under the
        // single-user mobile FFI model where init runs off the UI thread.
        let _lifecycle = self
            .node_lifecycle_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Held across the whole init (including the block_on below, on this stack
        // frame rather than inside the future) so the trust-on-first-use auto-pin
        // persist cannot lose an update to a concurrent stage/remove/clear FFI
        // call. Lock order is node_lifecycle_lock -> cert_pin_lock; the FFI
        // cert-pin methods take only cert_pin_lock, so there is no cycle.
        let _cert_pins = self
            .cert_pin_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Read under the lifecycle lock, which a proxy change takes to tear
        // the node down, so this start either sees the change or is torn down.
        let proxy = proxy.resolve(self)?;
        for relay in &relays {
            network::validate_relay_url(relay)?;
        }

        let share = self.load_share_package()?;

        self.runtime.block_on(async {
            let verified_relays = self.verify_and_pin_relays(&relays, proxy).await?;

            // Enforce the SPKI pin on the sockets that carry share and signing
            // traffic, not just on the pre-flight probe above.
            let pinning = self.live_pinning()?;
            let node = KfpNode::new_pinned(share, verified_relays, proxy, pinning)
                .await?
                .with_wallet_descriptor_source(wallet_descriptor_source(self.storage.clone()));

            let node = if let Some(path) = self
                .session_store_path
                .lock()
                .unwrap_or_else(|poisoned| {
                    tracing::error!("session_store_path lock poisoned: {poisoned:?}");
                    poisoned.into_inner()
                })
                .clone()
            {
                let store_path = std::path::PathBuf::from(path).join("descriptor-sessions.redb");
                match keep_frost_net::FileDescriptorSessionStore::new(&store_path) {
                    Ok(store) => node.with_descriptor_session_store(
                        Arc::new(store) as Arc<dyn keep_frost_net::DescriptorSessionStore>
                    ),
                    Err(e) => {
                        tracing::warn!(
                            "descriptor session store unavailable ({e}); \
                             continuing with in-memory sessions"
                        );
                        node
                    }
                }
            } else {
                node
            };

            let (request_tx, request_rx) = mpsc::channel(32);
            let hooks =
                Arc::new(self.signing_hooks(request_tx, node.share_package().metadata.identifier));
            node.set_hooks(hooks);

            let event_rx = node.subscribe();
            let node = Arc::new(node);
            let desc_ctx = DescriptorContext {
                callbacks: self.descriptor_callbacks.clone(),
                storage: self.storage.clone(),
                node: node.clone(),
                networks: self.descriptor_networks.clone(),
                pending: self.pending_contributions.clone(),
            };
            let state_ctx = StateContext {
                node: node.clone(),
                pending: self.pending_requests.clone(),
                callback: self.state_callback.clone(),
                rev: self.state_rev.clone(),
                last_relays: LastRelays::default(),
            };
            // Retire any prior node before starting the new one so its pending
            // requests are cleared up front. Clearing before the tasks below
            // spawn is what keeps the new session's requests: they can only be
            // enqueued once its listener/run tasks are live.
            let share_of = |node: &KfpNode| {
                let metadata = &node.share_package().metadata;
                (metadata.group_pubkey, metadata.identifier)
            };
            let prior_share = self.node.read().await.as_deref().map(share_of);
            let loaded_share = share_of(&node);
            self.retire_prior_node_tasks().await;

            let listener_handle = tokio::spawn(async move {
                Self::event_listener(event_rx, request_rx, desc_ctx, state_ctx).await;
            });

            let run_node = node.clone();
            let run_handle = tokio::spawn(async move {
                if let Err(e) = run_node.run().await {
                    tracing::error!("Node run failed: {e}");
                }
            });

            self.node_tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend([listener_handle, run_handle]);

            *self.node.write().await = Some(node);
            *self
                .node_relays
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = relays.clone();
            // A bunker started on a different share holds a copy of it, or the
            // node built from it, so it stops as on any other teardown, after
            // the write as there. A re-init on the same share, which the app
            // does on every network change, leaves it running.
            if prior_share.is_some_and(|prior| prior != loaded_share) {
                self.live_generation
                    .send_modify(|generation| *generation = generation.wrapping_add(1));
            }
            Ok(())
        })
    }

    fn do_import_nsec(
        &self,
        hex_key: &str,
        name: String,
        plaintext_mnemonic: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<ShareInfo, KeepMobileError> {
        Self::validate_share_name(&name)?;

        let key_bytes =
            Zeroizing::new(
                hex::decode(hex_key).map_err(|_| KeepMobileError::InvalidShare {
                    msg: "Invalid hex encoding".into(),
                })?,
            );

        if key_bytes.len() != 32 {
            return Err(KeepMobileError::InvalidShare {
                msg: "Key must be exactly 32 bytes".into(),
            });
        }

        let (key_package, pubkey_package, vk_bytes) = Self::build_nsec_packages(&key_bytes)?;
        let (metadata_info, stored) = Self::build_nsec_share_data(
            key_package,
            pubkey_package,
            vk_bytes,
            name,
            plaintext_mnemonic,
            false,
        )?;

        let serialized = serde_json::to_vec(&stored)
            .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

        let group_pubkey_hex = hex::encode(&metadata_info.group_pubkey);
        {
            let _write = self
                .share_write_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.refuse_listed_share(&group_pubkey_hex, &metadata_info, false)?;
            let group = bytes_to_32(&metadata_info.group_pubkey, "group pubkey")?;
            self.check_share_on_stored_chain(&group, None)?;
            self.ensure_share_capacity()?;
            self.erase_pending_before_import(&group_pubkey_hex)?;
            self.storage.store_share_by_key(
                group_pubkey_hex.clone(),
                serialized,
                metadata_info.clone(),
            )?;
        }
        self.storage
            .set_active_share_key(Some(group_pubkey_hex.clone()))?;

        self.invalidate_live_node();

        Ok(ShareInfo {
            name: metadata_info.name,
            share_index: metadata_info.identifier,
            threshold: metadata_info.threshold,
            total_shares: metadata_info.total_shares,
            group_pubkey: group_pubkey_hex,
        })
    }

    fn build_nsec_packages(
        key_bytes: &[u8],
    ) -> Result<
        (
            frost_secp256k1_tr::keys::KeyPackage,
            frost_secp256k1_tr::keys::PublicKeyPackage,
            Vec<u8>,
        ),
        KeepMobileError,
    > {
        // SigningKey doesn't implement Zeroize; deserialize, extract what we need,
        // and drop it promptly to minimize the window secret material is on the stack.
        let (vk, vk_bytes, signing_key_bytes) = {
            let signing_key =
                frost_secp256k1_tr::SigningKey::deserialize(key_bytes).map_err(|e| {
                    KeepMobileError::FrostError {
                        msg: format!("Invalid signing key: {e}"),
                    }
                })?;
            let vk = frost_secp256k1_tr::VerifyingKey::from(&signing_key);
            let vk_bytes = vk.serialize().map_err(|e| KeepMobileError::FrostError {
                msg: format!("Failed to serialize verifying key: {e}"),
            })?;
            let skb = Zeroizing::new(signing_key.serialize());
            (vk, vk_bytes, skb)
        };

        let identifier = frost_secp256k1_tr::Identifier::try_from(1u16).map_err(|e| {
            KeepMobileError::FrostError {
                msg: format!("Failed to create identifier: {e}"),
            }
        })?;

        let signing_share = frost_secp256k1_tr::keys::SigningShare::deserialize(&signing_key_bytes)
            .map_err(|e| KeepMobileError::FrostError {
                msg: format!("Failed to create signing share: {e}"),
            })?;

        let verifying_share = frost_secp256k1_tr::keys::VerifyingShare::deserialize(&vk_bytes)
            .map_err(|e| KeepMobileError::FrostError {
                msg: format!("Failed to create verifying share: {e}"),
            })?;

        let key_package = frost_secp256k1_tr::keys::KeyPackage::new(
            identifier,
            signing_share,
            verifying_share,
            vk,
            1,
        );

        let mut verifying_shares = std::collections::BTreeMap::new();
        verifying_shares.insert(identifier, verifying_share);
        // Some(1): 1-of-1 nsec import, matching the KeyPackage min_signers above.
        let pubkey_package =
            frost_secp256k1_tr::keys::PublicKeyPackage::new(verifying_shares, vk, Some(1));

        Ok((key_package, pubkey_package, vk_bytes))
    }

    fn build_nsec_share_data(
        key_package: frost_secp256k1_tr::keys::KeyPackage,
        pubkey_package: frost_secp256k1_tr::keys::PublicKeyPackage,
        vk_bytes: Vec<u8>,
        name: String,
        plaintext_mnemonic: Option<Zeroizing<Vec<u8>>>,
        did_backup: bool,
    ) -> Result<(ShareMetadataInfo, StoredShareData), KeepMobileError> {
        let group_pubkey: [u8; 32] = match vk_bytes.len() {
            33 => vk_bytes[1..33]
                .try_into()
                .map_err(|_| KeepMobileError::FrostError {
                    msg: "Failed to extract group pubkey from verifying key".into(),
                })?,
            len => {
                return Err(KeepMobileError::FrostError {
                    msg: format!("Invalid group pubkey length: {len}"),
                })
            }
        };

        let mut metadata = ShareMetadata::new(1, 1, 1, group_pubkey, name);
        if did_backup {
            metadata.mark_backed_up();
        }

        let metadata_info: ShareMetadataInfo = (&metadata).into();

        let stored = StoredShareData {
            metadata_json: serde_json::to_string(&metadata)
                .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?,
            key_package_bytes: Zeroizing::new(key_package.serialize().map_err(|e| {
                KeepMobileError::FrostError {
                    msg: format!("Serialization failed: {e}"),
                }
            })?),
            pubkey_package_bytes: pubkey_package.serialize().map_err(|e| {
                KeepMobileError::FrostError {
                    msg: format!("Serialization failed: {e}"),
                }
            })?,
            plaintext_mnemonic,
            ciphersuite: keep_core::frost::Ciphersuite::Secp256k1Tr,
        };

        Ok((metadata_info, stored))
    }

    fn policy_read_lock(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, PolicyEvaluator>, KeepMobileError> {
        self.policy
            .read()
            .map_err(|_| KeepMobileError::StorageError {
                msg: "Policy lock poisoned".into(),
            })
    }

    fn policy_write_lock(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, PolicyEvaluator>, KeepMobileError> {
        self.policy
            .write()
            .map_err(|_| KeepMobileError::StorageError {
                msg: "Policy lock poisoned".into(),
            })
    }

    /// The time to judge policy validity at, never earlier than the floor.
    ///
    /// `now_elapsed_ms` is the platform's monotonic reading, as
    /// [`SigningRateLimiter::check_and_record`] already takes. `None` means the
    /// caller has none, which consults the floor without advancing it: raising
    /// it needs proof that time passed, and reading it does not.
    ///
    /// A floor that cannot be read is an error, not an absence. Nothing then
    /// says the clock was not wound back, and the callers turn that into a
    /// refusal, because the alternative is trusting the one input this exists
    /// to distrust.
    ///
    /// [`SigningRateLimiter::check_and_record`]: crate::SigningRateLimiter::check_and_record
    fn policy_now(
        &self,
        now_elapsed_ms: Option<u64>,
    ) -> Result<clock_floor::PolicyClock, KeepMobileError> {
        // One read-modify-write at a time. Two calls racing through the load
        // and the store would each observe the same old floor and the later
        // store would win, losing the other's advance; with the floor resting
        // on that record, a lost advance is a wider rewind window. Taken before
        // the policy lock and never while it is held, so the order is fixed.
        let _floor = FLOOR_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::floor_now(&self.storage, now_elapsed_ms, || {
            // A poisoned lock answers "configured", which keeps the corrupt
            // record and refuses rather than replacing it.
            !self.policy_configured().unwrap_or(true)
        })
    }

    /// [`Self::policy_now`] before there is a `self`, for the load the
    /// constructor does. Locked like any other call: nothing can call into
    /// this instance before it exists, but another instance on the same
    /// storage can be running.
    fn startup_policy_now(
        storage: &Arc<dyn SecureStorage>,
    ) -> Result<clock_floor::PolicyClock, KeepMobileError> {
        let _floor = FLOOR_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::floor_now(storage, None, || {
            matches!(
                persistence::load_policy_unless_missing(storage),
                Err(KeepMobileError::StorageNotFound)
            )
        })
    }

    /// `no_policy` is asked only when the stored floor is corrupt, and decides
    /// whether it may be replaced.
    ///
    /// With no policy configured the floor guards nothing, so a corrupt record
    /// is replaced with a fresh one. Refusing instead would leave it in place
    /// forever, since nothing else rewrites it, and the device could never
    /// install a policy again: deleting the old policy, which is the way out of
    /// every other fault, would not help. With a policy configured it refuses,
    /// because then the record is the only thing saying the clock was not wound
    /// back; deleting the policy is the way out, after which the next call
    /// replaces it.
    fn floor_now(
        storage: &Arc<dyn SecureStorage>,
        now_elapsed_ms: Option<u64>,
        no_policy: impl FnOnce() -> bool,
    ) -> Result<clock_floor::PolicyClock, KeepMobileError> {
        let now_secs = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
        let fresh = || clock_floor::ClockFloor::new(now_secs, now_elapsed_ms);
        let (floor, first_write) = match persistence::load_clock_floor(storage) {
            Ok(persistence::ClockFloorRead::Found(floor)) => (floor, false),
            Ok(persistence::ClockFloorRead::Absent) => (fresh(), true),
            // A record that will not parse, or will not read, is replaced when
            // no policy depends on it, and both for the same reason. A read
            // that fails is not only transient: a record whose key alias was
            // invalidated comes back as an error (see `load_share_by_key`) and
            // never recovers, so refusing on it would lock a device out of
            // installing a policy for good, exactly as a corrupt one did. With
            // no policy the floor's only job is judging an import, and
            // installing any bundle is never looser than having none.
            _ if no_policy() => {
                tracing::warn!("Replacing an unusable time floor; no policy depends on it");
                (fresh(), true)
            }
            // With a policy the record is the only thing saying the clock was
            // not wound back, so it refuses. A corrupt one is reported as
            // `InvalidPolicy`, which the callers map to a fault that is not
            // retried, because it will not clear; a failed read keeps its own
            // error, which they map to one that is.
            Ok(persistence::ClockFloorRead::Corrupt) => {
                return Err(KeepMobileError::InvalidPolicy {
                    msg: "The time floor is corrupt and a policy depends on it".into(),
                })
            }
            Err(e) => return Err(floor_storage_error(e)),
        };
        let (observed, changed) = floor.observe(now_secs, now_elapsed_ms);
        if changed || first_write {
            persistence::persist_clock_floor(storage, &observed).map_err(floor_storage_error)?;
        }
        Ok(observed.clock_at(now_secs))
    }

    /// Whether `bundle`, already attributed, may be held as the policy given
    /// the newest one this device has accepted. A mark that is corrupt or will
    /// not read says nothing about age, so it refuses; a revocation clears it,
    /// so one that never reads again does not refuse every install for good.
    /// On admission, says whether the mark has to be raised to `bundle`: it is
    /// newer than the mark, or the mark is absent.
    /// Callers hold `HIGH_WATER_LOCK` until they have raised it.
    fn high_water_admits(
        storage: &Arc<dyn SecureStorage>,
        bundle: &PolicyBundle,
    ) -> Result<bool, PolicyFault> {
        match persistence::load_policy_high_water(storage) {
            Ok(persistence::PolicyHighWaterRead::Found(mark)) if mark.supersedes(bundle) => {
                Err(PolicyFault::Superseded)
            }
            Ok(persistence::PolicyHighWaterRead::Found(mark)) => {
                Ok(mark.created_at < bundle.created_at)
            }
            Ok(persistence::PolicyHighWaterRead::Absent) => Ok(true),
            Ok(persistence::PolicyHighWaterRead::Corrupt) => Err(PolicyFault::Superseded),
            Err(_) => Err(PolicyFault::Unreadable),
        }
    }

    fn raise_high_water(
        storage: &Arc<dyn SecureStorage>,
        bundle: &PolicyBundle,
    ) -> Result<(), KeepMobileError> {
        persistence::persist_policy_high_water(storage, &persistence::PolicyHighWater::of(bundle))
    }

    fn high_water_lock() -> std::sync::MutexGuard<'static, ()> {
        HIGH_WATER_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Loads the stored wardens and policy into `evaluator`, deciding which of
    /// the three states the records put it in.
    ///
    /// An absent record and an unreadable one are different statements.
    /// `load_share_by_key` answers `StorageNotFound` for absent, and a fault
    /// means the backend tried and could not, which on Android means the record
    /// is there and did not decrypt. So:
    ///
    /// - no policy record: no rules, nothing to enforce or to be unsure about.
    /// - policy unreadable: the rules are unknown, so every rule refuses.
    /// - policy present, wardens unreadable: the bundle cannot be attributed to
    ///   a signer, and an unattributable policy is not an absent one.
    /// - policy present and wardens known: verified, or faulted.
    ///
    /// Wardens absent and wardens unreadable both land on a refusal for a
    /// stored bundle on a fresh evaluator, because `verify_trusted_warden`
    /// refuses an empty set. A bundle can only have been stored while some
    /// warden was trusted, so an empty set with a bundle present means the
    /// record was lost, which is exactly the case that must not read as "no
    /// policy". Construction rebuilds a lost record from the bundle's signer
    /// before this runs, so absent here means that rebuild could not happen.
    fn load_policy_into(
        storage: &Arc<dyn SecureStorage>,
        evaluator: &mut PolicyEvaluator,
        clock: clock_floor::PolicyClock,
    ) {
        // Held across the policy read and the mark, so an import by another
        // instance cannot raise the mark between them and fault the policy
        // just read as superseded by its own replacement.
        let _mark = Self::high_water_lock();
        match persistence::load_trusted_wardens(storage) {
            Ok(wardens) => evaluator.set_trusted_wardens(wardens),
            Err(KeepMobileError::StorageNotFound) => {
                evaluator.set_trusted_wardens(std::collections::HashSet::new())
            }
            // Keep whatever set is already in memory rather than replacing it
            // with an empty one. On a fresh evaluator that set is empty anyway,
            // so a stored bundle still refuses for want of a signer; on a live
            // one it means a warden just added does not disappear because the
            // record could not be read back.
            Err(_) => tracing::error!(
                "Trusted wardens unreadable, keeping the set already in memory; a \
                 stored policy needing a warden outside it will refuse"
            ),
        }

        let bundle = match persistence::load_policy(storage) {
            Ok(bundle) => bundle,
            // No record means no rules only when no policy was ever accepted
            // here, or the last one was revoked, which clears the mark with it.
            // A mark with no record says the record was removed some other
            // way, and treating that as unconfigured would let deleting one
            // file lift the policy.
            Err(KeepMobileError::StorageNotFound) => {
                match persistence::load_policy_high_water(storage) {
                    Ok(persistence::PolicyHighWaterRead::Absent) => evaluator.clear_policy(),
                    Ok(_) => {
                        tracing::error!(
                            "Policy record missing while a policy was accepted, every rule \
                             will refuse"
                        );
                        evaluator.set_policy_faulted(PolicyFault::Missing, None);
                    }
                    Err(_) => {
                        tracing::error!(
                            "Policy record missing and the newest policy accepted unreadable, \
                             every rule will refuse"
                        );
                        evaluator.set_policy_faulted(PolicyFault::Unreadable, None);
                    }
                }
                return;
            }
            // A record that will not parse will not parse next time either, so
            // it is not the retryable arm. Calling it unreadable would put two
            // Keystore decrypts on every decision for the life of the process
            // and tell the caller to wait out a fault that never clears.
            Err(KeepMobileError::InvalidPolicy { .. }) => {
                tracing::error!("Stored policy could not be parsed, every rule will refuse");
                evaluator.set_policy_faulted(PolicyFault::Unverified, None);
                return;
            }
            Err(_) => {
                tracing::error!("Policy unreadable, every rule will refuse");
                evaluator.set_policy_faulted(PolicyFault::Unreadable, None);
                return;
            }
        };

        // Attribution before the clock, and in that order deliberately. The
        // signature, hash and signer are what make the bundle evidence; only
        // once they hold is its own `created_at` worth anything, which is what
        // lets a replacement be measured against an expired bundle rather than
        // the expired one having to be thrown away first.
        //
        // Each arm logs a fixed string naming the check, not the error. The
        // error's `Display` drops its `msg` anyway, so `{e}` would print
        // "Invalid policy bundle" for all three and leave a hash mismatch, a
        // forged signature and an untrusted signer indistinguishable; the
        // `msg` itself must not be logged, because it can quote the record.
        let attributed = if bundle.verify_signature().is_err() {
            Err("signature")
        } else if bundle.verify_hash().is_err() {
            Err("hash")
        } else if bundle
            .verify_trusted_warden(evaluator.trusted_wardens())
            .is_err()
        {
            Err("no trusted signer")
        } else {
            Ok(())
        };
        if let Err(check) = attributed {
            tracing::error!("Stored policy did not verify ({check}), every rule will refuse");
            evaluator.set_policy_faulted(PolicyFault::Unverified, None);
            return;
        }

        // Before the clock: a record rolled back to an older warden-signed
        // bundle is authentic and may well be in date, which is exactly what
        // would let it load with its older rules.
        let raise = match Self::high_water_admits(storage, &bundle) {
            Ok(raise) => raise,
            Err(fault) => {
                tracing::error!(
                    "Stored policy is not admitted by the newest one accepted ({fault}), \
                     every rule will refuse"
                );
                let baseline = (fault == PolicyFault::Superseded).then_some(bundle);
                evaluator.set_policy_faulted(fault, baseline);
                return;
            }
        };

        // The mark rises only to a bundle whose `created_at` is evidence of
        // age. One dated ahead of the clock is not, and raising the mark to it
        // would refuse every correctly dated replacement as older.
        if raise && bundle.timestamp_fault_at(clock) != Some(PolicyFault::NotYetValid) {
            // The bundle is held either way, so a failed raise does not refuse
            // it; the next load raises the mark again.
            if let Err(e) = Self::raise_high_water(storage, &bundle) {
                tracing::warn!(error = %e, "Policy high-water mark not raised");
            }
        }
        match bundle.timestamp_fault_at(clock) {
            None => evaluator.set_policy(bundle),
            Some(fault) => {
                tracing::error!(
                    "Stored policy is authentic but outside its validity window ({fault}), \
                     every rule will refuse"
                );
                evaluator.set_policy_faulted(fault, Some(bundle));
            }
        }
    }

    /// Reads the stored policy again if reading it again could change the
    /// answer.
    ///
    /// Only the transient faults are retried. A record that will not parse, or
    /// that is signed by nobody we trust, answers the same way every time, so
    /// retrying it would be two storage reads per decision for nothing; that
    /// one changes when the trusted wardens do, and both warden mutations
    /// re-run the load themselves.
    fn reload_policy_if_transient(
        &self,
        clock: clock_floor::PolicyClock,
    ) -> Result<(), KeepMobileError> {
        // Bound to a local first. Folding this into the `if` condition, or into
        // a `match`, keeps the read guard alive across `policy_write_lock` and
        // self-deadlocks on a lock that is not reentrant.
        let fault = self.policy_read_lock()?.fault();
        if !fault.is_some_and(PolicyFault::is_transient) {
            return Ok(());
        }
        let mut policy = self.policy_write_lock()?;
        Self::load_policy_into(&self.storage, &mut policy, clock);
        Ok(())
    }

    /// Reads the stored counters again if they are still unknown.
    ///
    /// The fault that made them unknown can be transient: the Android Keystore
    /// backend documents a decrypt failure that leaves the record intact. Held
    /// for the life of the process, the refusal would outlast its cause and the
    /// only way out would be discarding the real history. Retried before each
    /// decision, a recovered Keystore restores the actual counters.
    ///
    /// A retry that fails changes nothing, so the counters are never read as
    /// empty by reaching here.
    fn reload_velocity_if_unknown(&self) -> Result<(), KeepMobileError> {
        let mut velocity = self.velocity_lock()?;
        if velocity.is_some() {
            return Ok(());
        }
        match persistence::load_velocity(&self.storage) {
            Ok(tracker) => *velocity = Some(tracker),
            Err(e) => tracing::warn!("Velocity counters still unreadable: {e}"),
        }
        Ok(())
    }

    fn velocity_lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<VelocityTracker>>, KeepMobileError> {
        self.velocity
            .lock()
            .map_err(|_| KeepMobileError::StorageError {
                msg: "Velocity lock poisoned".into(),
            })
    }
}

impl KeepMobile {
    fn quarantined_key(&self, group_pubkey: &str) -> Result<Option<String>, KeepMobileError> {
        Ok(self
            .storage
            .list_quarantined_share_keys()?
            .into_iter()
            .find(|key| key.eq_ignore_ascii_case(group_pubkey)))
    }

    fn refuse_set_aside(&self, group_pubkey: &str) -> Result<(), KeepMobileError> {
        if self.is_quarantined(group_pubkey)? {
            return Err(KeepMobileError::StorageError {
                msg: "This share is set aside, restore it first".into(),
            });
        }
        Ok(())
    }

    fn probe_share(&self, key: &str) -> ShareProbe {
        self.storage
            .probe_share_by_key(key.to_string())
            .unwrap_or_else(|e| {
                tracing::warn!("share probe failed: {e}");
                ShareProbe::Unknown
            })
    }

    fn is_quarantined(&self, group_pubkey: &str) -> Result<bool, KeepMobileError> {
        Ok(self
            .storage
            .list_quarantined_share_keys()?
            .iter()
            .any(|key| key.eq_ignore_ascii_case(group_pubkey)))
    }

    /// Whether the active pointer names `group_pubkey`.
    fn names_active_share(&self, group_pubkey: &str) -> Result<bool, KeepMobileError> {
        match self.storage.read_active_share_key() {
            signing_policy::StorageRead::Found { value } => {
                Ok(value.eq_ignore_ascii_case(group_pubkey))
            }
            signing_policy::StorageRead::Absent => Ok(false),
            // Whether this is the active share decides whether the pointer is
            // cleared with it, so a pointer that cannot be read refuses the
            // delete rather than leave it naming a share that is gone.
            signing_policy::StorageRead::Unavailable => Err(KeepMobileError::StorageError {
                msg: "The active account could not be read; select an account, then try again"
                    .into(),
            }),
        }
    }

    /// Set the share under `key` aside, then clear the active pointer when it
    /// names the share, returning whether it did. The caller holds
    /// `active_share_lock`.
    fn set_share_aside(&self, key: String) -> Result<bool, KeepMobileError> {
        let is_active = self.names_active_share(&key)?;
        // The pointer is cleared only once the share is set aside, so a
        // quarantine that fails leaves the account selected. The node is torn
        // down whatever the outcome, for the reasons `take_share_out` gives.
        let set_aside = self.storage.quarantine_share_by_key(key).and_then(|()| {
            if is_active {
                self.storage.set_active_share_key(None)
            } else {
                Ok(())
            }
        });
        self.invalidate_live_node();
        set_aside.map(|()| is_active)
    }

    /// Delete the share under `group_pubkey`, clearing the active pointer when
    /// it names the share, and return whether it did. The caller holds
    /// `active_share_lock`.
    fn take_share_out(&self, group_pubkey: String, lost: bool) -> Result<bool, KeepMobileError> {
        let is_active = self.names_active_share(&group_pubkey)?;
        self.settle_old_bunker_record_for(&group_pubkey, lost)?;
        let kept = if self.storage.has_share() {
            self.storage
                .get_share_metadata()
                .map(|legacy| hex::encode(legacy.group_pubkey).eq_ignore_ascii_case(&group_pubkey))
        } else {
            Some(false)
        };
        self.erase_bunker_state_before_delete(&group_pubkey, kept)?;

        if is_active {
            self.storage.set_active_share_key(None)?;
        }

        // Attempt the removal first, then tear down whatever the outcome.
        //
        // Unconditional over the pointer, because the pointer does not say
        // which share the live node was built from: `load_share_package`
        // resolves the share when no pointer is set, so a node can be running
        // on a share the pointer never named, and gating teardown on the
        // pointer left that node holding the deleted share's key material,
        // still subscribed to the relays and still able to contribute signature
        // shares, with any already-queued request still approvable.
        //
        // After the removal, because `do_initialize` holds
        // `node_lifecycle_lock` across both the share load and the node install
        // while taking no `active_share_lock`. Tearing down before the record is
        // gone leaves a window where a concurrent initialize resolves the
        // still-present share and installs a node on it; doing it after means
        // such an initialize either no longer finds the record or is serialized
        // behind this teardown by that lock.
        //
        // Unconditional over the result too, because `delete_share_by_key` is
        // not atomic. The Android implementation deletes the keystore aliases,
        // then clears the share data, then rewrites the registry, and either
        // of the last two can fail after the keys are already gone. So an `Err`
        // does not mean the share survived, and skipping the teardown on it
        // would leave the live node holding the only remaining copy of a share
        // the platform has already destroyed, while the caller is told the
        // delete failed. Tearing down costs a reconnect either way.
        let deleted = self.storage.delete_share_by_key(group_pubkey.clone());
        self.invalidate_live_node();
        // Decided by what is held afterwards rather than by the result, as
        // an `Err` can come before or after the share is gone.
        let erased = self.erase_bunker_state_if_gone(&group_pubkey);
        deleted.and(erased).map(|()| is_active)
    }

    fn ensure_share_capacity(&self) -> Result<(), KeepMobileError> {
        let quarantined = self.storage.list_quarantined_share_keys()?.len();
        let count = match self.storage.read_share_registry() {
            ShareRegistryRead::Readable { shares, unreadable } => {
                shares.len() + unreadable.len() + quarantined
            }
            ShareRegistryRead::Unavailable => return Err(KeepMobileError::StorageError {
                msg: "The share registry cannot be read, so the number of stored shares is unknown"
                    .into(),
            }),
        };
        if count >= MAX_STORED_SHARES {
            return Err(KeepMobileError::StorageError {
                msg: "Maximum number of shares reached".into(),
            });
        }
        Ok(())
    }

    fn validate_share_name(name: &str) -> Result<(), KeepMobileError> {
        if name.chars().count() > MAX_SHARE_NAME_LENGTH {
            return Err(KeepMobileError::InvalidShare {
                msg: format!(
                    "Share name exceeds maximum length of {MAX_SHARE_NAME_LENGTH} characters"
                ),
            });
        }
        // A hidden character, or a space at either end, lets a name display
        // as another account's.
        if name.chars().any(is_hidden_in_name)
            || name != name.trim()
            || name.chars().all(is_blank_in_name)
        {
            return Err(KeepMobileError::InvalidShare {
                msg: "Share name is blank or contains a hidden character or surrounding space"
                    .into(),
            });
        }
        Ok(())
    }

    fn build_generation_result(
        shares: &[SharePackage],
        passphrase: &Zeroizing<String>,
    ) -> Result<FrostGenerationResult, KeepMobileError> {
        let mut share_infos = Vec::with_capacity(shares.len());

        for share in shares {
            let export = ShareExport::from_share(share, passphrase)?;
            let export_data = export.to_text()?;

            share_infos.push(GeneratedShareInfo {
                share_index: share.metadata.identifier,
                threshold: share.metadata.threshold,
                total_shares: share.metadata.total_shares,
                group_pubkey: hex::encode(share.metadata.group_pubkey),
                export_data,
            });
        }

        let group_pubkey = shares
            .first()
            .map(|s| hex::encode(s.metadata.group_pubkey))
            .unwrap_or_default();

        Ok(FrostGenerationResult {
            group_pubkey,
            shares: share_infos,
        })
    }

    /// The identifier of the share the registry lists under `key`, if any.
    /// It is read from the registry rather than the record, since a record
    /// load can take the cipher a platform queued for the write that follows.
    /// A share that cannot be read is refused rather than written over, since
    /// the failure may be a fault on a healthy share: it is removed first.
    fn listed_share_identifier(&self, key: &str) -> Result<Option<u16>, KeepMobileError> {
        Ok(self.listed_share(key)?.map(|m| m.identifier))
    }

    /// Refuse a write of `incoming` under `key` when the registry lists a
    /// share there. An import has no way to tell a copy of a stored share from
    /// a forgery short of reading its record, so none is written over. When
    /// `own_same` is set, which only the recovery of this device's own DKG
    /// stash asks for, the same share (the same index of a threshold group of
    /// the same size) returns `true` so the caller compares the stored record
    /// instead of writing. A stored key (1-of-1) is always refused: its record
    /// holds the seed words it was created from.
    fn refuse_listed_share(
        &self,
        key: &str,
        incoming: &ShareMetadataInfo,
        own_same: bool,
    ) -> Result<bool, KeepMobileError> {
        let shape = |m: &ShareMetadataInfo| (m.identifier, m.threshold, m.total_shares);
        match self.listed_share(key)? {
            None => Ok(false),
            Some(listed) if listed.threshold == 1 && listed.total_shares == 1 => {
                Err(KeepMobileError::KeyAlreadyStored)
            }
            Some(listed) if shape(&listed) != shape(incoming) => {
                Err(KeepMobileError::GroupShareAlreadyStored)
            }
            Some(_) if own_same => Ok(true),
            Some(_) => Err(KeepMobileError::ShareAlreadyStored),
        }
    }

    /// Import a share export, as [`Self::import_share`] does. `own` marks the
    /// stash a DKG ceremony on this device kept of its result, which completes
    /// without writing when the same key material is already stored under its
    /// group: a recovery of an import that landed before its stash was
    /// cleared. A ceremony's own import needs no exception, since its group is
    /// new.
    fn import_share_export(
        &self,
        data: String,
        passphrase: String,
        name: String,
        own: bool,
    ) -> Result<ShareInfo, KeepMobileError> {
        if data.len() > MAX_IMPORT_DATA_SIZE {
            return Err(KeepMobileError::InvalidShare {
                msg: "Import data exceeds maximum size".into(),
            });
        }

        Self::validate_share_name(&name)?;

        let passphrase = Zeroizing::new(passphrase);
        let export = ShareExport::parse(&data)
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        if export.ciphersuite != keep_core::frost::Ciphersuite::Secp256k1Tr {
            return Err(KeepMobileError::InvalidShare {
                msg: "Only secp256k1 (Bitcoin/Nostr) shares are supported on mobile".into(),
            });
        }

        let share = export
            .to_share(&passphrase, &name)
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        self.store_share_package(&share, own)
    }

    /// Every wallet version stored for `group`.
    fn stored_wallet_versions(
        &self,
        group: &[u8; 32],
    ) -> Result<Vec<keep_core::wallet::WalletDescriptor>, KeepMobileError> {
        wallet_descriptor_source(Arc::clone(&self.storage))(group).map_err(|_| {
            KeepMobileError::StorageError {
                msg: "Cannot read the stored wallet versions".into(),
            }
        })
    }

    /// Refuse a share of `group` on `chaincode` when the group's stored BIP-86
    /// wallet versions are on another chain or on several, as keep-core's
    /// import does, so no share write puts the group on two wallet chains.
    fn check_share_on_stored_chain(
        &self,
        group: &[u8; 32],
        chaincode: Option<[u8; 32]>,
    ) -> Result<(), KeepMobileError> {
        keep_core::frost_bip32::check_share_on_versions_chain(
            group,
            &self.stored_wallet_versions(group)?,
            chaincode,
        )
        .map_err(|e| wallet_chain_mismatch(group, &e))
    }

    /// The wallet chain a split of `group` stays on: the stored share's,
    /// otherwise the one the stored BIP-86 wallet versions are on, `Some(None)`
    /// for the legacy chain, or `None` for a group this device knows nothing of.
    fn known_wallet_chaincode(
        &self,
        group: &[u8; 32],
    ) -> Result<Option<Option<[u8; 32]>>, KeepMobileError> {
        match self.held_share_chaincode(group)? {
            Some(own) => {
                let legacy = keep_core::frost_bip32::legacy_chaincode(group);
                let own = own.filter(|c| *c != legacy);
                keep_core::frost_bip32::check_held_share_versions(
                    group,
                    &self.stored_wallet_versions(group)?,
                    own,
                )
                .map_err(|e| wallet_chain_mismatch(group, &e))?;
                Ok(Some(own))
            }
            None => keep_core::frost_bip32::versions_wallet_chaincode(
                group,
                &self.stored_wallet_versions(group)?,
            )
            .map_err(|e| wallet_chain_mismatch(group, &e)),
        }
    }

    /// The wallet chaincode of the share of `group` held here, under its key
    /// or, on a device not yet migrated, in the legacy single-share slot.
    /// `None` when neither holds a share of the group, and an error when one
    /// does but cannot be read.
    fn held_share_chaincode(
        &self,
        group: &[u8; 32],
    ) -> Result<Option<Option<[u8; 32]>>, KeepMobileError> {
        let key = hex::encode(group);
        let data = match self.storage.load_share_by_key(key.clone()) {
            Ok(data) => data,
            Err(KeepMobileError::StorageNotFound) => {
                if !self.storage.has_share() {
                    return Ok(None);
                }
                let meta = self.storage.get_share_metadata().ok_or_else(|| {
                    KeepMobileError::StorageError {
                        msg: "The legacy share's metadata cannot be read".into(),
                    }
                })?;
                if meta.group_pubkey != group.as_slice() {
                    return Ok(None);
                }
                self.storage.load_share()?
            }
            Err(e) => return Err(e),
        };
        let share = Self::share_package_from_record(&key, &Zeroizing::new(data))?;
        Ok(Some(share.metadata.wallet_chaincode))
    }

    /// The share the registry lists under `key`, read as
    /// [`Self::listed_share_identifier`] reads it.
    fn listed_share(&self, key: &str) -> Result<Option<ShareMetadataInfo>, KeepMobileError> {
        if self.is_quarantined(key)? {
            return Err(KeepMobileError::StorageError {
                msg: "A share of this group is set aside; restore or discard it first".into(),
            });
        }
        let ShareRegistryRead::Readable { shares, unreadable } = self.storage.read_share_registry()
        else {
            return Err(KeepMobileError::StorageError {
                msg: "The share registry cannot be read".into(),
            });
        };
        if unreadable.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            return Err(KeepMobileError::StorageError {
                msg: "The stored share of this group cannot be read, so it is not replaced".into(),
            });
        }
        Ok(shares
            .into_iter()
            .find(|m| hex::encode(&m.group_pubkey) == key))
    }

    fn store_share_package(
        &self,
        share: &SharePackage,
        own: bool,
    ) -> Result<ShareInfo, KeepMobileError> {
        let metadata: ShareMetadataInfo = (&share.metadata).into();
        let group_pubkey_hex = hex::encode(&metadata.group_pubkey);

        let key_package_bytes = Zeroizing::new(
            share
                .key_package()
                .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?
                .serialize()
                .map_err(|e| KeepMobileError::FrostError {
                    msg: format!("Serialization failed: {e}"),
                })?,
        );

        let pubkey_package_bytes = share
            .pubkey_package()
            .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?
            .serialize()
            .map_err(|e| KeepMobileError::FrostError {
                msg: format!("Serialization failed: {e}"),
            })?;

        let write = self
            .share_write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.refuse_listed_share(&group_pubkey_hex, &metadata, own)? {
            return self.landed_share(&group_pubkey_hex, &key_package_bytes, &pubkey_package_bytes);
        }
        self.check_share_on_stored_chain(
            &share.metadata.group_pubkey,
            share.metadata.wallet_chaincode,
        )?;
        // Writing a stored share again is refused above, so only a new group
        // reaches the cap.
        self.ensure_share_capacity()?;
        self.erase_pending_before_import(&group_pubkey_hex)?;

        let stored = StoredShareData {
            metadata_json: serde_json::to_string(&share.metadata)
                .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?,
            key_package_bytes,
            pubkey_package_bytes,
            plaintext_mnemonic: None,
            ciphersuite: keep_core::frost::Ciphersuite::Secp256k1Tr,
        };

        let serialized = serde_json::to_vec(&stored)
            .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;

        self.storage
            .store_share_by_key(group_pubkey_hex.clone(), serialized, metadata.clone())?;
        drop(write);
        self.storage
            .set_active_share_key(Some(group_pubkey_hex.clone()))?;

        self.invalidate_live_node();

        Ok(ShareInfo {
            name: metadata.name,
            share_index: metadata.identifier,
            threshold: metadata.threshold,
            total_shares: metadata.total_shares,
            group_pubkey: group_pubkey_hex,
        })
    }

    /// The stored share under `key`, when it holds the same key package and
    /// public key package as the stash: a DKG stash whose import already
    /// landed. Nothing is written, so the record keeps what it learned since
    /// (its backup flag, its name), and the selected account and live node are
    /// left alone. A stored share holding anything else is refused, so the
    /// stash, which may be the only usable copy, is kept.
    fn landed_share(
        &self,
        key: &str,
        key_package_bytes: &[u8],
        pubkey_package_bytes: &[u8],
    ) -> Result<ShareInfo, KeepMobileError> {
        let data = self.storage.load_share_by_key(key.to_string())?;
        let stored: StoredShareData = serde_json::from_slice(&data)
            .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?;
        let same_key =
            subtle::ConstantTimeEq::ct_eq(stored.key_package_bytes.as_slice(), key_package_bytes);
        let same_public = stored.pubkey_package_bytes.as_slice() == pubkey_package_bytes;
        if !(bool::from(same_key) && same_public)
            || stored.ciphersuite != keep_core::frost::Ciphersuite::Secp256k1Tr
        {
            return Err(KeepMobileError::ShareAlreadyStored);
        }
        let metadata: ShareMetadataInfo =
            (&serde_json::from_str::<ShareMetadata>(&stored.metadata_json)
                .map_err(|e| KeepMobileError::StorageError { msg: e.to_string() })?)
                .into();
        Ok(ShareInfo {
            name: metadata.name,
            share_index: metadata.identifier,
            threshold: metadata.threshold,
            total_shares: metadata.total_shares,
            group_pubkey: key.to_string(),
        })
    }

    /// How often the live node re-reads nostr relay status. This does not open
    /// connections; it samples status the pool already tracks, and pushes only
    /// when that snapshot changes.
    const RELAY_HEALTH_POLL: Duration = Duration::from_secs(2);

    async fn event_listener(
        mut event_rx: broadcast::Receiver<KfpNodeEvent>,
        mut request_rx: mpsc::Receiver<(SessionInfo, mpsc::Sender<bool>)>,
        desc: DescriptorContext,
        state: StateContext,
    ) {
        // Aggregate connection_status stays Connected on purpose. KfpNodeEvent
        // still has no connect/disconnect signal, and the connect button treats
        // Connected as "already up". Per-relay health on KeepLiveState is the
        // live signal; it is sampled from the pool, not from KfpNodeEvent,
        // because pool notifications do not carry relay status changes.
        let connection_status = ConnectionStatus::Connected;
        let mut health_tick = tokio::time::interval(Self::RELAY_HEALTH_POLL);
        health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // `interval` completes immediately. The push below is the first snapshot.
        health_tick.tick().await;
        state.push(&connection_status).await;
        loop {
            tokio::select! {
                _ = health_tick.tick() => {
                    state.push_relays_if_changed(&connection_status).await;
                }
                result = event_rx.recv() => {
                    match result {
                        Ok(KfpNodeEvent::SignatureComplete { session_id, .. })
                        | Ok(KfpNodeEvent::SigningFailed { session_id, .. }) => {
                            let id = hex::encode(session_id);
                            let mut guard = state.pending.lock().await;
                            guard.retain(|r| r.info.id != id);
                            drop(guard);
                            state.push(&connection_status).await;
                        }
                        Ok(KfpNodeEvent::DescriptorContributionNeeded {
                            session_id,
                            policy,
                            network,
                            initiator_pubkey,
                        }) => {
                            let nets_ok = match desc.networks.lock() {
                                Ok(mut nets) => {
                                    nets.insert(session_id, network.clone());
                                    true
                                }
                                Err(e) => {
                                    tracing::error!("Descriptor networks lock poisoned: {e}");
                                    false
                                }
                            };
                            if nets_ok {
                                match desc.pending.lock() {
                                    Ok(mut p) => {
                                        p.retain(|_, c| c.created_at.elapsed() < DESCRIPTOR_SESSION_TIMEOUT);
                                        p.insert(session_id, PendingContribution {
                                            network: network.clone(),
                                            initiator_pubkey,
                                            created_at: std::time::Instant::now(),
                                        });
                                    }
                                    Err(e) => {
                                        tracing::error!("Pending contributions lock poisoned: {e}");
                                    }
                                }
                            }
                            if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                let tiers = policy.recovery_tiers.iter().map(|t| {
                                    RecoveryTierConfig {
                                        threshold: t.threshold,
                                        timelock_months: t.timelock_months,
                                    }
                                }).collect();
                                if let Err(e) = cb.on_contribution_needed(DescriptorProposal {
                                    session_id: hex::encode(session_id),
                                    network,
                                    tiers,
                                }) {
                                    tracing::error!("Descriptor callback error: {e}");
                                }
                            }
                        }
                        Ok(KfpNodeEvent::DescriptorProposed { session_id }) => {
                            if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                if let Err(e) = cb.on_proposed(hex::encode(session_id)) {
                                    tracing::error!("Descriptor callback error: {e}");
                                }
                            }
                        }
                        Ok(KfpNodeEvent::DescriptorContributed {
                            session_id,
                            share_index,
                        }) => {
                            if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                if let Err(e) = cb.on_contributed(hex::encode(session_id), share_index) {
                                    tracing::error!("Descriptor callback error: {e}");
                                }
                            }
                        }
                        Ok(KfpNodeEvent::DescriptorReady { session_id }) => {
                            if let Err(e) = desc.node.build_and_finalize_descriptor(session_id).await {
                                tracing::error!("Failed to finalize descriptor: {e}");
                                clear_descriptor_state(&desc.networks, &desc.pending, &session_id);
                                if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                    if let Err(e2) = cb.on_failed(hex::encode(session_id), e.to_string()) {
                                        tracing::error!("Descriptor callback error: {e2}");
                                    }
                                }
                            }
                        }
                        Ok(KfpNodeEvent::DescriptorComplete {
                            session_id,
                            external_descriptor,
                            internal_descriptor,
                            network,
                            policy_hash,
                            version,
                            policy,
                        }) => {
                            let policy_json = match serde_json::to_string(&policy) {
                                Ok(s) => Some(s),
                                Err(e) => {
                                    tracing::error!("Failed to serialize descriptor policy: {e}");
                                    clear_descriptor_state(
                                        &desc.networks,
                                        &desc.pending,
                                        &session_id,
                                    );
                                    if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                        if let Err(e2) = cb.on_failed(
                                            hex::encode(session_id),
                                            format!("Failed to serialize descriptor policy: {e}"),
                                        ) {
                                            tracing::error!("Descriptor callback error: {e2}");
                                        }
                                    }
                                    continue;
                                }
                            };
                            if let Ok(mut p) = desc.pending.lock() {
                                p.remove(&session_id);
                            }
                            let network = match Some(network).filter(|n| !n.is_empty()) {
                                Some(n) => n,
                                _ => {
                                    tracing::error!("Missing network for descriptor session");
                                    if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                        if let Err(e) = cb.on_failed(
                                            hex::encode(session_id),
                                            "Missing network for descriptor session".into(),
                                        ) {
                                            tracing::error!("Descriptor callback error: {e}");
                                        }
                                    }
                                    continue;
                                }
                            };
                            Self::handle_descriptor_complete(
                                &desc.storage,
                                &desc.callbacks,
                                &desc.node,
                                network,
                                session_id,
                                external_descriptor,
                                internal_descriptor,
                                policy_hash,
                                version,
                                policy_json,
                            )
                            .await;
                        }
                        Ok(KfpNodeEvent::DescriptorNacked {
                            session_id,
                            share_index,
                            reason,
                        }) => {
                            clear_descriptor_state(&desc.networks, &desc.pending, &session_id);
                            let error =
                                format!("Peer {share_index} rejected descriptor: {reason}");
                            if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                if let Err(e) = cb.on_failed(hex::encode(session_id), error) {
                                    tracing::error!("Descriptor callback error: {e}");
                                }
                            }
                        }
                        Ok(KfpNodeEvent::DescriptorFailed { session_id, error }) => {
                            clear_descriptor_state(&desc.networks, &desc.pending, &session_id);
                            if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                if let Err(e) = cb.on_failed(hex::encode(session_id), error) {
                                    tracing::error!("Descriptor callback error: {e}");
                                }
                            }
                        }
                        Ok(KfpNodeEvent::XpubAnnounced {
                            share_index,
                            recovery_xpubs,
                        }) => {
                            if let Some(cb) = desc.callbacks.read().await.as_ref() {
                                let xpubs = recovery_xpubs
                                    .into_iter()
                                    .map(|x| AnnouncedXpubInfo {
                                        xpub: x.xpub,
                                        fingerprint: x.fingerprint,
                                        label: x.label,
                                    })
                                    .collect();
                                if let Err(e) = cb.on_xpub_announced(share_index, xpubs) {
                                    tracing::error!("Descriptor callback error: {e}");
                                }
                            }
                        }
                        Ok(KfpNodeEvent::PeerDiscovered { .. })
                        | Ok(KfpNodeEvent::PeerOffline { .. }) => {
                            state.push(&connection_status).await;
                        }
                        Ok(KfpNodeEvent::VerifyingSharesLearned {
                            share_index,
                            verifying_shares,
                        }) => {
                            if let Err(e) = store_learned_verifying_shares(
                                desc.storage.as_ref(),
                                desc.node.group_pubkey(),
                                share_index,
                                &verifying_shares,
                            ) {
                                tracing::error!("Failed to store learned verifying shares: {e}");
                            }
                        }
                        Ok(KfpNodeEvent::PeerVersionMismatch {
                            share_index,
                            version,
                        }) => {
                            tracing::warn!(
                                share_index,
                                version,
                                "peer runs another protocol version; every member must run v{}",
                                keep_frost_net::KFP_VERSION
                            );
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            state.push(&connection_status).await;
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                result = request_rx.recv() => {
                    let Some((session, response_tx)) = result else {
                        break;
                    };
                    // Built before taking the pending lock: it calls into platform
                    // storage.
                    let info = prompt_for(&desc.storage, desc.node.group_pubkey(), &session);
                    let mut guard = state.pending.lock().await;
                    if guard.len() >= MAX_PENDING_REQUESTS {
                        let _ = response_tx.send(false).await;
                        continue;
                    }
                    guard.push(PendingRequest { info, response_tx });
                    drop(guard);
                    state.push(&connection_status).await;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_descriptor_complete(
        storage: &Arc<dyn SecureStorage>,
        cbs: &Arc<RwLock<Option<Arc<dyn DescriptorCallbacks>>>>,
        node: &Arc<KfpNode>,
        network: String,
        session_id: [u8; 32],
        external_descriptor: String,
        internal_descriptor: String,
        policy_hash: [u8; 32],
        version: u32,
        policy_json: Option<String>,
    ) {
        let group_pubkey = hex::encode(node.group_pubkey());
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // For v2+ completions, look up the currently-persisted descriptor for
        // this group and record its canonical hash as the predecessor so
        // lineage is preserved at the moment of persistence. For v1 (initial
        // descriptor) there is no lineage by definition. Mirror the CLI's
        // immediate-predecessor check: refuse to persist a migration whose
        // predecessor is missing, malformed, or not at `version - 1`.
        let previous_descriptor_hash_hex = if version
            > keep_core::wallet::INITIAL_DESCRIPTOR_VERSION
        {
            let prev = match persistence::load_descriptor(storage, &group_pubkey) {
                Ok(prev) => prev,
                Err(e) => {
                    tracing::error!(
                        version,
                        error = %e,
                        "refusing to persist migrated descriptor: no predecessor descriptor found"
                    );
                    if let Some(cb) = cbs.read().await.as_ref() {
                        let _ = cb.on_failed(
                            hex::encode(session_id),
                            format!("Missing predecessor descriptor for v{version}: {e}"),
                        );
                    }
                    return;
                }
            };
            if prev.version != version - 1 {
                tracing::error!(
                    version,
                    predecessor_version = prev.version,
                    "refusing to persist migrated descriptor: predecessor is not the immediate predecessor"
                );
                if let Some(cb) = cbs.read().await.as_ref() {
                    let _ = cb.on_failed(
                        hex::encode(session_id),
                        format!(
                            "Predecessor descriptor v{} is not the immediate predecessor of v{}",
                            prev.version, version
                        ),
                    );
                }
                return;
            }
            let prev_policy_hash = match prev.policy_hash_hex.as_deref() {
                Some(h) => match hex::decode(h)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                {
                    Some(arr) => arr,
                    None => {
                        tracing::error!(
                            "refusing to persist migrated descriptor: predecessor policy_hash_hex is malformed"
                        );
                        if let Some(cb) = cbs.read().await.as_ref() {
                            let _ = cb.on_failed(
                                hex::encode(session_id),
                                "Predecessor descriptor has malformed policy_hash_hex".into(),
                            );
                        }
                        return;
                    }
                },
                // Legacy descriptors written before `policy_hash` was added
                // serialize the field as `[0u8; 32]` via `#[serde(default)]`,
                // and the mobile surface maps that zero value back to `None`.
                // The predecessor's canonical hash was originally computed
                // with zeros, so matching that is the correct recomputation,
                // not a fail-closed condition.
                None => [0u8; 32],
            };
            match keep_core::wallet::canonical_descriptor_hash(
                &prev.external_descriptor,
                &prev.internal_descriptor,
                &prev_policy_hash,
                prev.version,
            ) {
                Ok(hash) => Some(hex::encode(hash)),
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "refusing to persist migrated descriptor: predecessor hash computation failed"
                    );
                    if let Some(cb) = cbs.read().await.as_ref() {
                        let _ = cb.on_failed(
                            hex::encode(session_id),
                            format!("Predecessor hash computation failed: {e}"),
                        );
                    }
                    return;
                }
            }
        } else {
            None
        };

        let info = WalletDescriptorInfo {
            group_pubkey,
            external_descriptor: external_descriptor.clone(),
            internal_descriptor: internal_descriptor.clone(),
            network,
            created_at,
            device_registrations: Vec::new(),
            policy_hash_hex: if policy_hash == [0u8; 32] {
                None
            } else {
                Some(hex::encode(policy_hash))
            },
            version,
            previous_descriptor_hash_hex,
            policy_json,
        };

        if let Err(e) = persistence::persist_descriptor(storage, &info) {
            tracing::error!("Failed to persist descriptor: {e}");
            if let Some(cb) = cbs.read().await.as_ref() {
                if let Err(e2) = cb.on_failed(
                    hex::encode(session_id),
                    format!("Failed to persist descriptor: {e}"),
                ) {
                    tracing::error!("Descriptor callback error: {e2}");
                }
            }
            return;
        }

        if let Some(cb) = cbs.read().await.as_ref() {
            if let Err(e) = cb.on_complete(
                hex::encode(session_id),
                external_descriptor,
                internal_descriptor,
            ) {
                tracing::error!("Descriptor callback error: {e}");
            }
        }
    }

    fn load_share_package(&self) -> Result<SharePackage, KeepMobileError> {
        let key = match self.storage.get_active_share_key() {
            Some(k) => k,
            // A pointer that could not be read may name another account than
            // the one share that happens to list, so the node is not built on
            // a guess.
            None => match self.storage.read_active_share_key() {
                signing_policy::StorageRead::Unavailable => {
                    return Err(KeepMobileError::StorageError {
                        msg: "The active account could not be read".into(),
                    })
                }
                _ => self.resolve_active_share()?,
            },
        };
        if self.is_quarantined(&key)? {
            return Err(KeepMobileError::StorageError {
                msg: "The active share is set aside, select another account or restore it".into(),
            });
        }
        let data = Zeroizing::new(self.storage.load_share_by_key(key.clone())?);
        let mut share = Self::share_package_from_record(&key, &data)?;

        if let Some(display_name) = self
            .storage
            .get_share_metadata()
            .filter(|m| {
                m.group_pubkey == share.metadata.group_pubkey
                    && m.identifier == share.metadata.identifier
            })
            .map(|m| m.name)
        {
            if display_name != share.metadata.name {
                share.metadata.name = display_name;
            }
        }
        Ok(share)
    }

    /// The share a record stored under `key` holds, refused unless it is a
    /// usable secp256k1 share of the group `key` names.
    fn share_package_from_record(key: &str, data: &[u8]) -> Result<SharePackage, KeepMobileError> {
        let stored: StoredShareData = serde_json::from_slice(data)
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        let metadata: keep_core::frost::ShareMetadata = serde_json::from_str(&stored.metadata_json)
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;

        if stored.ciphersuite != keep_core::frost::Ciphersuite::Secp256k1Tr {
            return Err(KeepMobileError::InvalidShare {
                msg: "Only secp256k1 (Bitcoin/Nostr) shares are supported on mobile".into(),
            });
        }

        let key_package = frost_secp256k1_tr::keys::KeyPackage::deserialize(
            &stored.key_package_bytes,
        )
        .map_err(|e| KeepMobileError::InvalidShare {
            msg: format!("Invalid key package: {e}"),
        })?;

        let pubkey_package =
            frost_secp256k1_tr::keys::PublicKeyPackage::deserialize(&stored.pubkey_package_bytes)
                .map_err(|e| KeepMobileError::InvalidShare {
                msg: format!("Invalid pubkey package: {e}"),
            })?;

        let share = SharePackage::new(metadata, &key_package, &pubkey_package)
            .map_err(|e| KeepMobileError::FrostError { msg: e.to_string() })?;

        // Defense-in-depth against a compromised or buggy foreign SecureStorage:
        // the share's group key read from its public-key package (not the
        // separate, forgeable metadata field) MUST match the key it was requested
        // under. This detects a store that returns a share for a *different*
        // group, or a corrupted one, rather than loading it as the requested
        // identity. A store that pairs the expected verifying key with junk key
        // material still passes here but fails at signing; confidentiality and
        // same-identity tamper-resistance rest on the platform secure storage.
        let derived = share
            .verified_group_pubkey()
            .map_err(|e| KeepMobileError::InvalidShare { msg: e.to_string() })?;
        if !key.eq_ignore_ascii_case(&hex::encode(derived)) {
            return Err(KeepMobileError::InvalidShare {
                msg: "stored share does not match its group key; the secure storage returned a \
                      different or corrupted share"
                    .into(),
            });
        }
        Ok(share)
    }

    fn load_stored_share_info(&self, key: String) -> Option<StoredShareInfo> {
        // A share record that is referenced (by the metadata list or the
        // active-share pointer) but cannot be read back or parsed is corruption
        // or a failing storage layer, not an absent share. Log the distinction
        // instead of silently collapsing it to "no share", so a corrupt active
        // share is observable rather than looking like an un-provisioned device
        // (#792). The return stays `Option`; letting callers tell corruption from
        // absence needs an FFI-breaking `Result` change, tracked separately.
        let data = match self.storage.load_share_by_key(key.clone()) {
            Ok(data) => data,
            Err(e) => {
                tracing::warn!("failed to load stored share for key {key}: {e}");
                return None;
            }
        };
        let stored: StoredShareData = match serde_json::from_slice(&data) {
            Ok(stored) => stored,
            Err(e) => {
                tracing::warn!("corrupt stored share data for key {key}: {e}");
                return None;
            }
        };
        let metadata: keep_core::frost::ShareMetadata =
            match serde_json::from_str(&stored.metadata_json) {
                Ok(metadata) => metadata,
                Err(e) => {
                    tracing::warn!("corrupt share metadata for key {key}: {e}");
                    return None;
                }
            };

        Some(StoredShareInfo {
            group_pubkey: key,
            name: shown_name(&metadata.name, &metadata.group_pubkey),
            share_index: metadata.identifier,
            threshold: metadata.threshold,
            total_shares: metadata.total_shares,
            created_at: metadata.created_at,
            last_used: metadata.last_used,
            sign_count: metadata.sign_count,
            did_backup: metadata.did_backup,
        })
    }

    /// Resolve an active share for this call, without writing a pointer.
    ///
    /// Only a registry read in full with exactly one share resolves to it, and
    /// only one read in full with none falls back to the legacy share. A share
    /// that cannot be read still counts, and a registry that cannot be read
    /// resolves to nothing, so a storage fault never stands in for a smaller
    /// set. Persisting an inferred pointer would turn such a choice into a
    /// permanent repoint of the active account, so it is resolved per call.
    ///
    /// `load_share_package` consults `get_active_share_key` first, and the
    /// Android implementation of that getter is itself a resolver that infers a
    /// pointer from its registry and persists it, so that write still happens
    /// one layer down and is not reached through this.
    /// The groups held here, counting a legacy single share the registry may
    /// not list, or `None` when they cannot all be read.
    fn held_groups_with_legacy(&self) -> Option<std::collections::HashSet<String>> {
        self.read_held_groups_with_legacy().ok()
    }

    /// `held_groups_with_legacy`, with an error naming what did not read.
    fn read_held_groups_with_legacy(
        &self,
    ) -> Result<std::collections::HashSet<String>, KeepMobileError> {
        let mut held: std::collections::HashSet<String> = held_groups(&self.storage)
            .ok_or_else(|| KeepMobileError::StorageError {
                msg: "The share registry cannot be read".into(),
            })?
            .into_iter()
            .collect();
        if self.storage.has_share() {
            let meta =
                self.storage
                    .get_share_metadata()
                    .ok_or_else(|| KeepMobileError::StorageError {
                        msg: "The legacy share's metadata cannot be read".into(),
                    })?;
            held.insert(hex::encode(meta.group_pubkey));
        }
        Ok(held)
    }

    fn resolve_active_share(&self) -> Result<String, KeepMobileError> {
        let ShareRegistryRead::Readable { shares, unreadable } = self.storage.read_share_registry()
        else {
            return Err(KeepMobileError::StorageError {
                msg: "The share registry cannot be read".into(),
            });
        };
        match (shares.as_slice(), unreadable.is_empty()) {
            ([only], true) => Ok(hex::encode(&only.group_pubkey)),
            ([], true) => self.migrate_legacy_share(),
            ([], false) => Err(KeepMobileError::StorageError {
                msg: "The stored share cannot be read".into(),
            }),
            _ => Err(KeepMobileError::StorageError {
                msg: "Multiple shares found, please select one".into(),
            }),
        }
    }

    fn migrate_legacy_share(&self) -> Result<String, KeepMobileError> {
        if !self.storage.has_share() {
            return Err(KeepMobileError::StorageError {
                msg: "No active share set".into(),
            });
        }

        let legacy_data = self.storage.load_share()?;
        let legacy_metadata =
            self.storage
                .get_share_metadata()
                .ok_or(KeepMobileError::StorageError {
                    msg: "Legacy share missing metadata".into(),
                })?;

        let key = hex::encode(&legacy_metadata.group_pubkey);
        self.refuse_set_aside(&key)?;

        self.storage
            .store_share_by_key(key.clone(), legacy_data, legacy_metadata)?;
        self.storage.set_active_share_key(Some(key.clone()))?;

        Ok(key)
    }
}

#[cfg(test)]
mod import_teardown_tests {
    use super::*;
    use crate::storage::{SecureStorage, ShareMetadataInfo};
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    pub(super) struct MemStorage {
        data: StdMutex<HashMap<String, Vec<u8>>>,
        active: StdMutex<Option<String>>,
        /// The legacy single-share slot, written only by tests.
        legacy: StdMutex<Option<(Vec<u8>, ShareMetadataInfo)>>,
        /// A key whose next write fails.
        fail_write: StdMutex<Option<String>>,
    }

    impl SecureStorage for MemStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, d: Vec<u8>, m: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            *self.legacy.lock().unwrap() = Some((d, m));
            Ok(())
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            self.legacy
                .lock()
                .unwrap()
                .as_ref()
                .map(|(d, _)| d.clone())
                .ok_or(KeepMobileError::StorageNotFound)
        }
        fn has_share(&self) -> bool {
            self.legacy.lock().unwrap().is_some()
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            self.legacy.lock().unwrap().as_ref().map(|(_, m)| m.clone())
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            *self.legacy.lock().unwrap() = None;
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            _: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            let mut fail = self.fail_write.lock().unwrap();
            if fail.as_deref() == Some(key.as_str()) {
                *fail = None;
                return Err(KeepMobileError::StorageError {
                    msg: "write failed".into(),
                });
            }
            self.data.lock().unwrap().insert(key, data);
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            self.data
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound)
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            Vec::new()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            self.data.lock().unwrap().remove(&key);
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            self.active.lock().unwrap().clone()
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, key: Option<String>) -> Result<(), KeepMobileError> {
            *self.active.lock().unwrap() = key;
            Ok(())
        }
    }

    // Seed one pending request so we can observe invalidate_live_node running:
    // the node starts None in this harness (a real KfpNode needs a live
    // network), so the pending request it clears is the observable proof the
    // teardown block ran on the import path.
    pub(super) fn seed_pending_request(mobile: &KeepMobile) {
        let (tx, _rx) = mpsc::channel::<bool>(1);
        mobile.runtime.block_on(async {
            mobile.pending_requests.lock().await.push(PendingRequest {
                info: SignRequest {
                    id: "seed".into(),
                    session_id: vec![0u8; 32],
                    message_type: String::new(),
                    type_verified: false,
                    message_preview: String::new(),
                    from_peer: 0,
                    timestamp: 0,
                    metadata: None,
                    needs_fresh_auth: true,
                },
                response_tx: tx,
            });
        });
    }

    fn assert_pending_cleared(mobile: &KeepMobile) {
        mobile.runtime.block_on(async {
            assert!(
                mobile.pending_requests.lock().await.is_empty(),
                "import must clear pending requests via node teardown"
            );
        });
    }

    // A successful import must run invalidate_live_node, the same teardown
    // set_active_share does, so the imported group can announce without a
    // restart. Before the fix it never ran on the import path.
    #[test]
    fn import_nsec_runs_node_teardown() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        seed_pending_request(&mobile);

        use nostr_sdk::prelude::{SecretKey, ToBech32};
        let nsec = SecretKey::from_slice(&[1u8; 32])
            .unwrap()
            .to_bech32()
            .unwrap();
        let info = mobile
            .import_nsec(nsec.into_bytes(), "imported".into())
            .unwrap();

        assert_pending_cleared(&mobile);
        assert_eq!(
            storage.get_active_share_key().as_deref(),
            Some(info.group_pubkey.as_str())
        );
    }

    #[test]
    fn learned_verifying_shares_complete_a_stored_share() {
        use keep_core::frost::{ThresholdConfig, TrustedDealer};

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (shares, _) = TrustedDealer::new(ThresholdConfig::new(3, 5).unwrap())
            .generate("learned")
            .unwrap();
        let full = shares[0].pubkey_package().unwrap();
        let set = keep_core::frost::verifying_share_map(&full, 5).unwrap();
        let mut export = ShareExport::from_share(&shares[0], "pass").unwrap();
        export.encrypted_pubkey_package = None;
        export.pubkey_nonce = None;
        export.encrypted_verifying_shares = None;
        export.verifying_shares_nonce = None;
        mobile
            .import_share(export.to_json().unwrap(), "pass".into(), "learned".into())
            .unwrap();
        let group = *shares[0].group_pubkey();
        assert_eq!(
            mobile
                .load_share_package()
                .unwrap()
                .pubkey_package()
                .unwrap()
                .verifying_shares()
                .len(),
            1
        );

        let mut forged = set.clone();
        forged.insert(3, set[&4]);
        assert!(store_learned_verifying_shares(storage.as_ref(), &group, 1, &forged).is_err());
        store_learned_verifying_shares(storage.as_ref(), &group, 1, &set).unwrap();
        let completed = mobile.load_share_package().unwrap();
        assert_eq!(
            completed.pubkey_package().unwrap().verifying_shares(),
            full.verifying_shares()
        );
        assert_eq!(completed.metadata.name, "learned");
    }

    // A platform storage fault that hides shares makes `list_all_shares` return
    // a short list, and a short list holding exactly one entry is
    // indistinguishable from owning one share. Resolving it is fine; writing it
    // is not, because the pointer outlives the fault and silently repoints the
    // active account.
    #[test]
    fn resolving_an_active_share_does_not_persist_the_pointer() {
        struct TruncatingStorage {
            inner: MemStorage,
            listed: StdMutex<Vec<ShareMetadataInfo>>,
        }

        impl SecureStorage for TruncatingStorage {
            crate::storage::quarantine_unsupported!();
            fn store_share(&self, d: Vec<u8>, m: ShareMetadataInfo) -> Result<(), KeepMobileError> {
                self.inner.store_share(d, m)
            }
            fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
                self.inner.load_share()
            }
            fn has_share(&self) -> bool {
                self.inner.has_share()
            }
            fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
                self.inner.get_share_metadata()
            }
            fn delete_share(&self) -> Result<(), KeepMobileError> {
                self.inner.delete_share()
            }
            fn store_share_by_key(
                &self,
                k: String,
                d: Vec<u8>,
                m: ShareMetadataInfo,
            ) -> Result<(), KeepMobileError> {
                self.inner.store_share_by_key(k, d, m)
            }
            fn load_share_by_key(&self, k: String) -> Result<Vec<u8>, KeepMobileError> {
                self.inner.load_share_by_key(k)
            }
            // The fault, and its recovery: the records stay put while this
            // reports a subset of them.
            fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
                self.listed.lock().unwrap().clone()
            }
            fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
                crate::storage::ShareRegistryRead::Readable {
                    shares: self.list_all_shares(),
                    unreadable: vec![],
                }
            }
            fn delete_share_by_key(&self, k: String) -> Result<(), KeepMobileError> {
                self.inner.delete_share_by_key(k)
            }
            fn get_active_share_key(&self) -> Option<String> {
                self.inner.get_active_share_key()
            }
            fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
                self.inner.read_active_share_key()
            }
            fn set_active_share_key(&self, k: Option<String>) -> Result<(), KeepMobileError> {
                self.inner.set_active_share_key(k)
            }
        }

        let meta = |name: &str, b: u8| ShareMetadataInfo {
            name: name.into(),
            identifier: 1,
            threshold: 2,
            total_shares: 3,
            group_pubkey: vec![b; 32],
            did_backup: false,
        };
        let survivor = meta("survivor", 0xaa);
        let hidden = meta("hidden", 0xbb);

        let faulty = Arc::new(TruncatingStorage {
            inner: MemStorage::default(),
            listed: StdMutex::new(vec![survivor.clone()]),
        });
        let storage: Arc<dyn SecureStorage> = faulty.clone();
        // Both shares are on disk throughout; only the listing is short.
        for m in [&survivor, &hidden] {
            storage
                .store_share_by_key(hex::encode(&m.group_pubkey), b"share".to_vec(), m.clone())
                .unwrap();
        }
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        assert!(
            storage.get_active_share_key().is_none(),
            "precondition: no pointer is set, so resolve runs"
        );
        assert_eq!(
            mobile.resolve_active_share().unwrap(),
            hex::encode([0xaau8; 32]),
            "the single listed share still resolves for this call"
        );
        assert!(
            storage.get_active_share_key().is_none(),
            "a pointer inferred from an untrusted list must not be written"
        );

        *faulty.listed.lock().unwrap() = vec![survivor, hidden];
        assert!(
            mobile.resolve_active_share().is_err(),
            "once the fault clears, the ambiguity is reported rather than resolved \
             silently from the earlier short list"
        );
        assert!(
            storage.get_active_share_key().is_none(),
            "and no stale pointer is left behind to stand on"
        );
    }

    // Deleting a share must tear the live node down even when no pointer names
    // it. `load_share_package` resolves the share when the pointer is absent, so
    // a node can be running on a share the pointer never named; gating teardown
    // on the pointer left that node holding the deleted share's key material
    // with its queued requests still approvable.
    #[test]
    fn deleting_a_share_tears_down_a_node_the_pointer_never_named() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let group_hex = hex::encode([0xaau8; 32]);

        assert!(
            storage.get_active_share_key().is_none(),
            "precondition: the node was built from a resolved share, not a pointer"
        );
        seed_pending_request(&mobile);
        mobile.delete_share_by_key(group_hex).unwrap();
        mobile.runtime.block_on(async {
            assert!(
                mobile.pending_requests.lock().await.is_empty(),
                "deleting a share must run node teardown whether or not the \
                 pointer named it"
            );
        });
    }

    // A delete that reports failure must still tear the node down, because
    // `SecureStorage::delete_share_by_key` is not atomic: the Android
    // implementation deletes the keystore aliases, then clears the share data,
    // then rewrites the registry, and either of the last two fails after the
    // keys are already gone. So an `Err` does not mean the share survived, and
    // skipping the teardown on it would leave the live node holding the only
    // remaining copy of a share the platform had already destroyed, still on
    // the relays, while the caller is told the delete failed.
    #[test]
    fn a_failed_share_delete_still_tears_down_the_live_node() {
        /// Runs its hook as the share delete fails, standing in for a node
        /// started on the share after the teardown before the erase.
        struct UndeletableStorage(MemStorage, StdMutex<Option<Box<dyn FnOnce() + Send>>>);

        impl SecureStorage for UndeletableStorage {
            crate::storage::quarantine_unsupported!();
            fn store_share(&self, d: Vec<u8>, m: ShareMetadataInfo) -> Result<(), KeepMobileError> {
                self.0.store_share(d, m)
            }
            fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
                self.0.load_share()
            }
            fn has_share(&self) -> bool {
                self.0.has_share()
            }
            fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
                self.0.get_share_metadata()
            }
            fn delete_share(&self) -> Result<(), KeepMobileError> {
                self.0.delete_share()
            }
            fn store_share_by_key(
                &self,
                k: String,
                d: Vec<u8>,
                m: ShareMetadataInfo,
            ) -> Result<(), KeepMobileError> {
                self.0.store_share_by_key(k, d, m)
            }
            fn load_share_by_key(&self, k: String) -> Result<Vec<u8>, KeepMobileError> {
                self.0.load_share_by_key(k)
            }
            fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
                self.0.list_all_shares()
            }
            fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
                self.0.read_share_registry()
            }
            fn delete_share_by_key(&self, k: String) -> Result<(), KeepMobileError> {
                if k.starts_with("__keep_") {
                    return self.0.delete_share_by_key(k);
                }
                if let Some(hook) = self.1.lock().unwrap().take() {
                    hook();
                }
                Err(KeepMobileError::StorageError {
                    msg: "cannot delete right now".into(),
                })
            }
            fn get_active_share_key(&self) -> Option<String> {
                self.0.get_active_share_key()
            }
            fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
                self.0.read_active_share_key()
            }
            fn set_active_share_key(&self, k: Option<String>) -> Result<(), KeepMobileError> {
                self.0.set_active_share_key(k)
            }
        }

        let undeletable = Arc::new(UndeletableStorage(
            MemStorage::default(),
            StdMutex::new(None),
        ));
        let storage: Arc<dyn SecureStorage> = undeletable.clone();
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let started = Arc::downgrade(&mobile);
        *undeletable.1.lock().unwrap() = Some(Box::new(move || {
            seed_pending_request(&started.upgrade().unwrap());
        }));

        seed_pending_request(&mobile);
        mobile
            .delete_share_by_key(hex::encode([0xaau8; 32]))
            .expect_err("the storage delete fails");
        mobile.runtime.block_on(async {
            assert!(
                mobile.pending_requests.lock().await.is_empty(),
                "a failed delete may already have destroyed the share, so the \
                 node must not be left holding it"
            );
        });
    }

    // A backup must still be produced when a descriptor record cannot be read.
    // Refusing denies the shares too, and the shares are the irreplaceable part
    // while a descriptor is public xpub data; the shipped consumer also has no
    // way to act on a refusal, since it shows a static error and can only pass
    // `wallet_descriptor_delete` a group the list returned, which excludes the
    // entry that is blocking. The incompleteness is reported instead.
    #[test]
    fn create_backup_proceeds_when_a_descriptor_record_cannot_be_read() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let orphan = "aa".repeat(32);

        // An index entry whose record never landed, which is what a failed
        // descriptor save or a platform wipe leaves behind.
        storage
            .store_share_by_key(
                DESCRIPTOR_INDEX_KEY.into(),
                serde_json::to_vec(&vec![orphan.clone()]).unwrap(),
                persistence::storage_metadata("descriptor_index"),
            )
            .unwrap();

        mobile
            .create_backup("a-sufficiently-long-passphrase".into())
            .expect("an unreadable descriptor must not deny the share backup");
        let gaps = mobile.backup_descriptor_gaps();
        assert!(!gaps.index_unreadable);
        assert_eq!(gaps.unreadable_groups, vec![orphan.clone()]);
        mobile.wallet_descriptor_delete(orphan).unwrap();
        assert!(mobile.backup_descriptor_gaps().unreadable_groups.is_empty());
    }

    #[test]
    fn backup_descriptor_gaps_reports_an_unreadable_index() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        assert_eq!(
            mobile.backup_descriptor_gaps(),
            BackupDescriptorGaps {
                index_unreadable: false,
                unreadable_groups: vec![],
            }
        );
        storage
            .store_share_by_key(
                DESCRIPTOR_INDEX_KEY.into(),
                b"not json".to_vec(),
                persistence::storage_metadata("descriptor_index"),
            )
            .unwrap();
        assert!(mobile.backup_descriptor_gaps().index_unreadable);
    }

    fn stored_version(group: &[u8; 32], external: String, version: u32) -> WalletDescriptorInfo {
        WalletDescriptorInfo {
            group_pubkey: hex::encode(group),
            external_descriptor: external,
            internal_descriptor: String::new(),
            network: "regtest".into(),
            created_at: 0,
            device_registrations: vec![],
            policy_hash_hex: None,
            version,
            previous_descriptor_hash_hex: None,
            policy_json: None,
        }
    }

    fn bip86_on(group: &[u8; 32], chaincode: &[u8; 32], version: u32) -> WalletDescriptorInfo {
        stored_version(
            group,
            keep_frost_net::test_support::bip86_wallet_version(group, chaincode, version)
                .external_descriptor,
            version,
        )
    }

    fn known_chains(storage: &Arc<dyn SecureStorage>, group: &[u8; 32]) -> Vec<[u8; 32]> {
        let versions = wallet_descriptor_source(Arc::clone(storage))(group).unwrap();
        keep_bitcoin::frost_psbt::group_wallet_chaincodes(group, &versions, None)
            .unwrap()
            .to_vec()
    }

    // A co-signer resolves a request's wallet chain from every version this
    // device stored, so a group that moved from chain A to chain B still signs
    // on A, here and after a restart, while the latest-version surfaces keep
    // showing B alone. An unreadable record reports the store unavailable
    // rather than as no version.
    #[test]
    fn the_wallet_descriptor_source_keeps_every_stored_version() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let group = [0x02u8; 32];
        let (a, b) = ([7u8; 32], [8u8; 32]);
        {
            let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
            let source = wallet_descriptor_source(Arc::clone(&mobile.storage));
            assert!(source(&group).unwrap().is_empty());
            persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
            persistence::persist_descriptor(&storage, &bip86_on(&group, &b, 2)).unwrap();
            assert_eq!(known_chains(&mobile.storage, &group), vec![a, b]);
        }

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        assert_eq!(known_chains(&mobile.storage, &group), vec![a, b]);
        let listed = mobile.wallet_descriptor_list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].version, 2);
        assert_eq!(
            persistence::load_descriptor(&storage, &hex::encode(group))
                .unwrap()
                .version,
            2
        );

        // A same-version save (a device registration) updates the latest, and
        // an older version written later joins the history without replacing it.
        persistence::persist_descriptor(&storage, &bip86_on(&group, &b, 2)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        let versions = wallet_descriptor_source(Arc::clone(&storage))(&group).unwrap();
        assert_eq!(
            versions.iter().map(|v| v.version).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(mobile.wallet_descriptor_list()[0].version, 2);
        assert!(
            wallet_descriptor_source(Arc::clone(&storage))(&[0x03u8; 32])
                .unwrap()
                .is_empty()
        );

        storage
            .store_share_by_key(
                format!("{DESCRIPTOR_HISTORY_KEY_PREFIX}{}", hex::encode(group)),
                b"not json".to_vec(),
                persistence::storage_metadata("descriptor_history"),
            )
            .unwrap();
        assert_eq!(
            wallet_descriptor_source(Arc::clone(&storage))(&group).unwrap_err(),
            keep_frost_net::DescriptorLookupUnavailable
        );

        mobile.wallet_descriptor_delete(hex::encode(group)).unwrap();
        assert!(wallet_descriptor_source(Arc::clone(&storage))(&group)
            .unwrap()
            .is_empty());
    }

    fn chain_hex(chaincode: &[u8; 32]) -> Option<String> {
        Some(hex::encode(keep_frost_net::wallet_chain_id(chaincode)))
    }

    #[test]
    fn wallet_descriptor_versions_lists_every_chain_the_cosigner_signs_on() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let group = [0x02u8; 32];
        let (a, b) = ([7u8; 32], [8u8; 32]);
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &b, 2)).unwrap();

        let listed = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert!(!listed.chains_unavailable);
        assert_eq!(listed.legacy_chain_id_hex, None);
        assert_eq!(
            listed
                .versions
                .iter()
                .map(|v| (v.version, v.is_latest, v.network.as_str()))
                .collect::<Vec<_>>(),
            vec![(1, false, "regtest"), (2, true, "regtest")]
        );
        let latest = &mobile.wallet_descriptor_list()[0];
        assert_eq!(
            (listed.versions[1].version, &listed.versions[1].network),
            (latest.version, &latest.network)
        );
        let resolved: Vec<Option<String>> = known_chains(&storage, &group)
            .iter()
            .map(chain_hex)
            .collect();
        assert_eq!(resolved, vec![chain_hex(&a), chain_hex(&b)]);
        assert_eq!(
            listed
                .versions
                .iter()
                .map(|v| v.wallet_chain_id_hex.clone())
                .collect::<Vec<_>>(),
            resolved
        );
        assert_eq!(
            mobile
                .wallet_descriptor_versions(hex::encode(group).to_uppercase())
                .unwrap()
                .versions
                .len(),
            2
        );
    }

    #[test]
    fn wallet_descriptor_versions_gives_an_unparseable_network_no_chain() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let group = [0x02u8; 32];
        let (a, b) = ([7u8; 32], [8u8; 32]);
        let mut odd = bip86_on(&group, &a, 1);
        odd.network = "not-a-network".into();
        persistence::persist_descriptor(&storage, &odd).unwrap();

        let listed = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        let versions = wallet_descriptor_source(Arc::clone(&storage))(&group).unwrap();
        assert!(
            keep_bitcoin::frost_psbt::group_wallet_chaincodes(&group, &versions, None).is_err()
        );
        assert!(listed.chains_unavailable);
        assert_eq!(listed.legacy_chain_id_hex, None);
        assert_eq!(listed.versions.len(), 1);
        assert!(listed.versions[0].is_latest);
        assert_eq!(listed.versions[0].wallet_chain_id_hex, None);

        persistence::persist_descriptor(&storage, &bip86_on(&group, &b, 2)).unwrap();
        let listed = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert!(!listed.chains_unavailable);
        assert_eq!(listed.legacy_chain_id_hex, None);
        assert_eq!(known_chains(&storage, &group), vec![b]);
        assert_eq!(
            listed
                .versions
                .iter()
                .map(|v| (v.version, v.wallet_chain_id_hex.clone()))
                .collect::<Vec<_>>(),
            vec![(1, None), (2, chain_hex(&b))]
        );
    }

    #[test]
    fn wallet_descriptor_versions_reports_the_legacy_chain_without_a_bip86_version() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let group = [0x02u8; 32];
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);

        let none = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert!(none.versions.is_empty());
        assert!(!none.chains_unavailable);
        assert_eq!(known_chains(&storage, &group), vec![legacy]);
        assert_eq!(none.legacy_chain_id_hex, chain_hex(&legacy));

        persistence::persist_descriptor(
            &storage,
            &stored_version(&group, format!("tr({})", hex::encode(group)), 1),
        )
        .unwrap();
        let single = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert_eq!(single.versions.len(), 1);
        assert_eq!(single.versions[0].wallet_chain_id_hex, None);
        assert_eq!(known_chains(&storage, &group), vec![legacy]);
        assert_eq!(single.legacy_chain_id_hex, chain_hex(&legacy));

        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 2)).unwrap();
        let on_legacy = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert_eq!(on_legacy.legacy_chain_id_hex, None);
        assert_eq!(
            on_legacy.versions[1].wallet_chain_id_hex,
            chain_hex(&legacy)
        );

        assert!(mobile.wallet_descriptor_versions("zz".into()).is_err());
        storage
            .store_share_by_key(
                format!("{DESCRIPTOR_HISTORY_KEY_PREFIX}{}", hex::encode(group)),
                b"not json".to_vec(),
                persistence::storage_metadata("descriptor_history"),
            )
            .unwrap();
        assert!(matches!(
            mobile.wallet_descriptor_versions(hex::encode(group)),
            Err(KeepMobileError::StorageError { .. })
        ));
    }

    /// Puts a node live in `mobile` on share 1 of a new 2-of-2 group whose
    /// share carries the chaincode `chaincode_of` names for the group, and
    /// returns the group.
    fn run_node_with_chaincode(
        mobile: &KeepMobile,
        chaincode_of: impl FnOnce(&[u8; 32]) -> Option<[u8; 32]>,
    ) -> [u8; 32] {
        run_node_with_source(
            mobile,
            chaincode_of,
            wallet_descriptor_source(Arc::clone(&mobile.storage)),
        )
    }

    fn run_node_with_source(
        mobile: &KeepMobile,
        chaincode_of: impl FnOnce(&[u8; 32]) -> Option<[u8; 32]>,
        source: keep_frost_net::WalletDescriptorSource,
    ) -> [u8; 32] {
        use keep_core::frost::{ThresholdConfig, TrustedDealer};
        let (mut shares, _) = TrustedDealer::new(ThresholdConfig::new(2, 2).unwrap())
            .generate("chain")
            .unwrap();
        let mut share = shares.remove(0);
        let group = *share.group_pubkey();
        share.metadata.wallet_chaincode = chaincode_of(&group);
        let export = keep_core::frost::ShareExport::from_share(&share, "pass").unwrap();
        mobile
            .import_share(export.to_json().unwrap(), "pass".into(), "chain".into())
            .unwrap();
        let node = KfpNode::with_transport(
            share,
            keep_frost_net::test_support::MemoryBus::new().transport()
                as Arc<dyn keep_frost_net::CosignTransport>,
            None,
            None,
        )
        .unwrap()
        .with_wallet_descriptor_source(source);
        mobile
            .runtime
            .block_on(async { *mobile.node.write().await = Some(Arc::new(node)) });
        group
    }

    /// The listing for the running node's `group`, checked against the chains
    /// the node itself resolves: every id it signs on is listed once across
    /// the versions, the legacy chain and the share chain, and a node that
    /// resolves none is reported as unavailable.
    fn listed_as_the_node_resolves(
        mobile: &KeepMobile,
        group: &[u8; 32],
    ) -> WalletDescriptorVersions {
        let listed = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        let node = mobile
            .runtime
            .block_on(async { mobile.node.read().await.clone() })
            .unwrap();
        let versions = wallet_descriptor_source(Arc::clone(&mobile.storage))(group).unwrap();
        match node.wallet_chain_ids_for(&versions) {
            Ok(ids) => {
                assert!(!listed.chains_unavailable);
                assert_eq!(
                    listed.share_chain_id_hex,
                    ids.share_chain_id.map(hex::encode)
                );
                let mut node_ids: Vec<String> = ids.chain_ids.iter().map(hex::encode).collect();
                let mut listed_ids: Vec<String> = listed
                    .versions
                    .iter()
                    .filter_map(|v| v.wallet_chain_id_hex.clone())
                    .chain(listed.legacy_chain_id_hex.clone())
                    .chain(listed.share_chain_id_hex.clone())
                    .collect();
                node_ids.sort();
                listed_ids.sort();
                listed_ids.dedup();
                assert_eq!(listed_ids, node_ids);
            }
            Err(_) => {
                assert!(listed.chains_unavailable);
                assert_eq!(listed.share_chain_id_hex, None);
            }
        }
        listed
    }

    // The running co-signer also signs on the chain stored with its share, so
    // the list names it for the node's group alone, and not when the stored
    // chains are unavailable or the chain is already listed.
    #[test]
    fn wallet_descriptor_versions_names_the_running_shares_own_chain() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (a, share_chain) = ([7u8; 32], [9u8; 32]);
        let other = [0x02u8; 32];
        let listed = |group: &[u8; 32]| {
            mobile
                .wallet_descriptor_versions(hex::encode(group))
                .unwrap()
        };

        persistence::persist_descriptor(&storage, &bip86_on(&other, &a, 1)).unwrap();
        assert_eq!(listed(&other).share_chain_id_hex, None, "no node");

        let group = run_node_with_chaincode(&mobile, |_| Some(share_chain));
        let resolved = |group: &[u8; 32]| listed_as_the_node_resolves(&mobile, group);
        assert_eq!(resolved(&group).share_chain_id_hex, chain_hex(&share_chain));
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        let matching = resolved(&group);
        assert_eq!(matching.versions[0].wallet_chain_id_hex, chain_hex(&a));
        assert_eq!(matching.share_chain_id_hex, chain_hex(&share_chain));
        assert_eq!(listed(&other).share_chain_id_hex, None, "other group");

        let group = run_node_with_chaincode(&mobile, |_| Some(share_chain));
        let mut odd = bip86_on(&group, &a, 1);
        odd.network = "not-a-network".into();
        persistence::persist_descriptor(&storage, &odd).unwrap();
        let unavailable = resolved(&group);
        assert!(unavailable.chains_unavailable, "unavailable");

        let group = run_node_with_chaincode(&mobile, |_| Some(a));
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        assert_eq!(
            resolved(&group).share_chain_id_hex,
            None,
            "a version's chain"
        );

        let group = run_node_with_chaincode(&mobile, |g| {
            Some(keep_core::frost_bip32::legacy_chaincode(g))
        });
        let on_legacy = resolved(&group);
        assert!(on_legacy.legacy_chain_id_hex.is_some());
        assert_eq!(on_legacy.share_chain_id_hex, None, "the legacy chain");
        mobile
            .runtime
            .block_on(async { *mobile.node.write().await = None });
        let stopped = listed(&group);
        assert!(!stopped.share_chain_unknown);
        assert_eq!(stopped.legacy_chain_id_hex, on_legacy.legacy_chain_id_hex);
        assert_eq!(
            stopped.share_chain_id_hex, None,
            "the legacy chain, no node"
        );

        let group = run_node_with_chaincode(&mobile, |_| None);
        assert_eq!(resolved(&group).share_chain_id_hex, None, "no share chain");
    }

    // A group born with its own chaincode never signs on the legacy chain, so
    // with no stored version the listing names only the share's own chain,
    // taken from the share stored for the group, running node or not.
    #[test]
    fn wallet_descriptor_versions_lists_no_legacy_chain_for_a_group_with_its_own() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let share_chain = [9u8; 32];
        let group = run_node_with_chaincode(&mobile, |_| Some(share_chain));

        let listed = listed_as_the_node_resolves(&mobile, &group);
        assert!(listed.versions.is_empty());
        assert!(!listed.chains_unavailable);
        assert_eq!(listed.legacy_chain_id_hex, None);
        assert_eq!(listed.share_chain_id_hex, chain_hex(&share_chain));

        mobile
            .runtime
            .block_on(async { *mobile.node.write().await = None });
        let without_node = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert!(!without_node.chains_unavailable);
        assert!(!without_node.share_chain_unknown);
        assert_eq!(without_node.legacy_chain_id_hex, None);
        assert_eq!(without_node.share_chain_id_hex, chain_hex(&share_chain));

        persistence::persist_descriptor(&storage, &bip86_on(&group, &share_chain, 1)).unwrap();
        let on_a_version = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert_eq!(
            on_a_version.versions[0].wallet_chain_id_hex,
            chain_hex(&share_chain)
        );
        assert_eq!(on_a_version.share_chain_id_hex, None);
    }

    // A share stored for the group that cannot be read, as on a phone that is
    // not unlocked, leaves only the share's own chain unknown. The stored
    // versions still name theirs, and the legacy chain is not guessed.
    #[test]
    fn wallet_descriptor_versions_names_the_stored_chains_beside_an_unreadable_share() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (group, a) = ([0x02u8; 32], [7u8; 32]);
        let listed = |group: &[u8; 32]| {
            mobile
                .wallet_descriptor_versions(hex::encode(group))
                .unwrap()
        };
        assert!(!listed(&group).share_chain_unknown, "no share");

        storage
            .store_share_by_key(
                hex::encode(group),
                b"not a share".to_vec(),
                persistence::storage_metadata("garbage"),
            )
            .unwrap();
        let none = listed(&group);
        assert!(none.versions.is_empty());
        assert!(none.share_chain_unknown);
        assert!(!none.chains_unavailable);
        assert_eq!(none.legacy_chain_id_hex, None);
        assert_eq!(none.share_chain_id_hex, None);

        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        let named = listed(&group);
        assert_eq!(named.versions[0].wallet_chain_id_hex, chain_hex(&a));
        assert!(named.share_chain_unknown);
        assert!(!named.chains_unavailable);
        assert_eq!(named.legacy_chain_id_hex, None);

        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 2)).unwrap();
        let on_legacy = listed(&group);
        assert_eq!(
            on_legacy.versions[1].wallet_chain_id_hex,
            chain_hex(&legacy)
        );
        assert_eq!(on_legacy.legacy_chain_id_hex, None);

        mobile.wallet_descriptor_delete(hex::encode(group)).unwrap();
        let mut odd = bip86_on(&group, &a, 1);
        odd.network = "not-a-network".into();
        persistence::persist_descriptor(&storage, &odd).unwrap();
        let unavailable = listed(&group);
        assert!(unavailable.chains_unavailable);
        assert!(unavailable.share_chain_unknown);
    }

    // The node of the group already holds its share, so the listing needs no
    // read of the stored one, which a phone could not do without an unlock.
    #[test]
    fn wallet_descriptor_versions_takes_the_share_chain_from_the_running_node() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (a, own) = ([7u8; 32], [9u8; 32]);
        let group = run_node_with_chaincode(&mobile, |_| Some(own));
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        storage
            .store_share_by_key(
                hex::encode(group),
                b"not a share".to_vec(),
                persistence::storage_metadata("garbage"),
            )
            .unwrap();
        let running = listed_as_the_node_resolves(&mobile, &group);
        assert!(!running.share_chain_unknown);
        assert_eq!(running.share_chain_id_hex, chain_hex(&own));
        assert_eq!(running.versions[0].wallet_chain_id_hex, chain_hex(&a));

        mobile
            .runtime
            .block_on(async { *mobile.node.write().await = None });
        let stopped = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert!(stopped.share_chain_unknown);
        assert_eq!(stopped.share_chain_id_hex, None);
        assert_eq!(stopped.versions[0].wallet_chain_id_hex, chain_hex(&a));
    }

    // The listing resolves the share chain over the versions it read itself,
    // never over a read of the node's own, so a store that changes between
    // the two (here a node source that names another chain) cannot get its
    // chain labeled as the share's or drop the share's.
    #[test]
    fn wallet_descriptor_versions_labels_the_share_chain_from_one_read() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let (a, moved, share_chain) = ([7u8; 32], [8u8; 32], [9u8; 32]);
        let group = run_node_with_source(
            &mobile,
            |_| Some(share_chain),
            Arc::new(move |group: &[u8; 32]| {
                Ok(vec![keep_frost_net::test_support::bip86_wallet_version(
                    group, &moved, 2,
                )])
            }),
        );
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        let listed = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert_eq!(listed.versions[0].wallet_chain_id_hex, chain_hex(&a));
        assert_eq!(listed.share_chain_id_hex, chain_hex(&share_chain));
    }

    // A backup carries every stored version of a group's descriptor, the way a
    // core vault backs up its versions, so a restore keeps the chain of each
    // with the latest still the latest, whatever order the backup lists them.
    #[test]
    fn a_backup_keeps_every_descriptor_version() {
        let pass = "a-sufficiently-long-passphrase";
        let group = [0x02u8; 32];
        let (a, b) = ([7u8; 32], [8u8; 32]);
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &b, 2)).unwrap();
        assert!(mobile.backup_descriptor_gaps().unreadable_groups.is_empty());
        let bytes = mobile.create_backup(pass.into()).unwrap();

        let decrypted = decrypt_backup_data(&bytes, pass).unwrap();
        assert_eq!(
            decrypted
                .wallet_descriptors
                .iter()
                .map(|d| (d.group_pubkey, d.version))
                .collect::<Vec<_>>(),
            vec![(group, 1), (group, 2)]
        );

        let restored: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let fresh = KeepMobile::new(Arc::clone(&restored)).unwrap();
        fresh.restore_backup(bytes, pass.into()).unwrap();
        assert_eq!(known_chains(&restored, &group), vec![a, b]);
        let listed = fresh.wallet_descriptor_list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].version, 2);

        // A backup that lists the latest first, as a vault may, ends the same.
        let mut reversed = decrypted.wallet_descriptors.clone();
        reversed.reverse();
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![],
            reversed,
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            pass,
        )
        .unwrap();
        let restored: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let fresh = KeepMobile::new(Arc::clone(&restored)).unwrap();
        fresh.restore_backup(bytes, pass.into()).unwrap();
        assert_eq!(known_chains(&restored, &group), vec![a, b]);
        assert_eq!(fresh.wallet_descriptor_list()[0].version, 2);
    }

    // A group whose replaced versions cannot be read is backed up with its
    // latest alone, and the gap is reported before the backup is offered.
    #[test]
    fn a_backup_with_an_unreadable_history_carries_the_latest_and_reports_it() {
        let pass = "a-sufficiently-long-passphrase";
        let group = [0x02u8; 32];
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &[7u8; 32], 1)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &[8u8; 32], 2)).unwrap();
        storage
            .store_share_by_key(
                format!("{DESCRIPTOR_HISTORY_KEY_PREFIX}{}", hex::encode(group)),
                b"not json".to_vec(),
                persistence::storage_metadata("descriptor_history"),
            )
            .unwrap();
        assert_eq!(
            mobile.backup_descriptor_gaps().unreadable_groups,
            vec![hex::encode(group)]
        );
        let bytes = mobile.create_backup(pass.into()).unwrap();
        let decrypted = decrypt_backup_data(&bytes, pass).unwrap();
        assert_eq!(
            decrypted
                .wallet_descriptors
                .iter()
                .map(|d| (d.group_pubkey, d.version))
                .collect::<Vec<_>>(),
            vec![(group, 2)]
        );
    }

    /// Runs `during` once, right after the first read of `key`.
    struct HookedStorage {
        inner: Arc<MemStorage>,
        key: String,
        during: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl SecureStorage for HookedStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, d: Vec<u8>, m: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            self.inner.store_share(d, m)
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            self.inner.load_share()
        }
        fn has_share(&self) -> bool {
            self.inner.has_share()
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            self.inner.get_share_metadata()
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            self.inner.delete_share()
        }
        fn store_share_by_key(
            &self,
            k: String,
            d: Vec<u8>,
            m: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            self.inner.store_share_by_key(k, d, m)
        }
        fn load_share_by_key(&self, k: String) -> Result<Vec<u8>, KeepMobileError> {
            let hooked = k == self.key;
            let read = self.inner.load_share_by_key(k);
            if hooked {
                if let Some(during) = self.during.lock().unwrap().take() {
                    during();
                }
            }
            read
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            self.inner.list_all_shares()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            self.inner.read_share_registry()
        }
        fn delete_share_by_key(&self, k: String) -> Result<(), KeepMobileError> {
            self.inner.delete_share_by_key(k)
        }
        fn get_active_share_key(&self) -> Option<String> {
            self.inner.get_active_share_key()
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            self.inner.read_active_share_key()
        }
        fn set_active_share_key(&self, k: Option<String>) -> Result<(), KeepMobileError> {
            self.inner.set_active_share_key(k)
        }
    }

    fn backed_up_versions(storage: &Arc<dyn SecureStorage>) -> Vec<u32> {
        descriptors_for_backup(storage, Vec::new())
            .0
            .loaded
            .iter()
            .map(|d| d.version)
            .collect()
    }

    // A save that starts while a backup reads a group waits for the backup, so
    // the backup carries the versions it found and the next one the saved one
    // too. A latest that moved on between the backup's reads anyway, written
    // past the lock, still leaves every version it found in the backup.
    #[test]
    fn a_save_during_a_backup_neither_splits_nor_drops_its_versions() {
        let group = [0x02u8; 32];
        let latest_key = format!("{DESCRIPTOR_KEY_PREFIX}{}", hex::encode(group));
        let hooked = |during: Box<dyn FnOnce(Arc<MemStorage>) + Send>| {
            let inner = Arc::new(MemStorage::default());
            let shared: Arc<dyn SecureStorage> = inner.clone();
            persistence::persist_descriptor(&shared, &bip86_on(&group, &[7u8; 32], 1)).unwrap();
            persistence::persist_descriptor(&shared, &bip86_on(&group, &[8u8; 32], 2)).unwrap();
            let writer = Arc::clone(&inner);
            let storage: Arc<dyn SecureStorage> = Arc::new(HookedStorage {
                inner,
                key: latest_key.clone(),
                during: StdMutex::new(Some(Box::new(move || during(writer)))),
            });
            storage
        };

        let (saved_tx, saved_rx) = std::sync::mpsc::channel();
        let storage = hooked(Box::new(move |inner| {
            let save = std::thread::spawn(move || {
                let inner: Arc<dyn SecureStorage> = inner;
                persistence::persist_descriptor(&inner, &bip86_on(&group, &[9u8; 32], 3)).unwrap();
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            saved_tx.send(save).unwrap();
        }));
        assert_eq!(backed_up_versions(&storage), vec![1, 2]);
        saved_rx.recv().unwrap().join().unwrap();
        assert_eq!(backed_up_versions(&storage), vec![1, 2, 3]);

        let elsewhere: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        for v in 1..=3 {
            persistence::persist_descriptor(&elsewhere, &bip86_on(&group, &[6 + v as u8; 32], v))
                .unwrap();
        }
        let moved_on: Vec<(String, Vec<u8>)> =
            [DESCRIPTOR_KEY_PREFIX, DESCRIPTOR_HISTORY_KEY_PREFIX]
                .into_iter()
                .map(|prefix| {
                    let key = format!("{prefix}{}", hex::encode(group));
                    let data = elsewhere.load_share_by_key(key.clone()).unwrap();
                    (key, data)
                })
                .collect();
        let storage = hooked(Box::new(move |inner| {
            for (key, data) in moved_on {
                inner
                    .store_share_by_key(key, data, persistence::storage_metadata("descriptor"))
                    .unwrap();
            }
        }));
        assert_eq!(backed_up_versions(&storage), vec![1, 2, 3]);
    }

    // An unreadable index of the groups with history does not cost a group its
    // replaced versions: the co-signer source still knows both chains, the
    // backup still carries both versions with no gap, and the group deletes.
    #[test]
    fn an_unreadable_history_index_keeps_the_source_and_backup_whole() {
        let pass = "a-sufficiently-long-passphrase";
        let group = [0x02u8; 32];
        let (a, b) = ([7u8; 32], [8u8; 32]);
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &a, 1)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &b, 2)).unwrap();
        storage
            .store_share_by_key(
                DESCRIPTOR_HISTORY_INDEX_KEY.into(),
                b"not json".to_vec(),
                persistence::storage_metadata("descriptor_history_index"),
            )
            .unwrap();
        assert_eq!(known_chains(&storage, &group), vec![a, b]);
        assert!(mobile.backup_descriptor_gaps().unreadable_groups.is_empty());
        let bytes = mobile.create_backup(pass.into()).unwrap();
        assert_eq!(
            decrypt_backup_data(&bytes, pass)
                .unwrap()
                .wallet_descriptors
                .iter()
                .map(|d| d.version)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        mobile.wallet_descriptor_delete(hex::encode(group)).unwrap();
        assert!(wallet_descriptor_source(Arc::clone(&storage))(&group)
            .unwrap()
            .is_empty());
    }

    // A recovery-tree version stored over a BIP-86 version on chain X leaves X
    // the group's only BIP-86 chain: it stays known, and the legacy chain is
    // not, as for a co-signer that keeps every version.
    #[test]
    fn a_recovery_tree_over_a_bip86_version_keeps_its_chain() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let group = [0x02u8; 32];
        let x = [9u8; 32];
        persistence::persist_descriptor(&storage, &bip86_on(&group, &x, 1)).unwrap();
        let recovery = format!("tr({},pk({}))", hex::encode(group), hex::encode([3u8; 32]));
        persistence::persist_descriptor(&storage, &stored_version(&group, recovery, 2)).unwrap();
        let chains = known_chains(&storage, &group);
        assert_eq!(chains, vec![x]);
        assert!(!chains.contains(&keep_core::frost_bip32::legacy_chaincode(&group)));
    }

    // The list surface must not hand foreign code a raw registration token,
    // while the internal path that needs it must still see it: `create_backup`
    // reads `hmac` off the same `load_descriptors` value, and a backup stripped
    // of the tokens loses for good the opaque value the device returned.
    #[test]
    fn listing_descriptors_does_not_expose_the_registration_hmac() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let group = "bb".repeat(32);
        let token = "cd".repeat(32);

        let mut desc = WalletDescriptorInfo {
            group_pubkey: group.clone(),
            external_descriptor: "wpkh(xpub.../0/*)".into(),
            internal_descriptor: "wpkh(xpub.../1/*)".into(),
            network: "bitcoin".into(),
            created_at: 1_700_000_000,
            device_registrations: vec![],
            policy_hash_hex: None,
            version: 1,
            previous_descriptor_hash_hex: None,
            policy_json: None,
        };
        desc.device_registrations.push(DeviceRegistrationInfo {
            signer_pubkey: "ee".repeat(32),
            wallet_name: "signer".into(),
            hmac: Some(token.clone()),
            registered_at: 1_700_000_000,
            device_kind: None,
            fingerprint_hex: None,
            firmware_version: None,
        });
        persistence::persist_descriptor(&storage, &desc).unwrap();

        let listed = mobile.wallet_descriptor_list();
        assert_eq!(listed.len(), 1, "the descriptor is listed");
        assert_eq!(
            listed[0].device_registrations.len(),
            1,
            "the registration itself is still reported"
        );
        assert!(
            listed[0].device_registrations[0].hmac.is_none(),
            "the raw registration token must not cross the UniFFI boundary"
        );

        let load = persistence::load_descriptors(&storage).unwrap();
        assert_eq!(
            load.loaded[0].device_registrations[0].hmac.as_deref(),
            Some(token.as_str()),
            "the backup path must still see the token the list hides"
        );

        // Pin the token into the backup itself, not just into the shared
        // conversion: a `create_backup` rewritten to read the stripped list
        // would drop the tokens from every backup, and the assertion above
        // would not catch it.
        let pass = "a-sufficiently-long-passphrase";
        let bytes = mobile.create_backup(pass.into()).unwrap();
        let decrypted = decrypt_backup_data(&bytes, pass).unwrap();
        let backed_up = &decrypted.wallet_descriptors[0].device_registrations[0];
        assert_eq!(
            backed_up.hmac.as_deref().map(|h| hex::encode(h.as_slice())),
            Some(token.clone()),
            "the backup must carry the registration token"
        );
    }

    // A corrupt active-share record must degrade gracefully to `None` without
    // panicking: the active-share pointer is set, but its backing bytes are not
    // valid share data. `get_active_share` returning `None` here is the fail-safe
    // behavior (the caller sees no share); the value of #792 is that the
    // corruption is now logged rather than silently swallowed.
    #[test]
    fn get_active_share_returns_none_on_corrupt_record() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let key = "deadbeef".to_string();
        let meta = ShareMetadataInfo {
            name: "corrupt".into(),
            identifier: 1,
            threshold: 2,
            total_shares: 3,
            group_pubkey: vec![0u8; 32],
            did_backup: false,
        };
        // Seed unparseable bytes under a key the active-share pointer references.
        storage
            .store_share_by_key(key.clone(), b"not valid share json".to_vec(), meta)
            .unwrap();
        storage.set_active_share_key(Some(key)).unwrap();

        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        assert!(
            mobile.get_active_share().is_none(),
            "a corrupt active-share record must degrade to None, not panic"
        );
        assert!(
            mobile.get_active_share_metadata().is_none(),
            "corrupt active-share metadata must degrade to None, not panic"
        );
    }

    #[test]
    fn import_nsec_rejects_invalid_nsec_bytes() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        // Not a bech32 nsec at all.
        assert!(matches!(
            mobile.import_nsec(b"not-an-nsec".to_vec(), "x".into()),
            Err(KeepMobileError::InvalidShare { .. })
        ));
        // Non-UTF-8 bytes are rejected before any bech32 parsing.
        assert!(matches!(
            mobile.import_nsec(vec![0xff, 0xfe], "x".into()),
            Err(KeepMobileError::InvalidShare { .. })
        ));
    }

    #[test]
    fn validate_mnemonic_accepts_valid_bytes_and_rejects_garbage() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        let mnemonic = mobile.generate_mnemonic(12).unwrap();
        assert!(mobile.validate_mnemonic(mnemonic).is_ok());

        // Well-formed UTF-8 but not a valid BIP-39 phrase.
        assert!(mobile
            .validate_mnemonic(b"not a valid mnemonic phrase at all".to_vec())
            .is_err());
        // Non-UTF-8 bytes.
        assert!(matches!(
            mobile.validate_mnemonic(vec![0xff, 0xfe]),
            Err(KeepMobileError::InvalidInput { .. })
        ));
    }

    #[test]
    fn create_account_from_mnemonic_bytes_round_trips() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        let mnemonic = mobile.generate_mnemonic(12).unwrap();
        let info = mobile
            .create_account_from_mnemonic(mnemonic, String::new(), "acct".into())
            .unwrap();
        assert!(!info.group_pubkey.is_empty());
        assert_eq!(
            storage.get_active_share_key().as_deref(),
            Some(info.group_pubkey.as_str())
        );
        // Non-UTF-8 mnemonic bytes fail closed.
        assert!(matches!(
            mobile.create_account_from_mnemonic(vec![0xff, 0xfe], String::new(), "x".into()),
            Err(KeepMobileError::InvalidInput { .. })
        ));
    }

    #[test]
    fn get_seed_words_returns_stored_mnemonic_bytes() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        let mnemonic = mobile.generate_mnemonic(12).unwrap();
        let expected = mnemonic.clone();
        let info = mobile
            .create_account_from_mnemonic(mnemonic, String::new(), "acct".into())
            .unwrap();

        // The seed is returned as the raw stored bytes, matching what was imported.
        assert_eq!(
            mobile.get_seed_words(info.group_pubkey).unwrap(),
            Some(expected)
        );
    }

    // A re-initialize that replaces a live node aborts the prior tasks and, like
    // invalidate_live_node, must drop its pending requests so the fresh node does
    // not surface sign requests from the torn-down session.
    #[test]
    fn retire_prior_node_tasks_clears_pending_when_replacing() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        // A drop-guard whose Drop only runs if the task's future is dropped, i.e.
        // the task was aborted. Detaching (dropping the JoinHandle without abort)
        // leaves the future running and never fires Drop, so this distinguishes a
        // real abort from a silently removed handle.abort().
        struct AbortFlag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for AbortFlag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        seed_pending_request(&mobile);
        let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let prior_flag = AbortFlag(Arc::clone(&aborted));
        mobile.runtime.block_on(async {
            // Stand in for a prior node's still-running task.
            mobile
                .node_tasks
                .lock()
                .unwrap()
                .push(tokio::spawn(async move {
                    let _flag = prior_flag;
                    std::future::pending::<()>().await;
                }));
            tokio::task::yield_now().await;

            mobile.retire_prior_node_tasks().await;

            // abort() is asynchronous; let the runtime cancel and drop the future.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert!(
                aborted.load(std::sync::atomic::Ordering::SeqCst),
                "prior node task must be aborted, not detached and left signing"
            );
            // Prior handles are drained; do_initialize installs the new ones next.
            assert!(mobile.node_tasks.lock().unwrap().is_empty());
        });
        assert_pending_cleared(&mobile);
    }

    // A first initialize with no prior node must leave pending requests untouched:
    // there is no torn-down session whose requests need dropping.
    #[test]
    fn retire_prior_node_tasks_keeps_pending_on_first_init() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        seed_pending_request(&mobile);
        mobile.runtime.block_on(async {
            mobile.retire_prior_node_tasks().await;

            assert_eq!(
                mobile.pending_requests.lock().await.len(),
                1,
                "first init must not drop pending requests"
            );
        });
    }

    // The import_share path lands in store_share_package, which got the same
    // invalidate_live_node() call; guard it so a future removal is caught.
    #[test]
    fn store_share_package_runs_node_teardown() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        seed_pending_request(&mobile);

        let key_bytes = Zeroizing::new(hex::decode("02".repeat(32)).unwrap());
        let (key_package, pubkey_package, vk_bytes) =
            KeepMobile::build_nsec_packages(&key_bytes).unwrap();
        let group_pubkey: [u8; 32] = vk_bytes[1..33].try_into().unwrap();
        let metadata = ShareMetadata::new(1, 1, 1, group_pubkey, "imported-share".into());
        let share = SharePackage::new(metadata, &key_package, &pubkey_package).unwrap();

        let info = mobile.store_share_package(&share, false).unwrap();

        assert_pending_cleared(&mobile);
        assert_eq!(
            storage.get_active_share_key().as_deref(),
            Some(info.group_pubkey.as_str())
        );
    }

    #[test]
    fn load_share_package_rejects_a_share_under_a_mismatched_key() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        let key_bytes = Zeroizing::new(hex::decode("03".repeat(32)).unwrap());
        let (key_package, pubkey_package, vk_bytes) =
            KeepMobile::build_nsec_packages(&key_bytes).unwrap();
        let group_pubkey: [u8; 32] = vk_bytes[1..33].try_into().unwrap();
        let metadata = ShareMetadata::new(1, 1, 1, group_pubkey, "share".into());
        let share = SharePackage::new(metadata.clone(), &key_package, &pubkey_package).unwrap();
        let info = mobile.store_share_package(&share, false).unwrap();

        // Loaded under its own (correct) key: accepted.
        assert!(mobile.load_share_package().is_ok());

        // Simulate a compromised/buggy store returning this share under a
        // different key: the cryptographic identity no longer matches, so the
        // load must fail closed rather than use the wrong share.
        let raw = storage
            .load_share_by_key(info.group_pubkey.clone())
            .unwrap();
        let wrong_key = "ff".repeat(32);
        storage
            .store_share_by_key(wrong_key.clone(), raw, (&metadata).into())
            .unwrap();
        storage.set_active_share_key(Some(wrong_key)).unwrap();

        let result = mobile.load_share_package();
        assert!(
            matches!(&result, Err(KeepMobileError::InvalidShare { msg }) if msg.contains("does not match its group key")),
            "expected a group-key mismatch rejection"
        );
    }

    #[test]
    fn export_ncryptsec_accepts_utf8_password_bytes() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        let key_bytes = Zeroizing::new(hex::decode("03".repeat(32)).unwrap());
        let (key_package, pubkey_package, vk_bytes) =
            KeepMobile::build_nsec_packages(&key_bytes).unwrap();
        let group_pubkey: [u8; 32] = vk_bytes[1..33].try_into().unwrap();
        let metadata = ShareMetadata::new(1, 1, 1, group_pubkey, "share".into());
        let share = SharePackage::new(metadata, &key_package, &pubkey_package).unwrap();
        mobile.store_share_package(&share, false).unwrap();
        let expected_secret = key_package.signing_share().serialize();

        let ncryptsec = mobile
            .export_ncryptsec("correct horse battery".as_bytes().to_vec())
            .unwrap();
        assert!(ncryptsec.starts_with("ncryptsec1"));

        // Round-trip: the password bytes must actually drive the encryption, so
        // decrypting with the same password recovers the signing share, and a
        // different password does not.
        let recovered =
            keep_core::keys::nip49::decrypt(&ncryptsec, "correct horse battery").unwrap();
        assert_eq!(recovered.as_slice(), expected_secret.as_slice());
        assert!(keep_core::keys::nip49::decrypt(&ncryptsec, "wrong password").is_err());
    }

    #[test]
    fn export_ncryptsec_rejects_non_utf8_password_bytes() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        let key_bytes = Zeroizing::new(hex::decode("03".repeat(32)).unwrap());
        let (key_package, pubkey_package, vk_bytes) =
            KeepMobile::build_nsec_packages(&key_bytes).unwrap();
        let group_pubkey: [u8; 32] = vk_bytes[1..33].try_into().unwrap();
        let metadata = ShareMetadata::new(1, 1, 1, group_pubkey, "share".into());
        let share = SharePackage::new(metadata, &key_package, &pubkey_package).unwrap();
        mobile.store_share_package(&share, false).unwrap();

        // 0xFF is never valid UTF-8: reject rather than silently mangle the password.
        let result = mobile.export_ncryptsec(vec![0xff, 0xfe]);
        assert!(
            matches!(&result, Err(KeepMobileError::InvalidInput { msg }) if msg.contains("UTF-8")),
            "expected an InvalidInput UTF-8 rejection, got {result:?}"
        );
    }

    // The legacy single-share delete tears the live node down like the keyed
    // one, so a running bunker does not sign on with the deleted share.
    #[test]
    fn the_legacy_share_delete_tears_the_live_node_down() {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let invalidated = mobile.live_generation.subscribe();
        mobile.delete_share().unwrap();
        assert!(invalidated.has_changed().unwrap());
    }

    const SPLIT_PASSPHRASE: &str = "split-passphrase-ok";

    fn split_chaincodes(mobile: &KeepMobile, secret: &str) -> Vec<Option<[u8; 32]>> {
        mobile
            .frost_split(secret.into(), 2, 3, "split".into(), SPLIT_PASSPHRASE.into())
            .unwrap()
            .shares
            .iter()
            .map(|s| {
                ShareExport::parse(&s.export_data)
                    .unwrap()
                    .to_share(SPLIT_PASSPHRASE, "split")
                    .unwrap()
                    .metadata
                    .wallet_chaincode
            })
            .collect()
    }

    fn assert_wallet_chain_mismatch(e: &KeepMobileError, group: &[u8; 32]) {
        assert!(
            matches!(e, KeepMobileError::WalletChainMismatch { group_pubkey }
                if *group_pubkey == hex::encode(group)),
            "{e:?}"
        );
    }

    fn dealt(secret: &[u8; 32], chaincode: keep_core::frost::WalletChaincode) -> Vec<SharePackage> {
        TrustedDealer::new(CoreThresholdConfig::new(2, 3).unwrap())
            .with_wallet_chaincode(chaincode)
            .split_existing(secret, "split")
            .unwrap()
            .0
    }

    // A share whose group has a stored watch-only BIP-86 wallet on another
    // chain is refused before anything is written, and imports once the
    // stored wallet is on the share's chain.
    #[test]
    fn a_share_off_the_chain_of_a_stored_watch_only_wallet_is_not_imported() {
        let shares = dealt(&[0x11u8; 32], keep_core::frost::WalletChaincode::Random);
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
        assert_ne!(own, legacy);
        let export = ShareExport::from_share(&shares[0], SPLIT_PASSPHRASE)
            .unwrap()
            .to_text()
            .unwrap();

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 1)).unwrap();
        let Err(e) = mobile.import_share(export.clone(), SPLIT_PASSPHRASE.into(), "s".into())
        else {
            panic!("a share off its stored wallet's chain must be refused")
        };
        assert_wallet_chain_mismatch(&e, &group);
        assert!(matches!(
            storage.load_share_by_key(hex::encode(group)),
            Err(KeepMobileError::StorageNotFound)
        ));

        mobile.wallet_descriptor_delete(hex::encode(group)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &own, 1)).unwrap();
        mobile
            .import_share(export, SPLIT_PASSPHRASE.into(), "s".into())
            .unwrap();
    }

    // A stored version whose change half is on another chain is a mismatch for
    // an import and a split. A stored version that cannot be read is a storage
    // error for both, never a mismatch, which would put the blame on the wallet.
    #[test]
    fn an_unreadable_stored_wallet_is_not_a_wallet_chain_mismatch() {
        let secret = [0x33u8; 32];
        let shares = dealt(&secret, keep_core::frost::WalletChaincode::Random);
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let export = ShareExport::from_share(&shares[0], SPLIT_PASSPHRASE)
            .unwrap()
            .to_text()
            .unwrap();
        let with_change_on = |chaincode: &[u8; 32]| {
            let receive = bip86_on(&group, chaincode, 1).external_descriptor;
            let (receive, _checksum) = receive.split_once('#').unwrap();
            let mut version = bip86_on(&group, &own, 1);
            version.internal_descriptor =
                keep_core::descriptor::rewrite_trailing_zero_to_one(receive);
            version
        };

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &with_change_on(&own)).unwrap();
        mobile
            .import_share(export.clone(), SPLIT_PASSPHRASE.into(), "s".into())
            .unwrap();

        for unreadable in [false, true] {
            let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
            let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
            persistence::persist_descriptor(&storage, &with_change_on(&[0x42u8; 32])).unwrap();
            if unreadable {
                storage
                    .store_share_by_key(
                        format!("{DESCRIPTOR_HISTORY_KEY_PREFIX}{}", hex::encode(group)),
                        b"not json".to_vec(),
                        persistence::storage_metadata("descriptor_history"),
                    )
                    .unwrap();
            }
            let Err(import) =
                mobile.import_share(export.clone(), SPLIT_PASSPHRASE.into(), "s".into())
            else {
                panic!("the import must be refused")
            };
            let Err(split) = mobile.frost_split(
                hex::encode(secret),
                2,
                3,
                "split".into(),
                SPLIT_PASSPHRASE.into(),
            ) else {
                panic!("the split must be refused")
            };
            for e in [import, split] {
                if unreadable {
                    assert!(matches!(e, KeepMobileError::StorageError { .. }), "{e:?}");
                } else {
                    assert_wallet_chain_mismatch(&e, &group);
                }
            }
        }
    }

    // A split of a key whose group this device holds a share or a BIP-86
    // wallet of stays on that chain, versions on two chains are refused, and
    // a new group gets a random chaincode.
    #[test]
    fn a_split_stays_on_the_known_wallet_chain_and_a_new_group_gets_a_random_one() {
        let secret = [0x22u8; 32];
        let secret_hex = hex::encode(secret);
        let legacy_shares = dealt(&secret, keep_core::frost::WalletChaincode::Legacy);
        let group = *legacy_shares[0].group_pubkey();
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);

        let mobile = KeepMobile::new(Arc::new(MemStorage::default())).unwrap();
        let fresh = split_chaincodes(&mobile, &secret_hex);
        assert!(fresh[0].is_some_and(|c| c != legacy), "{fresh:?}");
        assert!(fresh.iter().all(|c| *c == fresh[0]));

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        mobile
            .store_share_package(&legacy_shares[0], false)
            .unwrap();
        assert!(split_chaincodes(&mobile, &secret_hex)
            .iter()
            .all(|c| c.is_none_or(|c| c == legacy)));

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 1)).unwrap();
        assert!(split_chaincodes(&mobile, &secret_hex)
            .iter()
            .all(|c| c.is_none_or(|c| c == legacy)));

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &[0x42u8; 32], 1)).unwrap();
        assert_eq!(
            split_chaincodes(&mobile, &secret_hex),
            vec![Some([0x42u8; 32]); 3]
        );
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 2)).unwrap();
        let Err(e) = mobile.frost_split(
            secret_hex.clone(),
            2,
            3,
            "split".into(),
            SPLIT_PASSPHRASE.into(),
        ) else {
            panic!("versions on two chains must be refused")
        };
        assert_wallet_chain_mismatch(&e, &group);

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        mobile
            .store_share_package(&legacy_shares[0], false)
            .unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &[0x42u8; 32], 1)).unwrap();
        let Err(e) = mobile.frost_split(
            secret_hex.clone(),
            2,
            3,
            "split".into(),
            SPLIT_PASSPHRASE.into(),
        ) else {
            panic!("a stored version off the stored share's chain must be refused")
        };
        assert_wallet_chain_mismatch(&e, &group);
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 2)).unwrap();
        let Err(e) = mobile.frost_split(
            secret_hex.clone(),
            2,
            3,
            "split".into(),
            SPLIT_PASSPHRASE.into(),
        ) else {
            panic!("a version on a third chain must be refused with a share stored")
        };
        assert_wallet_chain_mismatch(&e, &group);

        let migrating = dealt(&secret, keep_core::frost::WalletChaincode::Random);
        let own = migrating[0].metadata.wallet_chaincode.unwrap();
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        mobile.store_share_package(&migrating[0], false).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 1)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &own, 2)).unwrap();
        assert_eq!(split_chaincodes(&mobile, &secret_hex), vec![Some(own); 3]);
    }

    fn backup_of_share(share: &SharePackage) -> Vec<u8> {
        backup_of(vec![], vec![backup_share_of(share)], vec![])
    }

    fn backup_of(
        keys: Vec<keep_core::backup::BackupKey>,
        shares: Vec<keep_core::backup::BackupShare>,
        descriptors: Vec<keep_core::wallet::WalletDescriptor>,
    ) -> Vec<u8> {
        keep_core::backup::create_backup_from_data(
            keys,
            shares,
            descriptors,
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            SPLIT_PASSPHRASE,
        )
        .unwrap()
    }

    fn backup_share_of(share: &SharePackage) -> keep_core::backup::BackupShare {
        keep_core::backup::BackupShare {
            identifier: share.metadata.identifier,
            threshold: share.metadata.threshold,
            total_shares: share.metadata.total_shares,
            group_pubkey: hex::encode(share.metadata.group_pubkey),
            name: "restored".into(),
            created_at: 0,
            last_used: None,
            sign_count: 0,
            did_backup: true,
            key_package: hex::encode(share.key_package().unwrap().serialize().unwrap()),
            pubkey_package: hex::encode(share.pubkey_package().unwrap().serialize().unwrap()),
            ciphersuite: Default::default(),
            group_subkey_secret: None,
            wallet_chaincode: share.metadata.wallet_chaincode.map(hex::encode),
        }
    }

    // A restore and a direct key import hold the share they write to the
    // group's stored wallet chain, as a share import does: a mismatch is
    // refused before anything is written, and a match goes through.
    #[test]
    fn a_restore_or_key_import_off_a_stored_wallets_chain_is_refused() {
        let shares = dealt(&[0x44u8; 32], keep_core::frost::WalletChaincode::Random);
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
        let backup = backup_of_share(&shares[0]);

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 1)).unwrap();
        let Err(e) = mobile.restore_backup(backup.clone(), SPLIT_PASSPHRASE.into()) else {
            panic!("a restored share off the stored wallet's chain must be refused")
        };
        assert_wallet_chain_mismatch(&e, &group);
        assert!(matches!(
            storage.load_share_by_key(hex::encode(group)),
            Err(KeepMobileError::StorageNotFound)
        ));
        mobile.wallet_descriptor_delete(hex::encode(group)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &own, 1)).unwrap();
        mobile
            .restore_backup(backup, SPLIT_PASSPHRASE.into())
            .unwrap();
        assert!(storage.load_share_by_key(hex::encode(group)).is_ok());

        let secret = [0x55u8; 32];
        let (_, _, vk) = KeepMobile::build_nsec_packages(&secret).unwrap();
        let key_group: [u8; 32] = vk[1..33].try_into().unwrap();
        let key_legacy = keep_core::frost_bip32::legacy_chaincode(&key_group);
        persistence::persist_descriptor(&storage, &bip86_on(&key_group, &[0x42u8; 32], 1)).unwrap();
        let Err(e) = mobile.do_import_nsec(&hex::encode(secret), "key".into(), None) else {
            panic!("a key off the stored wallet's chain must be refused")
        };
        assert_wallet_chain_mismatch(&e, &key_group);
        assert!(matches!(
            storage.load_share_by_key(hex::encode(key_group)),
            Err(KeepMobileError::StorageNotFound)
        ));
        mobile
            .wallet_descriptor_delete(hex::encode(key_group))
            .unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&key_group, &key_legacy, 1)).unwrap();
        mobile
            .do_import_nsec(&hex::encode(secret), "key".into(), None)
            .unwrap();
    }

    /// Moves the share stored under `share`'s group key into the legacy
    /// single-share slot, as a device not yet migrated holds it.
    fn hold_in_legacy_slot(storage: &Arc<dyn SecureStorage>, share: &SharePackage) {
        let key = hex::encode(share.group_pubkey());
        let data = storage.load_share_by_key(key.clone()).unwrap();
        storage.delete_share_by_key(key).unwrap();
        let mut meta = persistence::storage_metadata("legacy");
        meta.group_pubkey = share.group_pubkey().to_vec();
        storage.store_share(data, meta).unwrap();
    }

    fn stored_chaincode(storage: &Arc<dyn SecureStorage>, group: &[u8; 32]) -> Option<[u8; 32]> {
        let key = hex::encode(group);
        let data = storage.load_share_by_key(key.clone()).unwrap();
        KeepMobile::share_package_from_record(&key, &data)
            .unwrap()
            .metadata
            .wallet_chaincode
    }

    // A share held only in the legacy slot is the group's share: a split
    // stays on its chain and the listing names its chain, and one that cannot
    // be read is not taken for an absent share.
    #[test]
    fn a_share_in_the_legacy_slot_keeps_its_wallet_chain() {
        let secret = [0x66u8; 32];
        let secret_hex = hex::encode(secret);
        let legacy_shares = dealt(&secret, keep_core::frost::WalletChaincode::Legacy);
        let group = *legacy_shares[0].group_pubkey();
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        mobile
            .store_share_package(&legacy_shares[0], false)
            .unwrap();
        hold_in_legacy_slot(&storage, &legacy_shares[0]);
        assert!(split_chaincodes(&mobile, &secret_hex)
            .iter()
            .all(|c| c.is_none_or(|c| c == legacy)));

        let own_shares = dealt(&secret, keep_core::frost::WalletChaincode::Random);
        let own = own_shares[0].metadata.wallet_chaincode.unwrap();
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        mobile.store_share_package(&own_shares[0], false).unwrap();
        hold_in_legacy_slot(&storage, &own_shares[0]);
        assert_eq!(split_chaincodes(&mobile, &secret_hex), vec![Some(own); 3]);
        let listed = mobile
            .wallet_descriptor_versions(hex::encode(group))
            .unwrap();
        assert!(!listed.chains_unavailable);
        assert_eq!(listed.legacy_chain_id_hex, None);

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let mut meta = persistence::storage_metadata("legacy");
        meta.group_pubkey = group.to_vec();
        storage.store_share(b"not a share".to_vec(), meta).unwrap();
        assert!(mobile
            .frost_split(
                secret_hex.clone(),
                2,
                3,
                "split".into(),
                SPLIT_PASSPHRASE.into()
            )
            .is_err());
        assert!(
            mobile
                .wallet_descriptor_versions(hex::encode(group))
                .unwrap()
                .share_chain_unknown
        );
    }

    // A backup holding a group's original key and a threshold share of it
    // restores the share, which carries the group's wallet chaincode.
    #[test]
    fn a_restore_keeps_a_groups_share_over_its_original_key() {
        let secret = [0x77u8; 32];
        let shares = dealt(&secret, keep_core::frost::WalletChaincode::Random);
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let key = keep_core::backup::BackupKey {
            pubkey: hex::encode(group),
            key_type: "Nostr".into(),
            name: "original".into(),
            created_at: 0,
            last_used: None,
            sign_count: 0,
            secret: hex::encode(secret),
        };
        let backup = backup_of(vec![key], vec![backup_share_of(&shares[0])], vec![]);

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        mobile
            .restore_backup(backup, SPLIT_PASSPHRASE.into())
            .unwrap();
        assert_eq!(stored_chaincode(&storage, &group), Some(own));
    }

    // A restore that wrote the backup's wallet versions and then failed is
    // retried over them, while a stored version the backup does not hold is
    // still held to the share's chain.
    #[test]
    fn a_retried_restore_reuses_the_versions_it_wrote() {
        let shares = dealt(&[0x88u8; 32], keep_core::frost::WalletChaincode::Random);
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
        let backup = backup_of(
            vec![],
            vec![backup_share_of(&shares[0])],
            vec![
                keep_frost_net::test_support::bip86_wallet_version(&group, &legacy, 1),
                keep_frost_net::test_support::bip86_wallet_version(&group, &own, 2),
            ],
        );

        let mem = Arc::new(MemStorage::default());
        *mem.fail_write.lock().unwrap() = Some(hex::encode(group));
        let storage: Arc<dyn SecureStorage> = mem;
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        assert!(mobile
            .restore_backup(backup.clone(), SPLIT_PASSPHRASE.into())
            .is_err());
        assert!(matches!(
            storage.load_share_by_key(hex::encode(group)),
            Err(KeepMobileError::StorageNotFound)
        ));
        mobile
            .restore_backup(backup.clone(), SPLIT_PASSPHRASE.into())
            .unwrap();
        assert_eq!(stored_chaincode(&storage, &group), Some(own));

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let mut same = bip86_on(&group, &legacy, 1);
        same.created_at = 5;
        persistence::persist_descriptor(&storage, &same).unwrap();
        mobile
            .restore_backup(backup.clone(), SPLIT_PASSPHRASE.into())
            .unwrap();
        assert_eq!(stored_chaincode(&storage, &group), Some(own));

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 3)).unwrap();
        let Err(e) = mobile.restore_backup(backup, SPLIT_PASSPHRASE.into()) else {
            panic!("a stored version the backup does not hold stays held to the share's chain")
        };
        assert_wallet_chain_mismatch(&e, &group);
    }

    // A restore of a wallet version stored here as the same version keeps
    // the device registrations stored with it, the stored one for a device
    // both name, adds the backup's own, restores its policy and lists the
    // group in the descriptor index again.
    #[test]
    fn a_restore_merges_the_registrations_of_a_version_stored_here() {
        let shares = dealt(&[0xaau8; 32], keep_core::frost::WalletChaincode::Random);
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let core_registration = |signer: u8, wallet: &str| keep_core::wallet::DeviceRegistration {
            signer_pubkey: [signer; 32],
            wallet_name: wallet.into(),
            hmac: None,
            registered_at: 9,
            device_kind: None,
            fingerprint: None,
            firmware_version: None,
        };
        let mut backed_up = keep_frost_net::test_support::bip86_wallet_version(&group, &own, 1);
        backed_up.policy_hash = [9; 32];
        backed_up.device_registrations = vec![
            core_registration(3, "from backup"),
            core_registration(4, "only in backup"),
        ];
        let backup = backup_of(
            vec![],
            vec![backup_share_of(&shares[0])],
            vec![backed_up.clone()],
        );

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let mut registered = bip86_on(&group, &own, 1);
        registered.device_registrations = vec![DeviceRegistrationInfo {
            signer_pubkey: hex::encode([3u8; 32]),
            wallet_name: "stored".into(),
            hmac: None,
            registered_at: 7,
            device_kind: None,
            fingerprint_hex: None,
            firmware_version: None,
        }];
        persistence::persist_descriptor(&storage, &registered).unwrap();
        storage
            .store_share_by_key(
                DESCRIPTOR_INDEX_KEY.into(),
                b"[]".to_vec(),
                persistence::storage_metadata("descriptor_index"),
            )
            .unwrap();

        mobile
            .restore_backup(backup, SPLIT_PASSPHRASE.into())
            .unwrap();
        let versions =
            persistence::load_descriptor_versions(&storage, &hex::encode(group)).unwrap();
        assert_eq!(versions.len(), 1);
        let mut names: Vec<_> = versions[0]
            .device_registrations
            .iter()
            .map(|r| (r.signer_pubkey.clone(), r.wallet_name.clone()))
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                (hex::encode([3u8; 32]), "stored".to_string()),
                (hex::encode([4u8; 32]), "only in backup".to_string()),
            ]
        );
        assert_eq!(versions[0].policy_hash_hex, Some(hex::encode([9u8; 32])));
        assert!(persistence::load_descriptors(&storage)
            .unwrap()
            .loaded
            .iter()
            .any(|d| d.group_pubkey == hex::encode(group)));
        assert_eq!(stored_chaincode(&storage, &group), Some(own));

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        registered.network = "signet".into();
        persistence::persist_descriptor(&storage, &registered).unwrap();
        mobile
            .restore_backup(
                backup_of(vec![], vec![backup_share_of(&shares[0])], vec![backed_up]),
                SPLIT_PASSPHRASE.into(),
            )
            .unwrap();
        let versions =
            persistence::load_descriptor_versions(&storage, &hex::encode(group)).unwrap();
        assert!(
            versions[0]
                .device_registrations
                .iter()
                .all(|r| r.wallet_name != "stored"),
            "a version stored for another network is not the same wallet version"
        );
    }

    // The descriptor of a group not held here whose descriptor history is
    // recorded but cannot be read is still restored, as before the
    // registrations were merged.
    #[test]
    fn a_restore_writes_through_an_unreadable_descriptor_history() {
        let shares = dealt(&[0xbbu8; 32], keep_core::frost::WalletChaincode::Random);
        let group = *shares[0].group_pubkey();
        let own = shares[0].metadata.wallet_chaincode.unwrap();
        let backup = backup_of(
            vec![],
            vec![],
            vec![keep_frost_net::test_support::bip86_wallet_version(
                &group, &own, 1,
            )],
        );
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        storage
            .store_share_by_key(
                DESCRIPTOR_HISTORY_INDEX_KEY.into(),
                serde_json::to_vec(&[hex::encode(group)]).unwrap(),
                persistence::storage_metadata("descriptor_history_index"),
            )
            .unwrap();
        assert!(persistence::load_descriptor_versions(&storage, &hex::encode(group)).is_err());

        mobile
            .restore_backup(backup, SPLIT_PASSPHRASE.into())
            .unwrap();
        assert_eq!(
            persistence::load_descriptor(&storage, &hex::encode(group))
                .unwrap()
                .version,
            1
        );
    }

    // A backup share that names a key's group but whose packages are of
    // another group fails verify and restore alike, before anything is
    // written, rather than leaving the key out for a share that cannot load.
    #[test]
    fn a_share_claiming_a_keys_group_must_be_of_that_group() {
        let secret = [0x5au8; 32];
        let (_, _, vk) = KeepMobile::build_nsec_packages(&secret).unwrap();
        let group: [u8; 32] = vk[1..33].try_into().unwrap();
        let key = || keep_core::backup::BackupKey {
            pubkey: hex::encode(group),
            key_type: "Nostr".into(),
            name: "key".into(),
            created_at: 0,
            last_used: None,
            sign_count: 0,
            secret: hex::encode(secret),
        };
        let own = backup_share_of(&dealt(&secret, keep_core::frost::WalletChaincode::Legacy)[0]);
        assert_eq!(own.group_pubkey, hex::encode(group));
        let other =
            backup_share_of(&dealt(&[0x5bu8; 32], keep_core::frost::WalletChaincode::Legacy)[0]);
        let forged = [
            ("packages of another group", {
                let mut share = other.clone();
                share.group_pubkey = hex::encode(group);
                share
            }),
            ("a corrupt key package", {
                let mut share = own.clone();
                share.key_package = "00".repeat(48);
                share
            }),
            ("another group's key package", {
                let mut share = own.clone();
                share.key_package = other.key_package.clone();
                share
            }),
        ];
        for (what, share) in forged {
            let backup = backup_of(vec![key()], vec![share], vec![]);
            let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
            let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
            let Err(verified) = mobile.verify_backup(backup.clone(), SPLIT_PASSPHRASE.into())
            else {
                panic!("a share with {what} must not verify")
            };
            let Err(e) = mobile.restore_backup(backup, SPLIT_PASSPHRASE.into()) else {
                panic!("a share with {what} must not restore")
            };
            assert!(
                matches!(&e, KeepMobileError::BackupError { msg } if msg.contains(&hex::encode(group))),
                "{what}: {e:?}"
            );
            assert_eq!(format!("{verified:?}"), format!("{e:?}"), "{what}");
            assert!(
                matches!(
                    storage.load_share_by_key(hex::encode(group)),
                    Err(KeepMobileError::StorageNotFound)
                ),
                "{what}"
            );
        }
    }

    // A group migrating off the legacy chain with no share left here takes
    // back a share on its own chain, and refuses a legacy one.
    #[test]
    fn a_migrating_group_with_no_share_here_imports_its_own_share() {
        let secret = [0x7du8; 32];
        let own_shares = dealt(&secret, keep_core::frost::WalletChaincode::Random);
        let legacy_shares = dealt(&secret, keep_core::frost::WalletChaincode::Legacy);
        let group = *own_shares[0].group_pubkey();
        let own = own_shares[0].metadata.wallet_chaincode.unwrap();
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
        let export = |share: &SharePackage| {
            ShareExport::from_share(share, SPLIT_PASSPHRASE)
                .unwrap()
                .to_text()
                .unwrap()
        };
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &legacy, 1)).unwrap();
        persistence::persist_descriptor(&storage, &bip86_on(&group, &own, 2)).unwrap();

        let Err(e) = mobile.import_share(
            export(&legacy_shares[0]),
            SPLIT_PASSPHRASE.into(),
            "legacy".into(),
        ) else {
            panic!("a legacy share must not join a group with a version on its own chain")
        };
        assert_wallet_chain_mismatch(&e, &group);
        mobile
            .import_share(
                export(&own_shares[0]),
                SPLIT_PASSPHRASE.into(),
                "own".into(),
            )
            .unwrap();
        assert_eq!(stored_chaincode(&storage, &group), Some(own));
    }

    // A backup's key is restored as a 1-of-1 share on its group's legacy
    // chain, so a version of its group on another chain in the same backup is
    // refused before anything is written.
    #[test]
    fn a_restored_key_is_held_to_its_legacy_chain() {
        let secret = [0x99u8; 32];
        let (_, _, vk) = KeepMobile::build_nsec_packages(&secret).unwrap();
        let group: [u8; 32] = vk[1..33].try_into().unwrap();
        let legacy = keep_core::frost_bip32::legacy_chaincode(&group);
        let key = || keep_core::backup::BackupKey {
            pubkey: hex::encode(group),
            key_type: "Nostr".into(),
            name: "key".into(),
            created_at: 0,
            last_used: None,
            sign_count: 0,
            secret: hex::encode(secret),
        };
        let on = |chaincode: &[u8; 32]| {
            keep_frost_net::test_support::bip86_wallet_version(&group, chaincode, 1)
        };

        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();
        let backup = backup_of(vec![key()], vec![], vec![on(&[0x42u8; 32])]);
        let Err(verified) = mobile.verify_backup(backup.clone(), SPLIT_PASSPHRASE.into()) else {
            panic!("a backup that restore refuses must not verify")
        };
        let Err(e) = mobile.restore_backup(backup, SPLIT_PASSPHRASE.into()) else {
            panic!("a key must not be restored beside a version off its legacy chain")
        };
        let KeepMobileError::BackupError { msg } = &e else {
            panic!("a backup refusal is a backup error: {e:?}")
        };
        assert!(msg.contains(&hex::encode(group)), "{msg}");
        assert!(msg.contains("another wallet chain"), "{msg}");
        assert_eq!(format!("{verified:?}"), format!("{e:?}"));
        assert!(matches!(
            storage.load_share_by_key(hex::encode(group)),
            Err(KeepMobileError::StorageNotFound)
        ));
        assert!(mobile.stored_wallet_versions(&group).unwrap().is_empty());

        let backup = backup_of(vec![key()], vec![], vec![on(&legacy)]);
        mobile
            .verify_backup(backup.clone(), SPLIT_PASSPHRASE.into())
            .unwrap();
        mobile
            .restore_backup(backup, SPLIT_PASSPHRASE.into())
            .unwrap();
        assert!(storage.load_share_by_key(hex::encode(group)).is_ok());
    }
}

#[cfg(test)]
mod cert_pin_ffi_tests {
    use super::*;
    use crate::storage::{SecureStorage, ShareMetadataInfo};
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct MemStorage {
        data: StdMutex<HashMap<String, Vec<u8>>>,
    }

    impl SecureStorage for MemStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, _: Vec<u8>, _: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            Err(KeepMobileError::StorageNotFound)
        }
        fn has_share(&self) -> bool {
            false
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            None
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            _: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            self.data.lock().unwrap().insert(key, data);
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            self.data
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound)
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            Vec::new()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            self.data.lock().unwrap().remove(&key);
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            None
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, _: Option<String>) -> Result<(), KeepMobileError> {
            Ok(())
        }
    }

    fn keep() -> KeepMobile {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        KeepMobile::new(storage).unwrap()
    }

    #[test]
    fn the_first_persisted_grant_keeps_the_relays_an_unsaved_config_shows() {
        let keep = keep();
        let group = hex::encode([7u8; 32]);
        let shown = keep.get_relay_config(Some(group.clone())).unwrap();
        assert!(!shown.bunker_relays.is_empty());
        assert!(!shown.frost_relays.is_empty());

        keep.persist_bunker_permissions(&group, Vec::new(), "scope", || true)
            .unwrap();

        let after = keep.get_relay_config(Some(group)).unwrap();
        assert_eq!(after.bunker_relays, shown.bunker_relays);
        assert_eq!(after.frost_relays, shown.frost_relays);
    }

    #[test]
    fn a_persisted_grant_keeps_relay_lists_the_user_emptied() {
        let keep = keep();
        let group = hex::encode([7u8; 32]);
        keep.save_relay_config(
            Some(group.clone()),
            RelayConfigInfo {
                frost_relays: Vec::new(),
                profile_relays: Vec::new(),
                bunker_relays: Vec::new(),
            },
        )
        .unwrap();

        keep.persist_bunker_permissions(&group, Vec::new(), "scope", || true)
            .unwrap();

        let after = keep.get_relay_config(Some(group)).unwrap();
        assert!(after.bunker_relays.is_empty());
        assert!(after.frost_relays.is_empty());
    }

    fn pins_for(keep: &KeepMobile, host: &str) -> usize {
        keep.get_certificate_pins()
            .unwrap()
            .iter()
            .filter(|p| p.hostname == host)
            .count()
    }

    #[test]
    fn stage_then_retire_roundtrips_and_reports_unpinned() {
        let keep = keep();
        let host = "relay.example.com";
        let a = "a".repeat(64);
        let b = "b".repeat(64);

        keep.stage_certificate_pin(host.into(), a.clone()).unwrap();
        keep.stage_certificate_pin(host.into(), b.clone()).unwrap();
        assert_eq!(pins_for(&keep, host), 2);

        // Retiring one of two leaves the host pinned.
        let first = keep.remove_certificate_pin(host.into(), a).unwrap();
        assert!(first.pin_removed);
        assert!(!first.host_now_unpinned);
        assert_eq!(pins_for(&keep, host), 1);

        // Retiring the last pin reports the host is now unpinned.
        let last = keep.remove_certificate_pin(host.into(), b).unwrap();
        assert!(last.pin_removed);
        assert!(last.host_now_unpinned);
        assert!(keep.get_certificate_pins().unwrap().is_empty());
    }

    #[test]
    fn removing_absent_pin_reports_not_removed_and_still_pinned() {
        let keep = keep();
        let host = "relay.example.com";
        keep.stage_certificate_pin(host.into(), "a".repeat(64))
            .unwrap();

        let miss = keep
            .remove_certificate_pin(host.into(), "c".repeat(64))
            .unwrap();
        assert!(!miss.pin_removed);
        assert!(!miss.host_now_unpinned);
        assert_eq!(pins_for(&keep, host), 1);
    }

    #[test]
    fn stage_normalizes_hostname_to_verify_lookup_key() {
        let keep = keep();
        keep.stage_certificate_pin("WSS://Relay.Example.COM/".into(), "a".repeat(64))
            .unwrap();
        let pins = keep.get_certificate_pins().unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].hostname, "relay.example.com");
    }

    #[test]
    fn clear_removes_every_host() {
        let keep = keep();
        keep.stage_certificate_pin("relay.example.com".into(), "a".repeat(64))
            .unwrap();
        keep.stage_certificate_pin("other.example.com".into(), "b".repeat(64))
            .unwrap();
        keep.clear_certificate_pins().unwrap();
        assert!(keep.get_certificate_pins().unwrap().is_empty());
    }

    #[test]
    fn stage_rejects_non_hex_hash() {
        let keep = keep();
        assert!(keep
            .stage_certificate_pin("relay.example.com".into(), "not-a-hash".into())
            .is_err());
    }

    #[test]
    fn removing_a_hosts_last_pin_holds_it_until_the_user_supplies_or_releases_one() {
        let keep = keep();
        let host = "relay.example.com";
        let pin = |b: u8| hex::encode([b; 32]);
        let held = |keep: &KeepMobile| keep.certificate_pin_holds().unwrap().hosts;

        keep.clear_certificate_pin(host.into()).unwrap();
        assert!(
            held(&keep).is_empty(),
            "nothing was pinned, nothing to hold"
        );

        keep.stage_certificate_pin(host.into(), pin(1)).unwrap();
        keep.stage_certificate_pin(host.into(), pin(2)).unwrap();
        keep.remove_certificate_pin(host.into(), pin(1)).unwrap();
        assert!(held(&keep).is_empty(), "a pin is left");
        keep.remove_certificate_pin(host.into(), pin(2)).unwrap();
        assert_eq!(held(&keep), vec![host.to_string()]);

        keep.stage_certificate_pin(host.into(), pin(3)).unwrap();
        assert!(held(&keep).is_empty(), "the user supplied a key");

        keep.clear_certificate_pin(host.into()).unwrap();
        assert_eq!(held(&keep), vec![host.to_string()]);
        assert_eq!(
            keep.release_certificate_pin_hold("Relay.Example.com".into())
                .unwrap(),
            host,
            "the host is returned as it is held"
        );
        assert_eq!(
            keep.certificate_pin_holds().unwrap().released,
            vec![host.to_string()]
        );

        keep.stage_certificate_pin(host.into(), pin(4)).unwrap();
        keep.stage_certificate_pin("other.example.com".into(), pin(5))
            .unwrap();
        keep.clear_certificate_pins().unwrap();
        assert_eq!(
            held(&keep),
            vec!["other.example.com".to_string(), host.to_string()]
        );

        keep.stage_certificate_pin(host.into(), pin(6)).unwrap();
        keep.clear_certificate_pin("Relay.Example.COM".into())
            .unwrap();
        assert_eq!(
            pins_for(&keep, host),
            0,
            "the host is matched however it is written"
        );
        assert!(held(&keep).contains(&host.to_string()));
    }

    fn write_pin_store(keep: &KeepMobile, json: &str) {
        keep.storage
            .store_share_by_key(
                PIN_STORE_STORAGE_KEY.into(),
                json.as_bytes().to_vec(),
                persistence::storage_metadata("cert_pin_store"),
            )
            .unwrap();
    }

    // A hold an earlier build saved with the relay URL's trailing dot still
    // holds the host, which is now named without it, and it can be released.
    #[test]
    fn a_hold_saved_with_a_trailing_dot_still_holds() {
        let keep = keep();
        write_pin_store(
            &keep,
            r#"{"pins": {}, "holds": {"hosts": ["relay.example.com."]}}"#,
        );
        assert_eq!(
            keep.certificate_pin_holds().unwrap().hosts,
            vec!["relay.example.com".to_string()]
        );
        assert_eq!(
            keep.held_relays(vec!["wss://relay.example.com./".into()])
                .unwrap(),
            vec!["wss://relay.example.com./".to_string()]
        );
        keep.release_certificate_pin_hold("relay.example.com.".into())
            .unwrap();
        assert!(keep
            .certificate_pin_holds()
            .unwrap()
            .released
            .contains(&"relay.example.com".to_string()));
    }

    fn stored(keep: &KeepMobile, key: &str) -> bool {
        keep.storage.load_share_by_key(key.into()).is_ok()
    }

    /// Replacing pins the exact key given as the host's only pin and lifts
    /// its hold, with no release left for a probe to learn another key by.
    #[test]
    fn replace_pins_the_given_key_alone_and_lifts_the_hold() {
        let keep = keep();
        let host = "relay.example.com";
        let pin = |b: u8| hex::encode([b; 32]);
        keep.stage_certificate_pin(host.into(), pin(1)).unwrap();
        keep.stage_certificate_pin(host.into(), pin(2)).unwrap();
        keep.replace_certificate_pins("Relay.Example.com".into(), pin(3))
            .unwrap();
        let pins: Vec<String> = keep
            .get_certificate_pins()
            .unwrap()
            .into_iter()
            .filter(|p| p.hostname == host)
            .map(|p| p.spki_hash)
            .collect();
        assert_eq!(pins, vec![pin(3)]);

        keep.clear_certificate_pin(host.into()).unwrap();
        keep.release_certificate_pin_hold(host.into()).unwrap();
        keep.replace_certificate_pins(host.into(), pin(4)).unwrap();
        let holds = keep.certificate_pin_holds().unwrap();
        assert!(holds.hosts.is_empty(), "{:?}", holds.hosts);
        assert!(holds.released.is_empty(), "{:?}", holds.released);
        assert!(keep
            .replace_certificate_pins(host.into(), "zz".into())
            .is_err());
    }

    /// When every unpinned host is held, a pinned host is still not waiting
    /// on the user, so releasing it records nothing.
    #[test]
    fn releasing_a_pinned_host_records_no_release() {
        let keep = keep();
        let host = "relay.example.com";
        let hash = hex::encode([1u8; 32]);
        write_pin_store(
            &keep,
            &format!(r#"{{"pins":{{"{host}":["{hash}"]}},"holds":"unreadable"}}"#),
        );
        keep.release_certificate_pin_hold(host.into()).unwrap();
        assert!(keep.certificate_pin_holds().unwrap().released.is_empty());
    }

    /// Releasing a host rebuilds the live node only when it is one of the
    /// node's relays.
    #[test]
    fn a_release_tears_down_the_node_only_when_it_uses_the_host() {
        let keep = keep();
        for host in ["a.example.com", "b.example.com"] {
            keep.stage_certificate_pin(host.into(), hex::encode([1u8; 32]))
                .unwrap();
            keep.clear_certificate_pin(host.into()).unwrap();
        }
        *keep.node_relays.lock().unwrap() = vec!["wss://a.example.com".into()];
        let generation = || *keep.live_generation.borrow();
        let before = generation();
        keep.release_certificate_pin_hold("b.example.com".into())
            .unwrap();
        assert_eq!(generation(), before);
        keep.release_certificate_pin_hold("a.example.com".into())
            .unwrap();
        assert_ne!(generation(), before);
        assert!(keep.node_relays.lock().unwrap().is_empty());
    }

    /// Of the relays given, those held with no pin and no live release.
    #[test]
    fn held_relays_lists_the_given_relays_waiting_on_the_user() {
        let keep = keep();
        let (a, b, c) = (
            "wss://a.example.com",
            "wss://b.example.com",
            "wss://c.example.com",
        );
        for host in ["a.example.com", "b.example.com"] {
            keep.stage_certificate_pin(host.into(), hex::encode([1u8; 32]))
                .unwrap();
        }
        keep.clear_certificate_pin("a.example.com".into()).unwrap();
        let all = || vec![a.to_string(), b.to_string(), c.to_string()];
        assert_eq!(keep.held_relays(all()).unwrap(), vec![a.to_string()]);

        write_pin_store(
            &keep,
            &format!(
                r#"{{"pins":{{"b.example.com":["{}"]}},"holds":"unreadable"}}"#,
                hex::encode([1u8; 32])
            ),
        );
        assert_eq!(
            keep.held_relays(all()).unwrap(),
            vec![a.to_string(), c.to_string()],
            "every unpinned host, but not a pinned one"
        );
        keep.release_certificate_pin_hold("c.example.com".into())
            .unwrap();
        assert_eq!(keep.held_relays(all()).unwrap(), vec![a.to_string()]);
    }

    #[test]
    fn pin_removal_would_hold_only_for_the_last_pin() {
        let keep = keep();
        let host = "relay.example.com";
        let pin = |b: u8| hex::encode([b; 32]);
        keep.stage_certificate_pin(host.into(), pin(1)).unwrap();
        assert!(keep.pin_removal_would_hold(host.into(), pin(1)).unwrap());
        assert!(!keep.pin_removal_would_hold(host.into(), pin(2)).unwrap());
        keep.stage_certificate_pin(host.into(), pin(2)).unwrap();
        assert!(!keep.pin_removal_would_hold(host.into(), pin(1)).unwrap());
    }

    /// A release is live for ten minutes on both the monotonic and the wall
    /// clock. It is never stored, so setting the clock back cannot revive a
    /// lapsed one and a restart lapses it.
    #[test]
    fn a_release_lapses_after_ten_minutes_on_either_clock_or_on_restart() {
        use std::time::{Duration, Instant, SystemTime};
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let keep = KeepMobile::new(storage.clone()).unwrap();
        let host = "a.example.com";
        keep.stage_certificate_pin(host.into(), hex::encode([1u8; 32]))
            .unwrap();
        keep.clear_certificate_pin(host.into()).unwrap();
        keep.release_certificate_pin_hold(host.into()).unwrap();
        assert_eq!(
            keep.certificate_pin_holds().unwrap().released,
            vec![host.to_string()]
        );
        let record = String::from_utf8(
            storage
                .load_share_by_key(PIN_STORE_STORAGE_KEY.into())
                .unwrap(),
        )
        .unwrap();
        assert!(
            !record.contains("released"),
            "a release is stored: {record}"
        );
        let restarted = KeepMobile::new(storage).unwrap();
        assert!(restarted
            .certificate_pin_holds()
            .unwrap()
            .released
            .is_empty());

        let set = |at: Instant, wall: SystemTime| {
            keep.pin_releases.map().insert(host.into(), (at, wall));
            keep.pin_releases.live(host)
        };
        let (now, wall) = (Instant::now(), SystemTime::now());
        let lapsed = PIN_RELEASE + Duration::from_secs(1);
        assert!(set(now, wall));
        if let Some(earlier) = now.checked_sub(lapsed) {
            assert!(!set(earlier, wall), "the monotonic clock lapses it");
        }
        assert!(!set(now, wall - lapsed), "the wall clock counts sleep");
        assert!(
            !set(now, wall + Duration::from_secs(60)),
            "a clock set back does not revive it"
        );
    }

    /// Pins and holds kept as two records by an earlier build are read, then
    /// written back as one record on the next change.
    #[test]
    fn pin_records_from_an_earlier_build_are_migrated() {
        let keep = keep();
        let pin = |b: u8| hex::encode([b; 32]);
        let write = |key: &str, json: String| {
            keep.storage
                .store_share_by_key(
                    key.into(),
                    json.into_bytes(),
                    persistence::storage_metadata("legacy"),
                )
                .unwrap()
        };
        write(
            CERT_PINS_STORAGE_KEY,
            format!(r#"{{"a.example.com":["{}"]}}"#, pin(1)),
        );
        write(
            PIN_HOLDS_STORAGE_KEY,
            r#"{"hosts":["b.example.com"],"every_unpinned_host":false,"released":["b.example.com"]}"#.into(),
        );
        assert_eq!(pins_for(&keep, "a.example.com"), 1);
        let holds = keep.certificate_pin_holds().unwrap();
        assert_eq!(holds.hosts, vec!["b.example.com".to_string()]);
        assert!(!holds.every_unpinned_host);
        assert!(holds.released.is_empty(), "an undated release has lapsed");
        assert!(reachable(&keep, &["wss://b.example.com"]).is_empty());
        assert_eq!(
            reachable(&keep, &["wss://d.example.com"]),
            vec!["wss://d.example.com".to_string()]
        );

        keep.stage_certificate_pin("c.example.com".into(), pin(3))
            .unwrap();
        assert!(stored(&keep, PIN_STORE_STORAGE_KEY));
        assert!(!stored(&keep, CERT_PINS_STORAGE_KEY));
        assert!(!stored(&keep, PIN_HOLDS_STORAGE_KEY));
        assert_eq!(pins_for(&keep, "a.example.com"), 1);
        assert_eq!(pins_for(&keep, "c.example.com"), 1);
        assert_eq!(
            keep.certificate_pin_holds().unwrap().hosts,
            vec!["b.example.com".to_string()]
        );
    }

    /// A pin removal and the hold it sets are one write, so no storage
    /// failure can keep one without the other.
    #[test]
    fn a_pin_removal_and_its_hold_are_one_record() {
        let keep = keep();
        keep.stage_certificate_pin("a.example.com".into(), hex::encode([1u8; 32]))
            .unwrap();
        keep.clear_certificate_pin("a.example.com".into()).unwrap();
        assert!(!stored(&keep, CERT_PINS_STORAGE_KEY));
        assert!(!stored(&keep, PIN_HOLDS_STORAGE_KEY));
        let record: serde_json::Value = serde_json::from_slice(
            &keep
                .storage
                .load_share_by_key(PIN_STORE_STORAGE_KEY.into())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(record["pins"], serde_json::json!({}));
        assert_eq!(
            record["holds"]["hosts"],
            serde_json::json!(["a.example.com"])
        );
    }

    fn reachable(keep: &KeepMobile, relays: &[&str]) -> Vec<String> {
        let _guard = keep.cert_pin_lock.lock().unwrap();
        keep.without_held_relays(relays.iter().map(|r| r.to_string()).collect())
            .unwrap()
    }

    /// An unreadable holds record holds every unpinned host instead of
    /// failing every connection and every pin edit, and each host can still
    /// be released or pinned.
    #[test]
    fn an_unreadable_hold_record_holds_every_unpinned_host_and_recovers() {
        let keep = keep();
        let pinned = "wss://pinned.example.com";
        keep.stage_certificate_pin("pinned.example.com".into(), hex::encode([2u8; 32]))
            .unwrap();
        let pinned_hash = hex::encode([2u8; 32]);
        write_pin_store(
            &keep,
            &format!(
                r#"{{"pins":{{"pinned.example.com":["{pinned_hash}"]}},"holds":"not holds"}}"#
            ),
        );
        let (a, b) = ("wss://a.example.com", "wss://b.example.com");
        assert!(keep.certificate_pin_holds().unwrap().every_unpinned_host);
        assert_eq!(
            reachable(&keep, &[a, b, pinned]),
            vec![pinned.to_string()],
            "a pinned host is enforced by its pin, not held"
        );

        keep.release_certificate_pin_hold("a.example.com".into())
            .unwrap();
        let holds = keep.certificate_pin_holds().unwrap();
        assert_eq!(holds.released, vec!["a.example.com".to_string()]);
        assert!(
            reachable(&keep, &[a, b]).is_empty(),
            "a release lets only a probe through"
        );

        keep.stage_certificate_pin("b.example.com".into(), hex::encode([1u8; 32]))
            .unwrap();
        assert_eq!(reachable(&keep, &[a, b]), vec![b.to_string()]);
        assert!(
            keep.certificate_pin_holds().unwrap().every_unpinned_host,
            "the record is repaired, still closed"
        );
        keep.clear_certificate_pin("b.example.com".into()).unwrap();
        assert!(reachable(&keep, &[a, b]).is_empty());
    }

    /// Clearing every pin is the way out of a malformed pin record, so it
    /// does not refuse one: it holds the hosts it can name, or every unpinned
    /// host when it can name none.
    #[test]
    fn clearing_a_malformed_pin_record_holds_what_it_held() {
        let store = |keep: &KeepMobile, data: &[u8]| {
            keep.storage
                .store_share_by_key(
                    CERT_PINS_STORAGE_KEY.into(),
                    data.to_vec(),
                    persistence::storage_metadata("cert_pins"),
                )
                .unwrap()
        };
        let keep = keep();
        store(&keep, br#"{"a.example.com":"zz"}"#);
        assert!(keep.get_certificate_pins().is_err());
        keep.clear_certificate_pins().unwrap();
        assert!(keep.get_certificate_pins().unwrap().is_empty());
        let holds = keep.certificate_pin_holds().unwrap();
        assert_eq!(holds.hosts, vec!["a.example.com".to_string()]);
        assert!(!holds.every_unpinned_host);

        let keep = self::keep();
        store(&keep, b"not json");
        keep.clear_certificate_pins().unwrap();
        assert!(keep.certificate_pin_holds().unwrap().every_unpinned_host);
        assert!(reachable(&keep, &["wss://a.example.com"]).is_empty());

        let keep = self::keep();
        write_pin_store(
            &keep,
            r#"{"pins":{"a.example.com":"zz"},"holds":{"hosts":["b.example.com"]}}"#,
        );
        assert!(keep.get_certificate_pins().is_err());
        keep.clear_certificate_pins().unwrap();
        assert_eq!(
            keep.certificate_pin_holds().unwrap().hosts,
            vec!["a.example.com".to_string(), "b.example.com".to_string()]
        );

        let keep = self::keep();
        write_pin_store(&keep, "not json");
        keep.clear_certificate_pins().unwrap();
        assert!(keep.get_certificate_pins().unwrap().is_empty());
        assert!(keep.certificate_pin_holds().unwrap().every_unpinned_host);
    }

    /// A held host is not dialed by the probe at all, so nothing it shows can
    /// be learned; released, it is dialed again. The probe reaches the relay
    /// through a stand-in SOCKS proxy, which records every dial.
    #[test]
    fn the_probe_does_not_reach_a_held_host() {
        let keep = keep();
        let host = "relay.example.com";
        let relay = format!("wss://{host}");
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in proxy.incoming() {
                let _ = tx.send(());
                drop(stream);
            }
        });
        keep.stage_certificate_pin(host.into(), hex::encode([1u8; 32]))
            .unwrap();
        keep.clear_certificate_pin(host.into()).unwrap();

        let probe = || {
            keep.runtime.block_on(
                keep.verify_and_pin_relays(std::slice::from_ref(&relay), Some(proxy_addr)),
            )
        };
        assert!(probe().is_err());
        assert!(rx.try_recv().is_err(), "a held host was dialed");

        keep.release_certificate_pin_hold(host.into()).unwrap();
        assert!(probe().is_err(), "the stand-in proxy serves nothing");
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("a released host is dialed");
    }

    #[test]
    fn strict_cert_pinning_defaults_off_and_persists() {
        let keep = keep();
        assert!(
            !keep.get_strict_cert_pinning().unwrap(),
            "strict pinning is opt-in, off by default"
        );
        keep.set_strict_cert_pinning(true).unwrap();
        assert!(keep.get_strict_cert_pinning().unwrap());
        keep.set_strict_cert_pinning(false).unwrap();
        assert!(!keep.get_strict_cert_pinning().unwrap());
    }

    #[test]
    fn strict_cert_pinning_waits_out_a_probe_in_flight() {
        let keep = keep();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let probe = keep.cert_pin_lock.lock().unwrap();
            scope.spawn(|| {
                keep.set_strict_cert_pinning(true).unwrap();
                done_tx.send(()).unwrap();
            });
            assert!(
                done_rx
                    .recv_timeout(std::time::Duration::from_millis(300))
                    .is_err(),
                "the setting must not change under a probe that read the old one"
            );
            assert!(!keep.get_strict_cert_pinning().unwrap());
            drop(probe);
            done_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the setter completes once the probe ends");
        });
        assert!(keep.get_strict_cert_pinning().unwrap());
    }

    #[test]
    fn wss_relay_lacks_pin_tracks_pin_state() {
        let mut pins = keep_frost_net::CertificatePinSet::new();
        // An un-pinned wss relay lacks a pin (skipped in strict mode).
        assert!(super::wss_relay_lacks_pin("wss://relay.example.com", &pins));
        // After staging its pin (same host key), it no longer lacks one.
        pins.add_pin("relay.example.com".into(), [0xaa; 32]);
        assert!(!super::wss_relay_lacks_pin(
            "wss://relay.example.com",
            &pins
        ));
        // Non-wss and unparseable relays are not treated as pin-skips.
        assert!(!super::wss_relay_lacks_pin("ws://relay.example.com", &pins));
        assert!(!super::wss_relay_lacks_pin("not a url", &pins));
    }
}

#[cfg(test)]
mod restore_backup_metadata_tests {
    use super::*;
    use crate::storage::{SecureStorage, ShareMetadataInfo};
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    /// Records the metadata handed to the store, which the other mocks discard.
    /// Restore writes the backed-up flag in two places, the metadata passed to
    /// storage and the metadata serialized into the record, so a test reading
    /// only one of them can pass while the other is still wrong.
    #[derive(Default)]
    struct RecordingStorage {
        data: StdMutex<HashMap<String, Vec<u8>>>,
        metas: StdMutex<Vec<ShareMetadataInfo>>,
        active: StdMutex<Option<String>>,
        /// The active-share pointer fails to read: its getter answers `None`,
        /// as Android's does on a fault.
        pointer_unreadable: std::sync::atomic::AtomicBool,
        /// A legacy single share the registry does not list.
        legacy: StdMutex<Option<ShareMetadataInfo>>,
    }

    impl SecureStorage for RecordingStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, _: Vec<u8>, _: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            Err(KeepMobileError::StorageNotFound)
        }
        fn has_share(&self) -> bool {
            self.legacy.lock().unwrap().is_some()
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            self.legacy.lock().unwrap().clone()
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            meta: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            self.data.lock().unwrap().insert(key, data);
            self.metas.lock().unwrap().push(meta);
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            self.data
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound)
        }
        // Only writes that carry a group are shares, as on a platform store;
        // the policy and descriptor records go through the same method.
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            self.metas
                .lock()
                .unwrap()
                .iter()
                .filter(|m| !m.group_pubkey.is_empty())
                .cloned()
                .collect()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            self.data.lock().unwrap().remove(&key);
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            if self
                .pointer_unreadable
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return None;
            }
            self.active.lock().unwrap().clone()
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            if self
                .pointer_unreadable
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return crate::signing_policy::StorageRead::Unavailable;
            }
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, key: Option<String>) -> Result<(), KeepMobileError> {
            *self.active.lock().unwrap() = key;
            Ok(())
        }
    }

    fn backup_share(did_backup: bool) -> keep_core::backup::BackupShare {
        keep_core::backup::BackupShare {
            identifier: 1,
            threshold: 2,
            total_shares: 3,
            group_pubkey: hex::encode([7u8; 32]),
            name: "restored".into(),
            created_at: 1_700_000_000,
            last_used: None,
            sign_count: 0,
            did_backup,
            // Restore hex-decodes these and stores the bytes without parsing
            // them, so opaque values exercise the metadata path fine.
            key_package: hex::encode([1u8; 48]),
            pubkey_package: hex::encode([2u8; 48]),
            ciphersuite: Default::default(),
            group_subkey_secret: None,
            wallet_chaincode: None,
        }
    }

    // A descriptor write that fails must leave nothing behind, because only the
    // share and key writes are covered by the duplicate guard: a failure after
    // them is terminal, since the retry finds the shares it wrote and refuses.
    // Running the descriptors first is what makes the retry work.
    #[test]
    fn a_failed_descriptor_write_leaves_a_restore_retryable() {
        struct IndexUnwritableStorage {
            inner: RecordingStorage,
            block_index: StdMutex<bool>,
        }

        impl SecureStorage for IndexUnwritableStorage {
            crate::storage::quarantine_unsupported!();
            fn store_share(&self, d: Vec<u8>, m: ShareMetadataInfo) -> Result<(), KeepMobileError> {
                self.inner.store_share(d, m)
            }
            fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
                self.inner.load_share()
            }
            fn has_share(&self) -> bool {
                self.inner.has_share()
            }
            fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
                self.inner.get_share_metadata()
            }
            fn delete_share(&self) -> Result<(), KeepMobileError> {
                self.inner.delete_share()
            }
            fn store_share_by_key(
                &self,
                k: String,
                d: Vec<u8>,
                m: ShareMetadataInfo,
            ) -> Result<(), KeepMobileError> {
                if k == DESCRIPTOR_INDEX_KEY && *self.block_index.lock().unwrap() {
                    return Err(KeepMobileError::StorageError {
                        msg: "cannot write the descriptor index".into(),
                    });
                }
                self.inner.store_share_by_key(k, d, m)
            }
            fn load_share_by_key(&self, k: String) -> Result<Vec<u8>, KeepMobileError> {
                self.inner.load_share_by_key(k)
            }
            fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
                self.inner.list_all_shares()
            }
            fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
                self.inner.read_share_registry()
            }
            fn delete_share_by_key(&self, k: String) -> Result<(), KeepMobileError> {
                self.inner.delete_share_by_key(k)
            }
            fn get_active_share_key(&self) -> Option<String> {
                self.inner.get_active_share_key()
            }
            fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
                self.inner.read_active_share_key()
            }
            fn set_active_share_key(&self, k: Option<String>) -> Result<(), KeepMobileError> {
                self.inner.set_active_share_key(k)
            }
        }

        let group = [7u8; 32];
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(false)],
            vec![keep_core::wallet::WalletDescriptor {
                group_pubkey: group,
                external_descriptor: "wpkh(xpub.../0/*)".into(),
                internal_descriptor: "wpkh(xpub.../1/*)".into(),
                network: "bitcoin".into(),
                created_at: 1_700_000_000,
                device_registrations: vec![],
                policy_hash: [9u8; 32],
                version: 1,
                previous_descriptor_hash: None,
                policy: None,
            }],
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            "correct horse battery staple",
        )
        .expect("backup should build");

        let faulty = Arc::new(IndexUnwritableStorage {
            inner: RecordingStorage::default(),
            block_index: StdMutex::new(true),
        });
        let storage: Arc<dyn SecureStorage> = faulty.clone();
        let mobile = KeepMobile::new(Arc::clone(&storage)).unwrap();

        mobile
            .restore_backup(bytes.clone(), "correct horse battery staple".into())
            .expect_err("the descriptor write fails");
        assert!(
            storage.load_share_by_key(hex::encode(group)).is_err(),
            "no share may land before the descriptors, or the duplicate guard \
             makes the retry terminal"
        );

        *faulty.block_index.lock().unwrap() = false;
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("the retry completes the restore");
        assert!(storage.load_share_by_key(hex::encode(group)).is_ok());
    }

    // An unreadable descriptor index refuses every descriptor save and delete,
    // and must not cost the shares their backup as well. The descriptor of a
    // group held here still goes into the backup, read without the index, and
    // the reset lets descriptor writes through again.
    #[test]
    fn an_unreadable_descriptor_index_still_backs_up_and_can_be_reset() {
        let group = [7u8; 32];
        let pass = "correct horse battery staple";
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(true), {
                let mut share = backup_share(true);
                share.group_pubkey = hex::encode([9u8; 32]);
                share
            }],
            [group, [8u8; 32]]
                .map(|group_pubkey| keep_core::wallet::WalletDescriptor {
                    group_pubkey,
                    external_descriptor: "wpkh(xpub.../0/*)".into(),
                    internal_descriptor: "wpkh(xpub.../1/*)".into(),
                    network: "bitcoin".into(),
                    created_at: 1_700_000_000,
                    device_registrations: vec![],
                    policy_hash: [9u8; 32],
                    version: 1,
                    previous_descriptor_hash: None,
                    policy: None,
                })
                .to_vec(),
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            pass,
        )
        .expect("backup should build");
        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile.restore_backup(bytes, pass.into()).unwrap();
        assert_eq!(mobile.wallet_descriptor_list().len(), 2);

        storage
            .data
            .lock()
            .unwrap()
            .insert(DESCRIPTOR_INDEX_KEY.into(), b"not json".to_vec());
        assert!(mobile.wallet_descriptor_delete(hex::encode(group)).is_err());
        // The held group with no descriptor is not a gap, and the one with a
        // descriptor is read without the index.
        assert_eq!(
            mobile.backup_descriptor_gaps(),
            BackupDescriptorGaps {
                index_unreadable: true,
                unreadable_groups: vec![],
            }
        );

        let backup = mobile
            .create_backup(pass.into())
            .expect("an unreadable index must not deny the share backup");
        let decrypted = decrypt_backup_data(&backup, pass).unwrap();
        assert_eq!(decrypted.shares.len(), 2);
        assert_eq!(
            decrypted.wallet_descriptors.len(),
            1,
            "only the held group's descriptor is read without the index"
        );
        assert_eq!(decrypted.wallet_descriptors[0].group_pubkey, group);

        assert!(mobile.wallet_descriptor_repair_index(false).is_err());
        assert_eq!(mobile.wallet_descriptor_repair_index(true).unwrap(), 1);
        assert_eq!(mobile.wallet_descriptor_list().len(), 1);
        mobile
            .wallet_descriptor_delete(hex::encode(group))
            .expect("writes go through once the index is reset");
        assert!(mobile.wallet_descriptor_list().is_empty());
    }

    #[test]
    fn an_unreadable_relay_config_resets_to_blocking_every_peer() {
        let pass = "correct horse battery staple";
        let group = hex::encode([7u8; 32]);
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(true)],
            vec![],
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            pass,
        )
        .expect("backup should build");
        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile.restore_backup(bytes, pass.into()).unwrap();
        let key = relay_config_key(Some(&group));

        assert!(mobile.reset_unreadable_relay_config(group.clone()).is_ok());
        assert!(!storage.data.lock().unwrap().contains_key(&key));

        mobile
            .save_relay_config(
                Some(group.clone()),
                RelayConfigInfo {
                    frost_relays: vec!["wss://relay.example.com".into()],
                    profile_relays: vec![],
                    bunker_relays: vec![],
                },
            )
            .unwrap();
        assert!(matches!(
            mobile.reset_unreadable_relay_config(group.clone()),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert_eq!(
            persistence::load_relay_config(&mobile.storage, &key)
                .unwrap()
                .unwrap()
                .frost_relays,
            vec!["wss://relay.example.com/".to_string()]
        );

        storage
            .data
            .lock()
            .unwrap()
            .insert(key.clone(), b"not json".to_vec());
        mobile
            .reset_unreadable_relay_config(group.to_ascii_uppercase())
            .unwrap();
        let reset = persistence::load_relay_config(&mobile.storage, &key)
            .unwrap()
            .unwrap();
        assert_eq!(reset.frost_relays, keep_core::relay::default_frost_relays());
        assert_eq!(
            reset.bunker_relays,
            keep_core::relay::default_frost_relays()
        );
        assert!(reset.profile_relays.is_empty() && reset.bunker_permissions.is_empty());
        let blocked: Vec<_> = reset
            .peer_policies
            .iter()
            .map(|p| (p.share_index, p.allow_send, p.allow_receive))
            .collect();
        assert_eq!(blocked, vec![(2, false, false), (3, false, false)]);

        let backup = mobile.create_backup(pass.into()).unwrap();
        let decrypted = decrypt_backup_data(&backup, pass).unwrap();
        assert_eq!(decrypted.relay_configs.len(), 1);
        assert_eq!(decrypted.relay_configs[0].peer_policies.len(), 2);
        assert!(decrypted.relay_configs[0]
            .peer_policies
            .iter()
            .all(|p| !p.allow_send && !p.allow_receive));

        let other = relay_config_key(Some(&hex::encode([9u8; 32])));
        storage
            .data
            .lock()
            .unwrap()
            .insert(other.clone(), b"not json".to_vec());
        assert!(matches!(
            mobile.reset_unreadable_relay_config(hex::encode([9u8; 32])),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert_eq!(
            storage.data.lock().unwrap().get(&other).map(Vec::as_slice),
            Some(&b"not json"[..]),
            "a share the listing missed may still be held, so its record stays"
        );
        assert!(mobile.reset_unreadable_relay_config("zz".into()).is_err());
    }

    fn a_grant(client: &str) -> keep_core::relay::StoredBunkerPermission {
        keep_core::relay::StoredBunkerPermission {
            pubkey_hex: client.into(),
            name: "client".into(),
            permissions: keep_nip46::Permission::SIGN_EVENT.bits(),
            auto_approve_kinds: vec![1],
            duration: keep_core::relay::StoredPermissionDuration::Forever,
            connected_at: 0,
            timed_kind_grants: Vec::new(),
            explicitly_remembered: Some(true),
            kinds_vetted: true,
            paired: true,
        }
    }

    // NIP-46 grants are bound to this device's bunker transport key, so a
    // backup carries none, and restoring one that does writes none.
    #[test]
    fn bunker_grants_neither_leave_in_a_backup_nor_come_back_from_one() {
        let pass = "correct horse battery staple";
        let group = hex::encode([7u8; 32]);
        let client = "ab".repeat(32);
        let carrying = keep_core::relay::RelayConfig {
            group_pubkey: [7u8; 32],
            frost_relays: vec!["wss://relay.example.com/".into()],
            profile_relays: vec![],
            bunker_relays: vec![],
            peer_policies: vec![],
            kfp_v1_peer_policies: vec![],
            bunker_permissions: vec![a_grant(&client)],
            auto_approve_kinds: vec![],
        };
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(true)],
            vec![],
            vec![carrying],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            pass,
        )
        .expect("backup should build");
        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile.restore_backup(bytes, pass.into()).unwrap();
        let key = relay_config_key(Some(&group));
        let restored = persistence::load_relay_config(&mobile.storage, &key)
            .unwrap()
            .expect("the relay config is restored");
        assert_eq!(
            restored.frost_relays,
            vec!["wss://relay.example.com/".to_string()]
        );
        assert!(
            restored.bunker_permissions.is_empty(),
            "restore wrote grants"
        );

        mobile
            .persist_bunker_permissions(&group, vec![a_grant(&client)], "scope", || true)
            .unwrap();
        let backup = mobile.create_backup(pass.into()).unwrap();
        let decrypted = decrypt_backup_data(&backup, pass).unwrap();
        assert_eq!(decrypted.relay_configs.len(), 1);
        assert!(
            decrypted.relay_configs[0].bunker_permissions.is_empty(),
            "the backup carries grants"
        );
    }

    // A restore erases the grants left stored for a group it restores, held
    // by no share here, and writes the rest of the relay config.
    #[test]
    fn a_restore_erases_grants_left_for_its_group() {
        let pass = "correct horse battery staple";
        let group = hex::encode([7u8; 32]);
        let client = "ab".repeat(32);
        let relays = keep_core::relay::RelayConfig {
            group_pubkey: [7u8; 32],
            frost_relays: vec!["wss://relay.example.com/".into()],
            profile_relays: vec![],
            bunker_relays: vec![],
            peer_policies: vec![],
            kfp_v1_peer_policies: vec![],
            bunker_permissions: vec![],
            auto_approve_kinds: vec![],
        };
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(true)],
            vec![],
            vec![relays],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            pass,
        )
        .expect("backup should build");
        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile
            .persist_bunker_permissions(&group, vec![a_grant(&client)], "scope", || true)
            .unwrap();
        mobile.restore_backup(bytes, pass.into()).unwrap();
        let restored =
            persistence::load_relay_config(&mobile.storage, &relay_config_key(Some(&group)))
                .unwrap()
                .unwrap();
        assert_eq!(
            restored.frost_relays,
            vec!["wss://relay.example.com/".to_string()]
        );
        assert!(restored.bunker_permissions.is_empty());
        assert_eq!(restored.bunker_permissions_scope, None);
    }

    // A relay config for a restored group that cannot be read fails the
    // restore before its share is written, leaving the record as it is, so
    // a retry once it reads lands the backup's peer policies, with the
    // grants left for the group erased.
    #[test]
    fn a_restore_fails_on_a_relay_config_it_cannot_read() {
        let pass = "correct horse battery staple";
        let group = hex::encode([7u8; 32]);
        let blocking = keep_core::relay::PeerPolicyEntry {
            share_index: 2,
            allow_send: false,
            allow_receive: false,
        };
        let relays = keep_core::relay::RelayConfig {
            group_pubkey: [7u8; 32],
            frost_relays: vec!["wss://relay.example.com/".into()],
            profile_relays: vec![],
            bunker_relays: vec![],
            peer_policies: vec![blocking],
            kfp_v1_peer_policies: vec![],
            bunker_permissions: vec![],
            auto_approve_kinds: vec![],
        };
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(true)],
            vec![],
            vec![relays],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            pass,
        )
        .expect("backup should build");
        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let key = relay_config_key(Some(&group));
        storage
            .data
            .lock()
            .unwrap()
            .insert(key.clone(), b"unreadable".to_vec());
        assert!(mobile.restore_backup(bytes.clone(), pass.into()).is_err());
        assert_eq!(
            storage.data.lock().unwrap().get(&key).map(Vec::as_slice),
            Some(&b"unreadable"[..])
        );
        assert!(!storage.data.lock().unwrap().contains_key(&group));

        storage.data.lock().unwrap().remove(&key);
        let client = "ab".repeat(32);
        mobile
            .persist_bunker_permissions(&group, vec![a_grant(&client)], "scope", || true)
            .unwrap();
        mobile.restore_backup(bytes, pass.into()).unwrap();
        let restored = persistence::load_relay_config(&mobile.storage, &key)
            .unwrap()
            .unwrap();
        assert_eq!(restored.peer_policies.len(), 1);
        assert!(!restored.peer_policies[0].allow_send);
        assert!(restored.bunker_permissions.is_empty());
        assert_eq!(restored.bunker_permissions_scope, None);
        assert!(storage.data.lock().unwrap().contains_key(&group));
    }

    #[test]
    fn a_backup_blocks_every_peer_of_an_unreadable_relay_config() {
        let pass = "correct horse battery staple";
        let group = hex::encode([7u8; 32]);
        let blocking = keep_core::relay::RelayConfig {
            group_pubkey: [7u8; 32],
            frost_relays: vec!["wss://relay.example.com/".into()],
            profile_relays: vec![],
            bunker_relays: vec![],
            peer_policies: vec![keep_core::relay::PeerPolicyEntry {
                share_index: 2,
                allow_send: false,
                allow_receive: false,
            }],
            kfp_v1_peer_policies: vec![],
            bunker_permissions: vec![],
            auto_approve_kinds: vec![],
        };
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(true)],
            vec![],
            vec![blocking],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            pass,
        )
        .expect("backup should build");
        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile.restore_backup(bytes, pass.into()).unwrap();
        let key = relay_config_key(Some(&group));

        let policies = |backup: &[u8]| -> Vec<(u16, bool, bool)> {
            let decrypted = decrypt_backup_data(backup, pass).unwrap();
            assert_eq!(decrypted.relay_configs.len(), 1);
            decrypted.relay_configs[0]
                .peer_policies
                .iter()
                .map(|p| (p.share_index, p.allow_send, p.allow_receive))
                .collect()
        };
        assert_eq!(
            policies(&mobile.create_backup(pass.into()).unwrap()),
            vec![(2, false, false)],
            "a readable record is backed up as stored"
        );
        assert!(mobile.backup_relay_config_gaps().unwrap().is_empty());

        storage
            .data
            .lock()
            .unwrap()
            .insert(key.clone(), b"not json".to_vec());
        // A registry that undercounts the group does not narrow the blocks:
        // the restored share's own metadata bounds its peers.
        for meta in storage.metas.lock().unwrap().iter_mut() {
            meta.total_shares = 2;
        }
        assert!(mobile
            .storage
            .list_all_shares()
            .iter()
            .all(|m| m.total_shares == 2));
        let backup = mobile.create_backup(pass.into()).unwrap();
        assert_eq!(
            policies(&backup),
            vec![(2, false, false), (3, false, false)],
            "every peer the lost record could have blocked is blocked"
        );
        let decrypted = decrypt_backup_data(&backup, pass).unwrap();
        let config = &decrypted.relay_configs[0];
        assert_eq!(config.group_pubkey, [7u8; 32]);
        assert_eq!(
            config.frost_relays,
            keep_core::relay::default_frost_relays()
        );
        assert!(config.bunker_permissions.is_empty());
        assert_eq!(
            storage.data.lock().unwrap().get(&key).map(Vec::as_slice),
            Some(&b"not json"[..]),
            "a backup does not rewrite the device's record"
        );
        assert!(mobile.get_relay_config(Some(group.clone())).is_err());
        assert_eq!(mobile.backup_relay_config_gaps().unwrap(), vec![group]);

        let restored = Arc::new(RecordingStorage::default());
        let fresh = KeepMobile::new(Arc::clone(&restored) as Arc<dyn SecureStorage>).unwrap();
        fresh.restore_backup(backup, pass.into()).unwrap();
        let peer_blocks: Vec<_> = persistence::load_relay_config(&fresh.storage, &key)
            .unwrap()
            .expect("the restore carries the blocks")
            .peer_policies
            .iter()
            .map(|p| (p.share_index, p.allow_send, p.allow_receive))
            .collect();
        assert_eq!(peer_blocks, vec![(2, false, false), (3, false, false)]);

        // Share metadata no group can have refuses the backup rather than
        // leaving the record out, and refuses the reset too.
        for meta in storage.metas.lock().unwrap().iter_mut() {
            meta.total_shares = 300;
        }
        assert!(matches!(
            mobile.reset_unreadable_relay_config(hex::encode([7u8; 32])),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert_eq!(
            storage.data.lock().unwrap().get(&key).map(Vec::as_slice),
            Some(&b"not json"[..])
        );
        let share_key = hex::encode([7u8; 32]);
        let mut stored: StoredShareData =
            serde_json::from_slice(&storage.load_share_by_key(share_key.clone()).unwrap()).unwrap();
        let mut share_meta: keep_core::frost::ShareMetadata =
            serde_json::from_str(&stored.metadata_json).unwrap();
        share_meta.total_shares = 300;
        stored.metadata_json = serde_json::to_string(&share_meta).unwrap();
        storage
            .data
            .lock()
            .unwrap()
            .insert(share_key, serde_json::to_vec(&stored).unwrap());
        assert!(matches!(
            mobile.create_backup(pass.into()),
            Err(KeepMobileError::BackupError { .. })
        ));
    }

    #[test]
    fn a_blocking_relay_config_needs_a_share_count_a_group_can_have() {
        let max = keep_frost_net::MAX_PARTICIPANTS as u16;
        let config = blocking_relay_config(&[(1, max)]).unwrap();
        assert_eq!(config.peer_policies.len(), usize::from(max) - 1);
        assert!(matches!(
            blocking_relay_config(&[(1, max + 1)]),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert!(matches!(
            blocking_relay_config(&[(1, u16::MAX)]),
            Err(KeepMobileError::InvalidInput { .. })
        ));
        assert!(matches!(
            blocking_relay_config(&[]),
            Err(KeepMobileError::InvalidInput { .. })
        ));
    }

    // A restore while the active-share pointer cannot be read leaves it as it
    // is: it may name another account, and repointing it would switch accounts
    // without the cleanup a switch needs.
    #[test]
    fn a_restore_leaves_an_unreadable_active_share_alone() {
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![backup_share(true)],
            vec![],
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            "correct horse battery staple",
        )
        .expect("backup should build");
        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let other = hex::encode([9u8; 32]);
        *storage.active.lock().unwrap() = Some(other.clone());
        storage
            .pointer_unreadable
            .store(true, std::sync::atomic::Ordering::SeqCst);
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");
        assert_eq!(*storage.active.lock().unwrap(), Some(other));
    }

    // Whether the share being deleted is the active one decides whether the
    // pointer goes with it, so a pointer that cannot be read refuses the delete.
    #[test]
    fn a_delete_with_an_unreadable_active_share_is_refused() {
        let (storage, _) = restore_one(true);
        let key = hex::encode([7u8; 32]);
        assert_eq!(*storage.active.lock().unwrap(), Some(key.clone()));
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        storage
            .pointer_unreadable
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(mobile.delete_share_by_key(key.clone()).is_err());
        assert!(
            storage.load_share_by_key(key.clone()).is_ok(),
            "nothing deleted"
        );
        assert_eq!(*storage.active.lock().unwrap(), Some(key));
    }

    // A device with one share runs on it with no pointer stored. A restore that
    // brings another share must not point at it: that switches accounts without
    // the cleanup a switch needs.
    #[test]
    fn a_restore_onto_a_device_using_one_share_points_at_nothing_new() {
        let (storage, _) = restore_one(true);
        *storage.active.lock().unwrap() = None;
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let mut other = backup_share(true);
        other.group_pubkey = hex::encode([8u8; 32]);
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![other],
            vec![],
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            "correct horse battery staple",
        )
        .expect("backup should build");
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");
        assert_eq!(*storage.active.lock().unwrap(), None);
    }

    fn settings_backup(
        shares: Vec<keep_core::backup::BackupShare>,
        groups: &[[u8; 32]],
        kill_switch: bool,
        proxy_port: u16,
    ) -> Vec<u8> {
        let relays = groups
            .iter()
            .map(|g| {
                let mut rc = keep_core::relay::RelayConfig::new(*g);
                rc.frost_relays = vec!["wss://from-backup.example".into()];
                rc
            })
            .collect();
        let descriptors = groups
            .iter()
            .map(|g| keep_core::wallet::WalletDescriptor {
                group_pubkey: *g,
                external_descriptor: "wpkh(xpub.../0/*)".into(),
                internal_descriptor: "wpkh(xpub.../1/*)".into(),
                network: "bitcoin".into(),
                created_at: 1_700_000_000,
                device_registrations: vec![],
                policy_hash: [9u8; 32],
                version: 1,
                previous_descriptor_hash: None,
                policy: None,
            })
            .collect();
        let health = groups
            .iter()
            .map(|g| keep_core::wallet::KeyHealthStatus {
                group_pubkey: *g,
                share_index: 1,
                last_check_timestamp: 1_700_000_000,
                responsive: true,
                created_at: Some(1_700_000_000),
            })
            .collect();
        keep_core::backup::create_backup_from_data(
            vec![],
            shares,
            descriptors,
            relays,
            health,
            keep_core::backup::BackupConfig {
                kill_switch,
                proxy: Some(keep_core::storage::ProxyConfig {
                    enabled: true,
                    port: proxy_port,
                }),
            },
            vec![],
            "correct horse battery staple",
        )
        .expect("backup should build")
    }

    // A restore refuses a group already held, and the settings it carries for
    // such a group are not written either: a backup with no share for a held
    // account must not rewrite its relays, peer policies, bunker permissions,
    // descriptor or health, nor the proxy and kill switch the device runs under.
    #[test]
    fn a_restore_writes_settings_only_for_what_it_restores() {
        let (storage, _) = restore_one(true);
        let held = hex::encode([7u8; 32]);
        let dyn_storage = Arc::clone(&storage) as Arc<dyn SecureStorage>;
        let mobile = KeepMobile::new(Arc::clone(&dyn_storage)).unwrap();
        persistence::persist_kill_switch(&dyn_storage, KILL_SWITCH_STORAGE_KEY, true).unwrap();
        let leftover = WalletDescriptorInfo {
            group_pubkey: hex::encode([6u8; 32]),
            external_descriptor: "wpkh(xpub-kept/0/*)".into(),
            internal_descriptor: "wpkh(xpub-kept/1/*)".into(),
            network: "bitcoin".into(),
            created_at: 1_600_000_000,
            device_registrations: vec![],
            policy_hash_hex: None,
            version: 1,
            previous_descriptor_hash_hex: None,
            policy_json: None,
        };
        persistence::persist_descriptor(&dyn_storage, &leftover).unwrap();
        let unreadable = format!("{DESCRIPTOR_KEY_PREFIX}{}", hex::encode([4u8; 32]));
        storage
            .data
            .lock()
            .unwrap()
            .insert(unreadable, b"not json".to_vec());
        let held_relays = relay_config_key(Some(&held));
        let before: Vec<(String, Vec<u8>)> = {
            let data = storage.data.lock().unwrap();
            let mut v: Vec<_> = data.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            v.sort();
            v
        };

        let mut new_share = backup_share(true);
        new_share.group_pubkey = hex::encode([8u8; 32]);
        let bytes = settings_backup(
            vec![new_share],
            &[[7u8; 32], [8u8; 32], [9u8; 32], [6u8; 32], [4u8; 32]],
            false,
            9050,
        );
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");

        let new_group = hex::encode([8u8; 32]);
        let new_relays =
            persistence::load_relay_config(&dyn_storage, &relay_config_key(Some(&new_group)))
                .unwrap()
                .expect("the restored group's relays are written");
        assert_eq!(new_relays.frost_relays, vec!["wss://from-backup.example"]);
        assert!(persistence::load_descriptor(&dyn_storage, &new_group).is_ok());
        let health = persistence::load_health_statuses(&dyn_storage);
        assert_eq!(
            health
                .iter()
                .map(|h| h.group_pubkey.clone())
                .collect::<Vec<_>>(),
            vec![new_group.clone()]
        );

        assert!(persistence::load_relay_config(&dyn_storage, &held_relays)
            .unwrap()
            .is_none());
        assert!(persistence::load_descriptor(&dyn_storage, &held).is_err());
        assert!(
            persistence::load_descriptor(&dyn_storage, &hex::encode([9u8; 32])).is_ok(),
            "a descriptor for a group neither held nor stored here is kept"
        );
        assert_eq!(
            persistence::load_descriptor(&dyn_storage, &hex::encode([6u8; 32]))
                .unwrap()
                .external_descriptor,
            "wpkh(xpub-kept/0/*)",
            "a descriptor already stored here is not written over"
        );
        for other in [[9u8; 32], [6u8; 32]] {
            assert!(persistence::load_relay_config(
                &dyn_storage,
                &relay_config_key(Some(&hex::encode(other)))
            )
            .unwrap()
            .is_none());
        }
        assert!(persistence::load_kill_switch(&dyn_storage, KILL_SWITCH_STORAGE_KEY).unwrap());
        assert!(
            persistence::load_proxy_config(&dyn_storage, PROXY_CONFIG_STORAGE_KEY)
                .unwrap()
                .is_none()
        );

        let listed = mobile.wallet_descriptor_list();
        assert!(listed
            .iter()
            .any(|d| d.group_pubkey == hex::encode([6u8; 32])));
        let data = storage.data.lock().unwrap();
        for (key, value) in before.iter().filter(|(k, _)| k != DESCRIPTOR_INDEX_KEY) {
            assert_eq!(data.get(key), Some(value), "{key} is left as it was");
        }
    }

    // A legacy single share the registry does not list is held all the same: a
    // backup writes no descriptor for its group, and keeps the device's proxy
    // and kill switch.
    #[test]
    fn a_restore_treats_an_unlisted_legacy_share_as_held() {
        let storage = Arc::new(RecordingStorage::default());
        let legacy = [5u8; 32];
        *storage.legacy.lock().unwrap() = Some(ShareMetadataInfo {
            name: "legacy".into(),
            identifier: 1,
            threshold: 2,
            total_shares: 3,
            group_pubkey: legacy.to_vec(),
            did_backup: true,
        });
        let dyn_storage = Arc::clone(&storage) as Arc<dyn SecureStorage>;
        let mobile = KeepMobile::new(Arc::clone(&dyn_storage)).unwrap();
        let mut new_share = backup_share(true);
        new_share.group_pubkey = hex::encode([8u8; 32]);
        let bytes = settings_backup(vec![new_share], &[legacy, [8u8; 32]], true, 9050);
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");
        assert!(matches!(
            persistence::load_descriptor(&dyn_storage, &hex::encode(legacy)),
            Err(KeepMobileError::StorageNotFound)
        ));
        assert!(persistence::load_descriptor(&dyn_storage, &hex::encode([8u8; 32])).is_ok());
        assert!(!persistence::load_kill_switch(&dyn_storage, KILL_SWITCH_STORAGE_KEY).unwrap());
        assert!(
            persistence::load_proxy_config(&dyn_storage, PROXY_CONFIG_STORAGE_KEY)
                .unwrap()
                .is_none()
        );
    }

    // A device that held no share takes the backup's proxy and kill switch.
    #[test]
    fn a_restore_onto_an_empty_device_takes_the_backup_proxy_and_kill_switch() {
        let storage = Arc::new(RecordingStorage::default());
        let dyn_storage = Arc::clone(&storage) as Arc<dyn SecureStorage>;
        let mobile = KeepMobile::new(Arc::clone(&dyn_storage)).unwrap();
        let bytes = settings_backup(vec![backup_share(true)], &[[7u8; 32]], true, 9050);
        let generation = *mobile.live_generation.borrow();
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");
        assert_ne!(
            *mobile.live_generation.borrow(),
            generation,
            "the restored proxy setting stops any live node, bunker or approver"
        );
        assert!(persistence::load_kill_switch(&dyn_storage, KILL_SWITCH_STORAGE_KEY).unwrap());
        assert!(mobile
            .kill_switch
            .load(std::sync::atomic::Ordering::Acquire));
        let proxy = persistence::load_proxy_config(&dyn_storage, PROXY_CONFIG_STORAGE_KEY)
            .unwrap()
            .expect("proxy restored");
        assert!(proxy.enabled);
        assert_eq!(proxy.port, 9050);
        assert!(persistence::load_relay_config(
            &dyn_storage,
            &relay_config_key(Some(&hex::encode([7u8; 32])))
        )
        .unwrap()
        .is_some());
    }

    // A device engaged with no share takes a released switch from the backup,
    // and the bunker's flag follows it.
    #[test]
    fn a_restore_onto_an_empty_device_releases_the_bunker_flag() {
        let storage = Arc::new(RecordingStorage::default());
        let dyn_storage = Arc::clone(&storage) as Arc<dyn SecureStorage>;
        persistence::persist_kill_switch(&dyn_storage, KILL_SWITCH_STORAGE_KEY, true).unwrap();
        let mobile = KeepMobile::new(Arc::clone(&dyn_storage)).unwrap();
        assert!(mobile
            .kill_switch
            .load(std::sync::atomic::Ordering::Acquire));
        let bytes = settings_backup(vec![backup_share(true)], &[[7u8; 32]], false, 9050);
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");
        assert!(!persistence::load_kill_switch(&dyn_storage, KILL_SWITCH_STORAGE_KEY).unwrap());
        assert!(!mobile
            .kill_switch
            .load(std::sync::atomic::Ordering::Acquire));
    }

    // A pointer that cannot be read does not leave the node to be built on the
    // one share that happens to list, which may be another account's.
    #[test]
    fn an_unreadable_active_share_builds_nothing_on_the_share_listed() {
        let (storage, _) = restore_one(true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        // The fixture's key package is a placeholder, so an export that reaches
        // the share fails on it: that failure shows the share was loaded.
        let reached = mobile
            .export_share("a long export passphrase".into())
            .unwrap_err();
        assert!(
            matches!(reached, KeepMobileError::InvalidShare { .. }),
            "{reached}"
        );
        storage
            .pointer_unreadable
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let err = mobile
            .export_share("a long export passphrase".into())
            .unwrap_err();
        assert!(
            matches!(&err, KeepMobileError::StorageError { msg } if msg.contains("could not be read")),
            "{err:?}"
        );
    }

    fn restore_one(did_backup: bool) -> (Arc<RecordingStorage>, String) {
        restore_share(backup_share(did_backup))
    }

    fn restore_share(share: keep_core::backup::BackupShare) -> (Arc<RecordingStorage>, String) {
        let bytes = keep_core::backup::create_backup_from_data(
            vec![],
            vec![share],
            vec![],
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            "correct horse battery staple",
        )
        .expect("backup should build");

        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");

        let key = hex::encode([7u8; 32]);
        let raw = storage.load_share_by_key(key).expect("share stored");
        let stored: StoredShareData = serde_json::from_slice(&raw).expect("record parses");
        (Arc::clone(&storage), stored.metadata_json)
    }

    #[test]
    fn a_backup_with_one_group_on_two_chaincodes_is_not_built() {
        let mut first = backup_share(false);
        first.wallet_chaincode = Some(hex::encode([0x42u8; 32]));
        let mut second = backup_share(false);
        second.identifier = 2;
        second.wallet_chaincode = Some(hex::encode([0xA5u8; 32]));
        let Err(e) = keep_core::backup::create_backup_from_data(
            vec![],
            vec![first, second],
            vec![],
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            "correct horse battery staple",
        ) else {
            panic!("a backup of a group on two chaincodes must not be built")
        };
        assert!(e.to_string().contains("different wallet chaincodes"), "{e}");
    }

    #[test]
    fn a_restored_share_keeps_its_wallet_chaincode_through_backup() {
        let mut share = backup_share(false);
        share.wallet_chaincode = Some(hex::encode([0x42u8; 32]));
        let (storage, metadata_json) = restore_share(share);
        let recorded: keep_core::frost::ShareMetadata =
            serde_json::from_str(&metadata_json).expect("record parses");
        assert_eq!(recorded.wallet_chaincode, Some([0x42u8; 32]));

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let bytes = mobile
            .create_backup("correct horse battery staple".into())
            .expect("backup should build");
        let backup =
            keep_core::backup::decrypt_backup(&bytes, "correct horse battery staple").unwrap();
        assert_eq!(
            backup.shares[0].wallet_chaincode.as_deref(),
            Some(hex::encode([0x42u8; 32]).as_str())
        );
    }

    #[test]
    fn share_metadata_json_without_a_wallet_chaincode_loads_as_legacy() {
        let (_, metadata_json) = restore_one(false);
        let mut old: serde_json::Value = serde_json::from_str(&metadata_json).unwrap();
        old.as_object_mut().unwrap().remove("wallet_chaincode");
        let loaded: keep_core::frost::ShareMetadata = serde_json::from_value(old).unwrap();
        assert_eq!(loaded.wallet_chaincode, None);

        let mut with_chaincode = loaded.clone();
        with_chaincode.wallet_chaincode = Some([0x42u8; 32]);
        let json = serde_json::to_string(&with_chaincode).unwrap();
        let loaded: keep_core::frost::ShareMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.wallet_chaincode, Some([0x42u8; 32]));
    }

    // A backup written before names were checked restores with its hidden
    // characters dropped rather than being refused, so the share is not lost.
    #[test]
    fn a_restored_name_loses_its_hidden_characters() {
        for (name, expected) in [
            ("\u{202E}Va\u{200B}ult\u{3000} ", "Vault"),
            ("\u{200B}\u{2066}", "Restored 07070707"),
        ] {
            let mut share = backup_share(false);
            share.name = name.into();
            let (storage, metadata_json) = restore_share(share);
            let recorded: keep_core::frost::ShareMetadata =
                serde_json::from_str(&metadata_json).expect("record parses");
            assert_eq!(recorded.name, expected);
            assert_eq!(restored_share_meta(&storage).name, expected);
        }
    }

    // A name saved before names were checked shows without its hidden
    // characters.
    #[test]
    fn a_stored_name_shows_without_its_hidden_characters() {
        let (storage, _) = restore_share(backup_share(false));
        let key = hex::encode([7u8; 32]);
        {
            let mut data = storage.data.lock().unwrap();
            let mut stored: StoredShareData =
                serde_json::from_slice(&data[&key]).expect("record parses");
            let mut meta: keep_core::frost::ShareMetadata =
                serde_json::from_str(&stored.metadata_json).expect("metadata parses");
            meta.name = "\u{202E}tluaV".into();
            stored.metadata_json = serde_json::to_string(&meta).unwrap();
            data.insert(key.clone(), serde_json::to_vec(&stored).unwrap());
        }
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let shown = mobile.list_shares();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].name, "tluaV");
    }

    fn restore_key_named(name: &str) -> Vec<ShareMetadataInfo> {
        let bytes = keep_core::backup::create_backup_from_data(
            vec![keep_core::backup::BackupKey {
                pubkey: String::new(),
                key_type: "Nostr".into(),
                name: name.into(),
                created_at: 1_700_000_000,
                last_used: None,
                sign_count: 0,
                secret: hex::encode([3u8; 32]),
            }],
            vec![],
            vec![],
            vec![],
            vec![],
            keep_core::backup::BackupConfig {
                kill_switch: false,
                proxy: None,
            },
            vec![],
            "correct horse battery staple",
        )
        .expect("backup should build");

        let storage = Arc::new(RecordingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile
            .restore_backup(bytes, "correct horse battery staple".into())
            .expect("restore should succeed");
        let metas = storage.metas.lock().unwrap().clone();
        metas
    }

    #[test]
    fn a_restored_key_name_loses_its_hidden_characters() {
        let metas = restore_key_named("\u{2066}Key\u{200B}");
        assert!(metas.iter().any(|m| m.name == "Key"));

        let metas = restore_key_named("\u{200B}");
        let key = metas
            .iter()
            .find(|m| m.name.starts_with("Restored"))
            .expect("the key should restore under a fallback name");
        assert_eq!(
            key.name,
            format!("Restored {}", hex::encode(&key.group_pubkey[..4]))
        );
    }

    /// Selects by group key rather than name: non-share records such as the
    /// policy and any descriptors are persisted through the same storage method,
    /// so the recorded metadata is not a single entry, and a name is
    /// user-controlled data that a future record could collide with.
    fn restored_share_meta(storage: &RecordingStorage) -> ShareMetadataInfo {
        storage
            .metas
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.group_pubkey == [7u8; 32])
            .cloned()
            .expect("the restored share's metadata should reach storage")
    }

    #[test]
    fn a_share_that_was_not_backed_up_does_not_come_back_marked_backed_up() {
        let (storage, metadata_json) = restore_one(false);

        let recorded: keep_core::frost::ShareMetadata =
            serde_json::from_str(&metadata_json).expect("record parses");
        assert!(
            !recorded.did_backup,
            "record should keep the recorded flag, got: {metadata_json}"
        );
        assert!(
            !restored_share_meta(&storage).did_backup,
            "the metadata handed to storage must agree with the record"
        );
    }

    #[test]
    fn a_share_that_was_backed_up_stays_marked_backed_up() {
        let (storage, metadata_json) = restore_one(true);

        let recorded: keep_core::frost::ShareMetadata =
            serde_json::from_str(&metadata_json).expect("record parses");
        assert!(
            recorded.did_backup,
            "a true flag must survive too, or the fix would just invert the bug: {metadata_json}"
        );
        assert!(restored_share_meta(&storage).did_backup);
    }
}

#[cfg(test)]
mod sign_request_mapping_tests {
    use super::*;

    fn session_with_payload(
        message_type: &str,
        requester: u16,
        structured_payload: Option<Vec<u8>>,
    ) -> keep_frost_net::SessionInfo {
        keep_frost_net::SessionInfo {
            structured_payload,
            ..session(message_type, requester)
        }
    }

    fn session(message_type: &str, requester: u16) -> keep_frost_net::SessionInfo {
        keep_frost_net::SessionInfo {
            session_id: [9u8; 32],
            message: vec![0xab; 32],
            threshold: 2,
            participants: vec![1, 2, 3],
            requester,
            message_type: message_type.into(),
            structured_payload: None,
            derivation_path: vec![],
            taproot_tweak: None,
            wallet_chain: None,
        }
    }

    #[test]
    fn the_label_reaches_the_approval_request() {
        // Without this the Android summary falls back to an empty string and the
        // user approves 32 bytes with nothing saying which domain they belong to.
        let req = sign_request_from_session(&session("nostr-event", 3), None);
        assert_eq!(req.message_type, "nostr-event");
    }

    #[test]
    fn a_newline_cannot_add_lines_to_the_prompt() {
        // The notification renders the summary as multi-line text, so an
        // embedded newline would let the requester append their own lines
        // beneath the real one.
        let req = sign_request_from_session(&session("nostr-event\nApproved by Keep", 1), None);
        assert!(
            !req.message_type.contains('\n'),
            "got: {:?}",
            req.message_type
        );
    }

    #[test]
    fn a_bidi_override_cannot_rewrite_the_text_around_it() {
        let req = sign_request_from_session(&session("nostr\u{202E}drowssap", 1), None);
        assert!(
            !req.message_type.contains('\u{202E}'),
            "got: {:?}",
            req.message_type
        );
    }

    #[test]
    fn an_overlong_label_cannot_crowd_out_the_rest_of_the_prompt() {
        let req = sign_request_from_session(&session(&"A".repeat(64), 1), None);
        assert!(
            req.message_type.chars().count() <= MESSAGE_TYPE_DISPLAY_MAX + 3,
            "got {} chars",
            req.message_type.chars().count()
        );
    }

    #[test]
    fn an_ordinary_label_survives_sanitizing_intact() {
        // The stripping must not eat the normal case it exists to display.
        let req = sign_request_from_session(&session("bitcoin-sighash", 1), None);
        assert_eq!(req.message_type, "bitcoin-sighash");
    }

    #[test]
    fn a_request_without_a_structured_body_is_not_verified() {
        // Nothing checked the label, so surfaces must not present it as settled.
        let req = sign_request_from_session(&session("nostr-event", 1), None);
        assert!(!req.type_verified);
    }

    #[test]
    fn a_request_with_a_structured_body_is_verified() {
        // Reaching this point with a body attached means the responder already
        // recomputed the digest from it and matched the signed bytes; a mismatch
        // or an unknown label is refused before the hook runs.
        let req = sign_request_from_session(
            &session_with_payload("bitcoin-sighash", 1, Some(b"{}".to_vec())),
            None,
        );
        assert!(req.type_verified);
    }

    #[test]
    fn the_untouched_fields_are_untouched() {
        // Pins the half of the extraction that was meant to be behaviour-preserving.
        let s = session("nostr-event", 2);
        let req = sign_request_from_session(&s, None);
        assert_eq!(req.id, hex::encode(s.session_id));
        assert_eq!(req.session_id, s.session_id.to_vec());
        assert!(req.metadata.is_none());
    }

    #[test]
    fn the_requesting_peer_reaches_the_approval_request() {
        let req = sign_request_from_session(&session("nostr-event", 4), None);
        assert_eq!(req.from_peer, 4, "the approver needs to know who asked");
    }

    pub(super) fn spend_payload(
        outputs: &[(u64, bitcoin::ScriptBuf)],
        inputs: &[u64],
        flag: u32,
    ) -> Vec<u8> {
        use bitcoin::hashes::Hash;
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .enumerate()
                .map(|(i, _)| bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint::new(
                        bitcoin::Txid::from_byte_array([i as u8 + 1; 32]),
                        0,
                    ),
                    ..Default::default()
                })
                .collect(),
            output: outputs
                .iter()
                .map(|(sats, script)| bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(*sats),
                    script_pubkey: script.clone(),
                })
                .collect(),
        };
        let prevouts = inputs
            .iter()
            .map(|sats| {
                bitcoin::consensus::serialize(&bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(*sats),
                    script_pubkey: p2wsh(9),
                })
            })
            .collect();
        serde_json::to_vec(&keep_frost_net::BitcoinSighashPayload {
            psbt: bitcoin::Psbt::from_unsigned_tx(tx).unwrap().serialize(),
            input_index: 0,
            sighash_type: flag,
            prevouts,
        })
        .unwrap()
    }

    pub(super) fn p2wsh(byte: u8) -> bitcoin::ScriptBuf {
        use bitcoin::hashes::Hash;
        bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([byte; 32]))
    }

    fn spend_request(payload: Vec<u8>, network: Option<bitcoin::Network>) -> SignRequest {
        sign_request_from_session(
            &session_with_payload("bitcoin-sighash", 1, Some(payload)),
            network,
        )
    }

    // Every output and the fee reach the prompt, so a person approving a spend
    // an agent started sees where the money goes. No output is singled out.
    #[test]
    fn a_spend_shows_every_output_and_its_fee() {
        let pay = p2wsh(2);
        let back = p2wsh(3);
        let req = spend_request(
            spend_payload(
                &[(70_000, pay.clone()), (29_000, back.clone())],
                &[60_000, 40_000],
                0,
            ),
            Some(bitcoin::Network::Bitcoin),
        );
        let meta = req.metadata.expect("a verified spend is described");
        assert_eq!(
            meta.amount_sats, None,
            "no single amount speaks for the spend"
        );
        assert_eq!(meta.destination, None);
        let spend = meta.spend.expect("the spend is summarized");
        assert_eq!(spend.consumed_sats, 100_000);
        assert_eq!(spend.fee_sats, 1_000);
        let shown: Vec<_> = spend
            .outputs
            .iter()
            .map(|o| (o.amount_sats, o.script_hex.clone(), o.address.clone()))
            .collect();
        assert_eq!(
            shown,
            vec![
                (
                    70_000,
                    hex::encode(pay.as_bytes()),
                    Some(
                        bitcoin::Address::from_script(&pay, bitcoin::Network::Bitcoin)
                            .unwrap()
                            .to_string()
                    )
                ),
                (
                    29_000,
                    hex::encode(back.as_bytes()),
                    Some(
                        bitcoin::Address::from_script(&back, bitcoin::Network::Bitcoin)
                            .unwrap()
                            .to_string()
                    )
                ),
            ]
        );
        assert!(shown[0].2.as_deref().unwrap().starts_with("bc1q"));
    }

    // A spend with one output still leaves the single-amount fields empty: a
    // prompt showing only "1000 sats to X" would hide a fee taking the rest of a
    // large input. The fee travels with the output.
    #[test]
    fn a_single_output_spend_keeps_its_fee_beside_it() {
        let pay = p2wsh(2);
        let req = spend_request(
            spend_payload(&[(1_000, pay.clone())], &[500_000_000], 1),
            None,
        );
        let meta = req.metadata.unwrap();
        assert_eq!(meta.amount_sats, None);
        assert_eq!(meta.destination, None);
        let spend = meta.spend.unwrap();
        assert_eq!(spend.fee_sats, 499_999_000);
        assert_eq!(spend.consumed_sats, 500_000_000);
        assert_eq!(spend.outputs.len(), 1);
        assert_eq!(spend.outputs[0].amount_sats, 1_000);
        assert_eq!(spend.outputs[0].script_hex, hex::encode(pay.as_bytes()));
        assert_eq!(spend.outputs[0].address, None, "no network, no address");

        let req = spend_request(
            spend_payload(&[(99_000, pay)], &[100_000], 1),
            Some(bitcoin::Network::Testnet),
        );
        let address = req.metadata.unwrap().spend.unwrap().outputs[0]
            .address
            .clone()
            .unwrap();
        assert!(address.starts_with("tb1q"), "{address}");
    }

    // A flag that leaves outputs or input amounts open shows no amounts, since
    // the transaction that lands may pay something else.
    #[test]
    fn a_spend_the_signature_does_not_fix_shows_no_amounts() {
        for flag in [0x02, 0x03, 0x81, 0x82, 0x83] {
            let req = spend_request(spend_payload(&[(1_000, p2wsh(2))], &[2_000], flag), None);
            assert!(req.metadata.is_none(), "flag {flag:#x}");
            assert!(req.type_verified);
        }
    }

    // Outputs paying more than the inputs supply is no spend at all, and the
    // prompt says nothing rather than show a negative or wrapped fee.
    #[test]
    fn an_impossible_spend_shows_no_amounts() {
        let req = spend_request(spend_payload(&[(5_000, p2wsh(2))], &[1_000], 0), None);
        assert!(req.metadata.is_none());
    }

    // A Nostr event's kind and content reach the prompt, sanitized like every
    // other requester-supplied field.
    #[test]
    fn a_nostr_event_shows_its_kind_and_content() {
        let event = keep_frost_net::NostrEventPayload {
            pubkey: [1u8; 32],
            created_at: 1_700_000_000,
            kind: 1,
            tags: vec![],
            content: format!("gm\nApproved by Keep \u{202E}{}", "x".repeat(400)),
        };
        let req = sign_request_from_session(
            &session_with_payload("nostr-event", 1, Some(serde_json::to_vec(&event).unwrap())),
            None,
        );
        let meta = req.metadata.unwrap();
        assert_eq!(meta.event_kind, Some(1));
        let preview = meta.content_preview.unwrap();
        assert!(preview.starts_with("gm"));
        assert!(!preview.contains('\n') && !preview.contains('\u{202E}'));
        assert!(preview.chars().count() <= CONTENT_PREVIEW_DISPLAY_MAX + 3);
        assert!(meta.spend.is_none() && meta.amount_sats.is_none());
    }

    // Only a Nostr event the core rebuilt from its body keeps the usual
    // approval. A peer omits the body at will, so a bare claim, bare bytes or a
    // spend asks for a fresh strong authentication.
    #[test]
    fn only_a_described_nostr_event_skips_fresh_auth() {
        let event = keep_frost_net::NostrEventPayload {
            pubkey: [1u8; 32],
            created_at: 1_700_000_000,
            kind: 1,
            tags: vec![],
            content: "gm".into(),
        };
        let described = |kind: u16| {
            use sha2::Digest;
            let event = keep_frost_net::NostrEventPayload {
                kind,
                ..event.clone()
            };
            let id = sha2::Sha256::digest(
                serde_json::json!([
                    0,
                    hex::encode(event.pubkey),
                    event.created_at,
                    event.kind,
                    event.tags,
                    event.content
                ])
                .to_string(),
            )
            .to_vec();
            let body = serde_json::to_vec(&event).unwrap();
            keep_frost_net::verify_structured_payload("nostr-event", &id, &body)
                .expect("the responder admits this body");
            assert!(
                keep_frost_net::verify_structured_payload("nostr-event", &[0xab; 32], &body)
                    .is_err(),
                "the responder refuses it under another digest"
            );
            sign_request_from_session(
                &keep_frost_net::SessionInfo {
                    message: id,
                    ..session_with_payload("nostr-event", 1, Some(body))
                },
                None,
            )
        };
        assert!(!described(1).needs_fresh_auth);
        for kind in [
            0, 3, 4, 5, 62, 10002, 22242, 27235, 30023, 7374, 7375, 7376, 9321, 10019, 17375,
            23194, 24133, 24242,
        ] {
            assert!(described(kind).needs_fresh_auth, "kind {kind}");
        }

        for req in [
            sign_request_from_session(&session("nostr-event", 1), None),
            sign_request_from_session(&session("bitcoin-sighash", 1), None),
            sign_request_from_session(&session("raw", 1), None),
            spend_request(spend_payload(&[(5_000, p2wsh(2))], &[6_000], 0), None),
            spend_request(spend_payload(&[(5_000, p2wsh(2))], &[1_000], 0), None),
        ] {
            assert!(req.needs_fresh_auth, "{:?}", req.message_type);
        }
    }

    // A body under a label it does not belong to is refused before this runs,
    // and here it describes nothing.
    #[test]
    fn a_body_under_another_label_describes_nothing() {
        let req = sign_request_from_session(
            &session_with_payload(
                "nostr-event",
                1,
                Some(spend_payload(&[(1_000, p2wsh(2))], &[2_000], 0)),
            ),
            None,
        );
        assert!(req.metadata.is_none());
    }

    // The network comes from the account's wallet descriptor, and without one
    // no address is guessed.
    #[test]
    fn the_network_is_the_descriptors() {
        let storage: Arc<dyn SecureStorage> =
            Arc::new(super::import_teardown_tests::MemStorage::default());
        let group = [7u8; 32];
        assert_eq!(descriptor_network(&storage, &group), None);
        persistence::persist_descriptor(
            &storage,
            &WalletDescriptorInfo {
                group_pubkey: hex::encode(group),
                external_descriptor: "tr(xpub.../0/*)".into(),
                internal_descriptor: "tr(xpub.../1/*)".into(),
                network: "testnet".into(),
                created_at: 1_700_000_000,
                device_registrations: vec![],
                policy_hash_hex: None,
                version: 1,
                previous_descriptor_hash_hex: None,
                policy_json: None,
            },
        )
        .unwrap();
        assert_eq!(
            descriptor_network(&storage, &group),
            Some(bitcoin::Network::Testnet)
        );
        assert_eq!(descriptor_network(&storage, &[8u8; 32]), None);
    }

    #[test]
    fn the_preview_is_bounded_and_hex() {
        let req = sign_request_from_session(&session("nostr-event", 1), None);
        // Eight bytes rendered as hex, not the whole digest.
        assert_eq!(req.message_preview.len(), 16);
        assert!(req.message_preview.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

#[cfg(test)]
mod cosign_prompt_e2e_tests {
    //! A co-signer running the phone's own hooks, asked over the network by a
    //! requester holding the other share. The prompt is built the way the
    //! event loop builds it, from the session the hooks hand over.
    use super::*;
    use keep_core::frost::{ThresholdConfig, TrustedDealer};
    use keep_frost_net::test_support::{key_spend_payload_paying, MemoryBus};
    use keep_frost_net::{CosignTransport, KfpNode, KfpNodeEvent};
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;
    use tokio::time::timeout;

    struct Pair {
        group_pubkey: [u8; 32],
        requester: Arc<KfpNode>,
        prompts: mpsc::Receiver<SignRequest>,
        pre_approved: PreApprovedHashes,
        _shutdown: Vec<Option<mpsc::Sender<()>>>,
    }

    /// A 2-of-2 group: share 1 is the phone, answering every prompt with
    /// `answer`; share 2 requests.
    async fn pair(answer: bool) -> Pair {
        let dealer = TrustedDealer::new(ThresholdConfig::new(2, 2).unwrap());
        let (shares, _) = dealer.generate("cosign-prompt-e2e").unwrap();
        let group_pubkey = *shares[0].group_pubkey();
        let bus = MemoryBus::new();
        let mut nodes: Vec<KfpNode> = shares
            .into_iter()
            .map(|share| {
                KfpNode::with_transport(
                    share,
                    bus.transport() as Arc<dyn CosignTransport>,
                    None,
                    None,
                )
                .unwrap()
            })
            .collect();
        let storage: Arc<dyn SecureStorage> =
            Arc::new(super::baseline_presign_policy_tests::KillSwitchOffStorage::with_switch_off());
        persistence::persist_descriptor(
            &storage,
            &WalletDescriptorInfo {
                group_pubkey: hex::encode(group_pubkey),
                external_descriptor: "tr(xpub.../0/*)".into(),
                internal_descriptor: "tr(xpub.../1/*)".into(),
                network: "testnet".into(),
                created_at: 1_700_000_000,
                device_registrations: vec![],
                policy_hash_hex: None,
                version: 1,
                previous_descriptor_hash_hex: None,
                policy_json: None,
            },
        )
        .unwrap();
        let (request_tx, mut request_rx) = mpsc::channel(4);
        let pre_approved: PreApprovedHashes = Arc::new(StdMutex::new(HashMap::new()));
        nodes[0].set_hooks(Arc::new(MobileSigningHooks {
            request_tx,
            pre_approved_hashes: Arc::clone(&pre_approved),
            own_identifier: nodes[0].share_package().metadata.identifier,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::clone(&storage),
            kill_switch_unsaved: Default::default(),
        }));
        // What the event loop does with each request the hooks hand over:
        // build its prompt, then wait on the user.
        let (prompt_tx, prompts) = mpsc::channel(4);
        tokio::spawn(async move {
            while let Some((session, response_tx)) = request_rx.recv().await {
                let _ = prompt_tx
                    .send(prompt_for(&storage, &group_pubkey, &session))
                    .await;
                let _ = response_tx.send(answer).await;
            }
        });
        let mut seen: Vec<_> = nodes.iter().map(|n| n.subscribe()).collect();
        let shutdown = nodes.iter_mut().map(|n| n.take_shutdown_handle()).collect();
        let nodes: Vec<Arc<KfpNode>> = nodes.into_iter().map(Arc::new).collect();
        for node in &nodes {
            let node = Arc::clone(node);
            tokio::spawn(async move {
                let _ = node.run().await;
            });
        }
        // Both ways: a phone that has not admitted the requester drops its
        // request unanswered, which would read as a refusal.
        for rx in &mut seen {
            timeout(Duration::from_secs(30), async {
                while !matches!(rx.recv().await, Ok(KfpNodeEvent::PeerDiscovered { .. })) {}
            })
            .await
            .expect("the phone and the requester must discover each other");
        }
        Pair {
            group_pubkey,
            requester: Arc::clone(&nodes[1]),
            prompts,
            pre_approved,
            _shutdown: shutdown,
        }
    }

    /// 99 000 sats to a P2WPKH output, whose address depends on the network.
    fn pays() -> bitcoin::TxOut {
        use bitcoin::hashes::Hash;
        bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(99_000),
            script_pubkey: bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                [3u8; 20],
            )),
        }
    }

    async fn ask(pair: &Pair, sighash_type: u8) -> ([u8; 32], keep_frost_net::Result<[u8; 64]>) {
        let spent = bitcoin::ScriptBuf::new_op_return([1u8; 4]);
        let (sighash, payload) = key_spend_payload_paying(&spent, sighash_type, 0, pays());
        let result = timeout(
            Duration::from_secs(30),
            pair.requester.request_signature_structured(
                sighash.to_vec(),
                keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH,
                Some(payload),
            ),
        )
        .await
        .expect("the request must finish");
        (sighash, result)
    }

    /// Records `sighash` the way `set_signing_pre_approved` does.
    fn pre_approve(pair: &Pair, sighash: &[u8; 32]) {
        use sha2::{Digest, Sha256};
        let hash: [u8; 32] = Sha256::digest(sighash).into();
        pair.pre_approved
            .lock()
            .unwrap()
            .insert(hash, std::time::Instant::now());
    }

    /// The group's BIP-86 output, spent on the key path.
    fn group_output(pair: &Pair) -> bitcoin::ScriptBuf {
        keep_core::frost::taproot::TaprootTweak::default()
            .script_pubkey(&pair.group_pubkey)
            .unwrap()
    }

    fn key_path_payload(pair: &Pair, sighash_type: u8) -> ([u8; 32], Vec<u8>) {
        key_spend_payload_paying(&group_output(pair), sighash_type, 0, pays())
    }

    async fn ask_key_path(
        pair: &Pair,
        (sighash, payload): ([u8; 32], Vec<u8>),
    ) -> keep_frost_net::Result<[u8; 64]> {
        timeout(
            Duration::from_secs(30),
            pair.requester.request_key_path_spend(
                sighash.to_vec(),
                payload,
                &keep_core::frost_bip32::legacy_chaincode(&pair.group_pubkey),
                vec![],
                Default::default(),
            ),
        )
        .await
        .expect("the request must finish")
    }

    fn assert_shows_the_spend(prompt: SignRequest) {
        assert_eq!(
            prompt.message_type,
            keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH
        );
        assert!(prompt.type_verified);
        let spend = prompt
            .metadata
            .and_then(|m| m.spend)
            .expect("the spend is shown");
        assert_eq!((spend.consumed_sats, spend.fee_sats), (100_000, 1_000));
        assert_eq!(spend.outputs.len(), 1);
        assert_eq!(spend.outputs[0].amount_sats, 99_000);
        assert_eq!(
            spend.outputs[0].script_hex,
            pays().script_pubkey.to_hex_string()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_phone_signs_a_key_path_spend_it_is_shown() {
        let mut pair = pair(true).await;
        for sighash_type in [0x00, 0x01] {
            let (sighash, payload) = key_path_payload(&pair, sighash_type);
            let signature = ask_key_path(&pair, (sighash, payload))
                .await
                .expect("an approved key-path spend is signed");
            keep_core::frost::taproot::verify_key_path_signature(
                &signature,
                &sighash,
                &group_output(&pair),
            )
            .expect("the signature verifies under the output key it spends");
            assert_shows_the_spend(pair.prompts.try_recv().expect("the phone was asked"));
            assert!(pair.prompts.try_recv().is_err(), "asked once");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_key_path_spend_declined_at_the_prompt_is_not_signed() {
        let mut pair = pair(false).await;
        let err = ask_key_path(&pair, key_path_payload(&pair, 0x00))
            .await
            .expect_err("declined, so no signature")
            .to_string();
        assert!(err.contains("Request rejected"), "{err}");
        assert_shows_the_spend(pair.prompts.try_recv().expect("the phone was asked"));
    }

    /// A pre-approval is a bare hash, so a spend still goes to the prompt, and
    /// the pre-approval is left unspent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_pre_approval_does_not_skip_the_prompt_for_a_spend() {
        let mut pair = pair(false).await;

        let (sighash, payload) = key_path_payload(&pair, 0x00);
        pre_approve(&pair, &sighash);
        let err = ask_key_path(&pair, (sighash, payload))
            .await
            .expect_err("declined at the prompt despite the pre-approval")
            .to_string();
        assert!(err.contains("Request rejected"), "{err}");
        assert!(pair.prompts.try_recv().is_ok(), "the phone was asked");

        let spent = bitcoin::ScriptBuf::new_op_return([1u8; 4]);
        let (sighash, _) = key_spend_payload_paying(&spent, 0x00, 0, pays());
        pre_approve(&pair, &sighash);
        let (_, result) = ask(&pair, 0x00).await;
        let err = result.expect_err("declined at the prompt").to_string();
        assert!(err.contains("Request rejected"), "{err}");
        assert!(pair.prompts.try_recv().is_ok(), "the phone was asked");

        assert_eq!(pair.pre_approved.lock().unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_phone_is_shown_the_spend_it_signs() {
        let mut pair = pair(true).await;
        let (sighash, result) = ask(&pair, 0x00).await;
        let signature = result.expect("an approved spend is signed");
        use bitcoin::secp256k1::{schnorr::Signature, Message, Secp256k1, XOnlyPublicKey};
        Secp256k1::verification_only()
            .verify_schnorr(
                &Signature::from_slice(&signature).unwrap(),
                &Message::from_digest(sighash),
                &XOnlyPublicKey::from_slice(&pair.group_pubkey).unwrap(),
            )
            .expect("the signature verifies under the group key");

        let prompt = pair.prompts.try_recv().expect("the phone was asked");
        assert!(pair.prompts.try_recv().is_err(), "asked once");
        assert_eq!(
            prompt.message_type,
            keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH
        );
        assert!(prompt.type_verified);
        let metadata = prompt.metadata.expect("described");
        assert_eq!((metadata.amount_sats, metadata.destination), (None, None));
        let spend = metadata.spend.expect("the spend is shown");
        assert_eq!((spend.consumed_sats, spend.fee_sats), (100_000, 1_000));
        assert_eq!(spend.outputs.len(), 1);
        assert_eq!(spend.outputs[0].amount_sats, 99_000);
        assert_eq!(
            spend.outputs[0].script_hex,
            pays().script_pubkey.to_hex_string()
        );
        let address = spend.outputs[0]
            .address
            .as_deref()
            .expect("a P2WPKH address");
        assert!(
            address.starts_with("tb1q"),
            "shown on the descriptor's network: {address}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_spend_declined_at_the_prompt_is_not_signed() {
        let mut pair = pair(false).await;
        let (_, result) = ask(&pair, 0x00).await;
        let err = result.expect_err("declined, so no signature").to_string();
        assert!(err.contains("Request rejected"), "{err}");
        assert!(pair.prompts.try_recv().is_ok(), "the phone was asked");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_spend_the_prompt_cannot_describe_never_reaches_it() {
        let mut pair = pair(true).await;
        let (_, result) = ask(&pair, 0x03).await;
        let err = result.expect_err("refused, so no signature").to_string();
        assert!(err.contains("cannot describe"), "{err}");
        assert!(
            pair.prompts.try_recv().is_err(),
            "the phone was never asked"
        );
    }

    /// The phone as the requester of a NIP-55 event, with its prompt channel
    /// closed: its own request goes through only while held in flight.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_phone_signs_its_own_request_in_flight_without_a_prompt() {
        let dealer = TrustedDealer::new(ThresholdConfig::new(2, 2).unwrap());
        let (shares, _) = dealer.generate("own-request-e2e").unwrap();
        let group_pubkey = *shares[0].group_pubkey();
        let bus = MemoryBus::new();
        let mut nodes: Vec<KfpNode> = shares
            .into_iter()
            .map(|share| {
                KfpNode::with_transport(
                    share,
                    bus.transport() as Arc<dyn CosignTransport>,
                    None,
                    None,
                )
                .unwrap()
            })
            .collect();
        let in_flight: OwnRequestsInFlight = Arc::new(StdMutex::new(HashMap::new()));
        let own_identifier = nodes[0].share_package().metadata.identifier;
        nodes[0].set_hooks(Arc::new(MobileSigningHooks {
            request_tx: mpsc::channel(1).0,
            pre_approved_hashes: Arc::new(StdMutex::new(HashMap::new())),
            own_identifier,
            own_requests_in_flight: Arc::clone(&in_flight),
            storage: Arc::new(
                super::baseline_presign_policy_tests::KillSwitchOffStorage::with_switch_off(),
            ),
            kill_switch_unsaved: Default::default(),
        }));
        let mut seen: Vec<_> = nodes.iter().map(|n| n.subscribe()).collect();
        let _shutdown: Vec<_> = nodes.iter_mut().map(|n| n.take_shutdown_handle()).collect();
        let nodes: Vec<Arc<KfpNode>> = nodes.into_iter().map(Arc::new).collect();
        for node in &nodes {
            let node = Arc::clone(node);
            tokio::spawn(async move {
                let _ = node.run().await;
            });
        }
        for rx in &mut seen {
            timeout(Duration::from_secs(30), async {
                while !matches!(rx.recv().await, Ok(KfpNodeEvent::PeerDiscovered { .. })) {}
            })
            .await
            .expect("the phone and its co-signer must discover each other");
        }

        let event = serde_json::json!({
            "pubkey": hex::encode(group_pubkey),
            "created_at": 1_700_000_000,
            "kind": 1,
            "tags": [],
            "content": "own request",
        });
        let event_hash = crate::nip55::compute_nostr_event_id(&event).unwrap();
        let structured = crate::nip55::build_structured_nostr_payload(&event).unwrap();
        let sign = || {
            timeout(
                Duration::from_secs(30),
                nodes[0].request_signature_structured(
                    event_hash.to_vec(),
                    keep_frost_net::MSG_TYPE_NOSTR_EVENT,
                    Some(structured.clone()),
                ),
            )
        };

        let err = sign().await.expect("the request must finish").unwrap_err();
        assert!(err.to_string().contains("Channel closed"), "{err}");

        let held = OwnRequestGuard::hold(&in_flight, &event_hash);
        sign()
            .await
            .expect("the request must finish")
            .expect("the phone's own request in flight is signed without a prompt");
        drop(held);
        assert!(in_flight.lock().unwrap().is_empty());
    }

    /// A phone whose live node holds share 1 of a 2-of-2 group, as
    /// `init_with_network` leaves it, with its co-signer on the same bus. Every
    /// prompt the phone's hooks raise is recorded and refused.
    struct Nip55Phone {
        mobile: Arc<KeepMobile>,
        group_pubkey: [u8; 32],
        prompts: std::sync::mpsc::Receiver<SessionInfo>,
        _shutdown: Vec<Option<mpsc::Sender<()>>>,
    }

    fn nip55_phone() -> Nip55Phone {
        let dealer = TrustedDealer::new(ThresholdConfig::new(2, 2).unwrap());
        let (shares, _) = dealer.generate("nip55-own-request").unwrap();
        let group_pubkey = *shares[0].group_pubkey();
        let storage: Arc<dyn SecureStorage> = Arc::new(
            super::baseline_presign_policy_tests::KillSwitchOffStorage::holding(
                crate::storage::ShareMetadataInfo {
                    name: "phone".into(),
                    identifier: shares[0].metadata.identifier,
                    threshold: 2,
                    total_shares: 2,
                    group_pubkey: group_pubkey.to_vec(),
                    did_backup: true,
                },
            ),
        );
        let mobile = Arc::new(KeepMobile::new(Arc::clone(&storage)).unwrap());
        let (prompt_tx, prompts) = std::sync::mpsc::channel();
        let shutdown = mobile.runtime.block_on(async {
            let bus = MemoryBus::new();
            let mut nodes: Vec<KfpNode> = shares
                .into_iter()
                .map(|share| {
                    KfpNode::with_transport(
                        share,
                        bus.transport() as Arc<dyn CosignTransport>,
                        None,
                        None,
                    )
                    .unwrap()
                })
                .collect();
            let (request_tx, mut request_rx) = mpsc::channel(4);
            nodes[0].set_hooks(Arc::new(MobileSigningHooks {
                request_tx,
                pre_approved_hashes: mobile.pre_approved_hashes.clone(),
                own_identifier: nodes[0].share_package().metadata.identifier,
                own_requests_in_flight: mobile.own_requests_in_flight.clone(),
                storage: Arc::clone(&storage),
                kill_switch_unsaved: Default::default(),
            }));
            tokio::spawn(async move {
                while let Some((session, response_tx)) = request_rx.recv().await {
                    let _ = prompt_tx.send(session);
                    let _ = response_tx.send(false).await;
                }
            });
            let mut seen: Vec<_> = nodes.iter().map(|n| n.subscribe()).collect();
            let shutdown = nodes.iter_mut().map(|n| n.take_shutdown_handle()).collect();
            let nodes: Vec<Arc<KfpNode>> = nodes.into_iter().map(Arc::new).collect();
            for node in &nodes {
                let node = Arc::clone(node);
                tokio::spawn(async move {
                    let _ = node.run().await;
                });
            }
            for rx in &mut seen {
                timeout(Duration::from_secs(30), async {
                    while !matches!(rx.recv().await, Ok(KfpNodeEvent::PeerDiscovered { .. })) {}
                })
                .await
                .expect("the phone and its co-signer must discover each other");
            }
            *mobile.node.write().await = Some(Arc::clone(&nodes[0]));
            shutdown
        });
        Nip55Phone {
            mobile,
            group_pubkey,
            prompts,
            _shutdown: shutdown,
        }
    }

    fn nip55_event(phone: &Nip55Phone) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        serde_json::json!({
            "pubkey": hex::encode(phone.group_pubkey),
            "created_at": now,
            "kind": 1,
            "tags": [],
            "content": "own request",
        })
        .to_string()
    }

    fn sign_event_request(event_json: String) -> Nip55Request {
        Nip55Request {
            request_type: Nip55RequestType::SignEvent,
            content: event_json,
            pubkey: None,
            return_type: "signature".into(),
            compression_type: "none".into(),
            callback_url: None,
            id: None,
            current_user: None,
            permissions: None,
            kind: None,
            scope: None,
        }
    }

    #[test]
    fn nip55_refuses_to_sign_an_event_that_was_not_approved() {
        let phone = nip55_phone();
        let handler = Nip55Handler::new(Arc::clone(&phone.mobile));
        let err = handler
            .handle_request(sign_event_request(nip55_event(&phone)), "caller".into())
            .expect_err("an event with no pre-approval is not signed");
        assert!(
            matches!(&err, KeepMobileError::InvalidInput { msg } if msg.contains("not approved")),
            "{err:?}"
        );
        assert!(
            phone.prompts.try_recv().is_err(),
            "the phone was never asked"
        );
        assert!(phone
            .mobile
            .own_requests_in_flight
            .lock()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn nip55_does_not_sign_on_a_peer_pre_approval() {
        let phone = nip55_phone();
        let handler = Nip55Handler::new(Arc::clone(&phone.mobile));
        let event_json = nip55_event(&phone);
        let event: serde_json::Value = serde_json::from_str(&event_json).unwrap();
        let event_id = crate::nip55::compute_nostr_event_id(&event).unwrap();
        phone.mobile.set_signing_pre_approved(event_id.to_vec());
        let err = handler
            .handle_request(sign_event_request(event_json), "caller".into())
            .expect_err("a peer pre-approval does not sign a NIP-55 event");
        assert!(
            matches!(&err, KeepMobileError::InvalidInput { msg } if msg.contains("not approved")),
            "{err:?}"
        );
        assert_eq!(phone.mobile.pre_approved_hashes.lock().unwrap().len(), 1);
    }

    #[test]
    fn nip55_signs_a_pre_approved_event_without_a_prompt() {
        let phone = nip55_phone();
        let handler = Nip55Handler::new(Arc::clone(&phone.mobile));
        let event_json = nip55_event(&phone);
        phone
            .mobile
            .pre_approve_nostr_event(event_json.clone())
            .unwrap();
        let response = handler
            .handle_request(sign_event_request(event_json), "caller".into())
            .expect("a pre-approved event is signed");
        assert_eq!(response.result.len(), 128, "{response:?}");
        assert!(
            phone.prompts.try_recv().is_err(),
            "the phone was never asked"
        );
        assert!(phone.mobile.pre_approved_hashes.lock().unwrap().is_empty());
        assert!(phone.mobile.nip55_approvals.lock().unwrap().is_empty());
        assert!(phone
            .mobile
            .own_requests_in_flight
            .lock()
            .unwrap()
            .is_empty());
    }
}

#[cfg(test)]
mod baseline_presign_policy_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    /// Storage whose only job is to answer the kill-switch read. Seeded
    /// directly rather than through `store_share_by_key`, which requires share
    /// metadata that has nothing to do with a boolean.
    pub(super) struct KillSwitchOffStorage {
        data: StdMutex<HashMap<String, Vec<u8>>>,
        metadata: Option<ShareMetadataInfo>,
        /// Engages the switch on the next share metadata read, to throw it
        /// while a request is being served.
        pub(super) engage_on_metadata_read: std::sync::atomic::AtomicBool,
    }

    impl KillSwitchOffStorage {
        pub(super) fn with_switch_off() -> Self {
            let mut data = HashMap::new();
            data.insert(
                KILL_SWITCH_STORAGE_KEY.to_string(),
                serde_json::to_vec(&false).expect("bool serialises"),
            );
            Self {
                data: StdMutex::new(data),
                metadata: None,
                engage_on_metadata_read: Default::default(),
            }
        }

        /// As [`Self::with_switch_off`], reporting `metadata` as the share.
        pub(super) fn holding(metadata: ShareMetadataInfo) -> Self {
            Self {
                metadata: Some(metadata),
                ..Self::with_switch_off()
            }
        }
    }

    impl SecureStorage for KillSwitchOffStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, _: Vec<u8>, _: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            Err(KeepMobileError::StorageNotFound)
        }
        fn has_share(&self) -> bool {
            false
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            if self
                .engage_on_metadata_read
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                self.data.lock().unwrap().insert(
                    KILL_SWITCH_STORAGE_KEY.to_string(),
                    serde_json::to_vec(&true).expect("bool serialises"),
                );
            }
            self.metadata.clone()
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            _: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            self.data.lock().unwrap().insert(key, data);
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            self.data
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound)
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            Vec::new()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, _: String) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            None
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, _: Option<String>) -> Result<(), KeepMobileError> {
            Ok(())
        }
    }

    fn session_with(message_type: &str, message: Vec<u8>) -> SessionInfo {
        SessionInfo {
            session_id: [9u8; 32],
            message,
            threshold: 2,
            participants: vec![1, 2],
            requester: 1,
            message_type: message_type.to_string(),
            structured_payload: None,
            derivation_path: Vec::new(),
            taproot_tweak: None,
            wallet_chain: None,
        }
    }

    /// The baseline policy has to run before the pre-approval short-circuit, and
    /// this is the case that tells the two placements apart. A pre-approval
    /// records that the user accepted one specific set of bytes; it does not
    /// record consent to sign an unstructured request, and a policy sitting
    /// below the short-circuit would never be consulted for one. Move the
    /// policy call after `consume_pre_approval` and this test fails, which is
    /// the point of writing it this way round rather than testing an
    /// unapproved request that would be refused at the prompt anyway.
    #[test]
    fn raw_label_is_refused_even_when_already_pre_approved() {
        // An unreadable switch counts as engaged, so it has to be explicitly
        // off or this passes for the wrong reason: every request refused, and
        // nothing proven about the policy under test.
        let storage = KillSwitchOffStorage::with_switch_off();

        let message = vec![7u8; 32];
        let pre_approved: PreApprovedHashes = Arc::new(StdMutex::new(HashMap::new()));
        {
            use sha2::{Digest, Sha256};
            let hash: [u8; 32] = Sha256::digest(&message).into();
            pre_approved
                .lock()
                .unwrap()
                .insert(hash, std::time::Instant::now());
        }

        let (request_tx, _request_rx) = mpsc::channel(1);
        let hooks = MobileSigningHooks {
            request_tx,
            pre_approved_hashes: pre_approved,
            own_identifier: 2,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(storage),
            kill_switch_unsaved: Default::default(),
        };

        let err = hooks
            .pre_sign(&session_with("raw", message.clone()))
            .expect_err("a raw request must be refused even with a pre-approval recorded");
        assert!(
            format!("{err}").contains("raw"),
            "refusal should name the policy that fired, got: {err}"
        );
    }

    /// A Bitcoin request the prompt cannot describe is refused, even with a
    /// pre-approval recorded, and one it can describe goes on.
    #[test]
    fn a_bitcoin_request_under_an_uncommitting_flag_is_refused() {
        use super::sign_request_mapping_tests::{p2wsh, spend_payload};
        let message = vec![7u8; 32];
        let pre_approved: PreApprovedHashes = Arc::new(StdMutex::new(HashMap::new()));
        let hooks = MobileSigningHooks {
            request_tx: mpsc::channel(1).0,
            pre_approved_hashes: Arc::clone(&pre_approved),
            own_identifier: 2,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(KillSwitchOffStorage::with_switch_off()),
            kill_switch_unsaved: Default::default(),
        };
        let approve = || {
            use sha2::{Digest, Sha256};
            let hash: [u8; 32] = Sha256::digest(&message).into();
            pre_approved
                .lock()
                .unwrap()
                .insert(hash, std::time::Instant::now());
        };
        let with_payload = |payload: Vec<u8>| SessionInfo {
            structured_payload: Some(payload),
            ..session_with("bitcoin-sighash", message.clone())
        };
        for payload in [
            spend_payload(&[(1_000, p2wsh(2))], &[2_000], 0x03),
            spend_payload(&[(1_000, p2wsh(2))], &[2_000], 0x81),
            spend_payload(&[(5_000, p2wsh(2))], &[1_000], 0x00),
        ] {
            approve();
            let err = hooks
                .pre_sign(&with_payload(payload))
                .expect_err("an undescribable Bitcoin request is refused");
            assert!(format!("{err}").contains("cannot describe"), "{err}");
            assert_eq!(
                pre_approved.lock().unwrap().len(),
                1,
                "a refused request leaves the pre-approval in place"
            );
        }
        approve();
        let err = hooks
            .pre_sign(&with_payload(spend_payload(
                &[(1_000, p2wsh(2))],
                &[2_000],
                0x00,
            )))
            .expect_err("a describable spend goes to the prompt, which is closed here");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
        assert_eq!(
            pre_approved.lock().unwrap().len(),
            1,
            "a spend never consumes a pre-approval"
        );
    }

    #[test]
    fn a_pre_approval_does_not_skip_the_prompt_for_a_tweaked_request() {
        let message = vec![7u8; 32];
        let pre_approved: PreApprovedHashes = Arc::new(StdMutex::new(HashMap::new()));
        {
            use sha2::{Digest, Sha256};
            let hash: [u8; 32] = Sha256::digest(&message).into();
            pre_approved
                .lock()
                .unwrap()
                .insert(hash, std::time::Instant::now());
        }
        let hooks = MobileSigningHooks {
            request_tx: mpsc::channel(1).0,
            pre_approved_hashes: Arc::clone(&pre_approved),
            own_identifier: 2,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(KillSwitchOffStorage::with_switch_off()),
            kill_switch_unsaved: Default::default(),
        };
        let err = hooks
            .pre_sign(&SessionInfo {
                taproot_tweak: Some(Default::default()),
                ..session_with(keep_frost_net::MSG_TYPE_NOSTR_EVENT, message)
            })
            .expect_err("goes to the prompt, which is closed here");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
        assert_eq!(pre_approved.lock().unwrap().len(), 1);
    }

    #[test]
    fn only_a_key_path_spend_the_prompt_can_show_is_approved_for_it() {
        use super::sign_request_mapping_tests::{p2wsh, spend_payload};
        let hooks = MobileSigningHooks {
            request_tx: mpsc::channel(1).0,
            pre_approved_hashes: Arc::new(StdMutex::new(HashMap::new())),
            own_identifier: 2,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(KillSwitchOffStorage::with_switch_off()),
            kill_switch_unsaved: Default::default(),
        };
        let session = |message_type: &str, payload: Option<Vec<u8>>| SessionInfo {
            structured_payload: payload,
            taproot_tweak: Some(Default::default()),
            ..session_with(message_type, vec![7u8; 32])
        };
        let shown = || Some(spend_payload(&[(1_000, p2wsh(2))], &[2_000], 0x00));
        assert!(hooks.approve_key_path_spend(&session("bitcoin-sighash", shown())));
        assert!(!hooks.approve_key_path_spend(&session("bitcoin-sighash", None)));
        assert!(!hooks.approve_key_path_spend(&session("nostr-event", shown())));
        for flag in [0x03, 0x81] {
            assert!(!hooks.approve_key_path_spend(&session(
                "bitcoin-sighash",
                Some(spend_payload(&[(1_000, p2wsh(2))], &[2_000], flag)),
            )));
        }
    }

    /// The gap a denylist leaves. An empty label is not "raw", so the string
    /// comparison misses it, and the approval surface drops a blank label
    /// along with the "claimed:" qualifier that would have marked it
    /// unverified. Before this guard the request carrying no stated domain at
    /// all rendered with fewer warnings than one that admitted to being raw.
    #[test]
    fn a_label_that_would_display_as_blank_is_refused() {
        for label in ["", "   ", "\u{200b}", " \u{200b} "] {
            let storage = KillSwitchOffStorage::with_switch_off();
            let (request_tx, _request_rx) = mpsc::channel(1);
            let hooks = MobileSigningHooks {
                request_tx,
                pre_approved_hashes: Arc::new(StdMutex::new(HashMap::new())),
                own_identifier: 2,
                own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
                storage: Arc::new(storage),
                kill_switch_unsaved: Default::default(),
            };
            let err = hooks
                .pre_sign(&session_with(label, vec![1u8; 32]))
                .expect_err("a label that displays as blank must be refused");
            assert!(
                format!("{err}").contains("blank"),
                "expected the blank-label refusal for {label:?}, got: {err}"
            );
        }
    }

    /// The check and the display have to agree on what the label says. The
    /// upstream policy compares the untouched string while the prompt strips
    /// zero-width characters, so this value evades the comparison and still
    /// renders as "raw".
    #[test]
    fn raw_with_a_zero_width_character_is_refused() {
        let storage = KillSwitchOffStorage::with_switch_off();
        let (request_tx, _request_rx) = mpsc::channel(1);
        let hooks = MobileSigningHooks {
            request_tx,
            pre_approved_hashes: Arc::new(StdMutex::new(HashMap::new())),
            own_identifier: 2,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(storage),
            kill_switch_unsaved: Default::default(),
        };
        let err = hooks
            .pre_sign(&session_with("raw\u{200b}", vec![2u8; 32]))
            .expect_err("a label displaying as raw must be refused however it is spelled");
        assert!(
            format!("{err}").contains("raw"),
            "refusal should name the policy that fired, got: {err}"
        );
    }

    /// A raw request with no pre-approval. Less about coverage than about
    /// failing fast: delete the policy and this path falls through to the
    /// interactive prompt, where the send succeeds and the test then waits out
    /// the full response timeout instead of failing. A regression that stalls
    /// the suite is harder to read than one that fails.
    #[test]
    fn raw_without_a_pre_approval_is_refused_rather_than_prompted() {
        let storage = KillSwitchOffStorage::with_switch_off();
        let (request_tx, _request_rx) = mpsc::channel(1);
        let hooks = MobileSigningHooks {
            request_tx,
            pre_approved_hashes: Arc::new(StdMutex::new(HashMap::new())),
            own_identifier: 2,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(storage),
            kill_switch_unsaved: Default::default(),
        };
        hooks
            .pre_sign(&session_with("raw", vec![4u8; 32]))
            .expect_err("a raw request must be refused without reaching the prompt");
    }

    /// The guard must not swallow the requests it exists to let through: a
    /// pre-approved request carrying an ordinary label still short-circuits.
    /// Without this, refusing everything would satisfy the test above.
    #[test]
    fn a_pre_approved_ordinary_request_still_passes() {
        let storage = KillSwitchOffStorage::with_switch_off();

        let message = vec![3u8; 32];
        let pre_approved: PreApprovedHashes = Arc::new(StdMutex::new(HashMap::new()));
        {
            use sha2::{Digest, Sha256};
            let hash: [u8; 32] = Sha256::digest(&message).into();
            pre_approved
                .lock()
                .unwrap()
                .insert(hash, std::time::Instant::now());
        }

        let (request_tx, _request_rx) = mpsc::channel(1);
        let hooks = MobileSigningHooks {
            request_tx,
            pre_approved_hashes: pre_approved,
            own_identifier: 2,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(storage),
            kill_switch_unsaved: Default::default(),
        };

        hooks
            .pre_sign(&session_with(keep_frost_net::MSG_TYPE_NOSTR_EVENT, message))
            .expect("a pre-approved request with an ordinary label must still pass");
    }

    /// Hooks for share 1, the requester `session_with` names, whose prompt
    /// channel is closed so reaching the prompt fails at once.
    fn own_request_hooks(storage: KillSwitchOffStorage) -> MobileSigningHooks {
        MobileSigningHooks {
            request_tx: mpsc::channel(1).0,
            pre_approved_hashes: Arc::new(StdMutex::new(HashMap::new())),
            own_identifier: 1,
            own_requests_in_flight: Arc::new(StdMutex::new(HashMap::new())),
            storage: Arc::new(storage),
            kill_switch_unsaved: Default::default(),
        }
    }

    fn nostr_session(requester: u16, message: &[u8]) -> SessionInfo {
        SessionInfo {
            requester,
            ..session_with(keep_frost_net::MSG_TYPE_NOSTR_EVENT, message.to_vec())
        }
    }

    #[test]
    fn an_own_request_in_flight_is_approved_on_every_attempt() {
        let hooks = own_request_hooks(KillSwitchOffStorage::with_switch_off());
        let message = [5u8; 32];
        let _held = OwnRequestGuard::hold(&hooks.own_requests_in_flight, &message);
        for attempt in 0..keep_frost_net::MAX_FAILOVER_ATTEMPTS {
            hooks
                .pre_sign(&nostr_session(1, &message))
                .unwrap_or_else(|e| panic!("attempt {attempt} was prompted: {e}"));
        }
    }

    fn assert_prompted_in_flight(session: SessionInfo) {
        let hooks = own_request_hooks(KillSwitchOffStorage::with_switch_off());
        let _held = OwnRequestGuard::hold(&hooks.own_requests_in_flight, &session.message);
        let err = hooks
            .pre_sign(&session)
            .expect_err("goes to the prompt, which is closed here");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
    }

    #[test]
    fn an_own_bitcoin_request_in_flight_is_prompted() {
        assert_prompted_in_flight(session_with(
            keep_frost_net::MSG_TYPE_BITCOIN_SIGHASH,
            vec![5u8; 32],
        ));
    }

    #[test]
    fn an_own_tweaked_request_in_flight_is_prompted() {
        assert_prompted_in_flight(SessionInfo {
            taproot_tweak: Some(Default::default()),
            ..nostr_session(1, &[5u8; 32])
        });
    }

    #[test]
    fn a_peer_request_for_an_own_message_in_flight_is_prompted() {
        let hooks = own_request_hooks(KillSwitchOffStorage::with_switch_off());
        let message = [5u8; 32];
        let _held = OwnRequestGuard::hold(&hooks.own_requests_in_flight, &message);
        let err = hooks
            .pre_sign(&nostr_session(2, &message))
            .expect_err("goes to the prompt, which is closed here");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
    }

    #[test]
    fn an_own_request_not_in_flight_is_prompted() {
        let hooks = own_request_hooks(KillSwitchOffStorage::with_switch_off());
        let _held = OwnRequestGuard::hold(&hooks.own_requests_in_flight, &[6u8; 32]);
        let err = hooks
            .pre_sign(&nostr_session(1, &[5u8; 32]))
            .expect_err("goes to the prompt, which is closed here");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
    }

    #[test]
    fn the_kill_switch_refuses_an_own_request_in_flight() {
        let hooks = own_request_hooks(KillSwitchOffStorage::with_switch_off());
        persistence::persist_kill_switch(&hooks.storage, KILL_SWITCH_STORAGE_KEY, true).unwrap();
        let message = [5u8; 32];
        let _held = OwnRequestGuard::hold(&hooks.own_requests_in_flight, &message);
        let err = hooks
            .pre_sign(&nostr_session(1, &message))
            .expect_err("the kill switch refuses before anything is approved");
        assert!(format!("{err}").contains("disabled"), "{err}");
    }

    #[test]
    fn the_kill_switch_refuses_a_peer_ecdh_request() {
        let hooks = own_request_hooks(KillSwitchOffStorage::with_switch_off());
        let peer = nostr_sdk::Keys::generate().public_key();
        assert!(hooks.approve_ecdh(&peer).is_ok());
        persistence::persist_kill_switch(&hooks.storage, KILL_SWITCH_STORAGE_KEY, true).unwrap();
        let err = hooks
            .approve_ecdh(&peer)
            .expect_err("the kill switch refuses ECDH");
        assert!(format!("{err}").contains("disabled"), "{err}");
        hooks
            .storage
            .store_share_by_key(
                KILL_SWITCH_STORAGE_KEY.into(),
                b"not json".to_vec(),
                persistence::storage_metadata("kill_switch"),
            )
            .unwrap();
        assert!(
            hooks.approve_ecdh(&peer).is_err(),
            "an unreadable switch refuses"
        );
    }

    /// Hooks for share 1 wired to `mobile` the way the live node's are, with a
    /// closed prompt channel so reaching the prompt fails at once.
    fn hooks_of(mobile: &KeepMobile) -> MobileSigningHooks {
        MobileSigningHooks {
            request_tx: mpsc::channel(1).0,
            pre_approved_hashes: mobile.pre_approved_hashes.clone(),
            own_identifier: 1,
            own_requests_in_flight: mobile.own_requests_in_flight.clone(),
            storage: Arc::new(KillSwitchOffStorage::with_switch_off()),
            kill_switch_unsaved: Default::default(),
        }
    }

    fn approvable_event() -> (String, [u8; 32]) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let event = serde_json::json!({
            "pubkey": hex::encode([7u8; 32]),
            "created_at": now,
            "kind": 1,
            "tags": [],
            "content": "own request",
        });
        let id = crate::nip55::compute_nostr_event_id(&event).unwrap();
        (event.to_string(), id)
    }

    fn mobile() -> KeepMobile {
        KeepMobile::new(Arc::new(KillSwitchOffStorage::with_switch_off())).unwrap()
    }

    #[test]
    fn an_unclaimed_nip55_approval_does_not_approve_a_peer_request() {
        let mobile = mobile();
        let (event_json, event_id) = approvable_event();
        mobile.pre_approve_nostr_event(event_json).unwrap();
        let err = hooks_of(&mobile)
            .pre_sign(&nostr_session(2, &event_id))
            .expect_err("goes to the prompt, which is closed here");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
        assert_eq!(mobile.nip55_approvals.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_signing_pre_approval_lets_one_peer_request_through() {
        let mobile = mobile();
        let message = [5u8; 32];
        mobile.set_signing_pre_approved(message.to_vec());
        let hooks = hooks_of(&mobile);
        hooks
            .pre_sign(&nostr_session(2, &message))
            .expect("the pre-approved peer request skips the prompt");
        let err = hooks
            .pre_sign(&nostr_session(2, &message))
            .expect_err("the approval is spent, so this goes to the closed prompt");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
    }

    #[test]
    fn clearing_pre_approvals_empties_both_maps() {
        let mobile = mobile();
        let (event_json, _) = approvable_event();
        mobile.pre_approve_nostr_event(event_json).unwrap();
        mobile.set_signing_pre_approved(vec![5u8; 32]);
        assert_eq!(mobile.pre_approved_hashes.lock().unwrap().len(), 1);
        assert_eq!(mobile.nip55_approvals.lock().unwrap().len(), 1);
        mobile.clear_signing_pre_approval();
        assert!(mobile.pre_approved_hashes.lock().unwrap().is_empty());
        assert!(mobile.nip55_approvals.lock().unwrap().is_empty());
    }

    #[test]
    fn re_approving_a_held_message_in_a_full_map_evicts_nothing() {
        let mobile = mobile();
        for i in 0..MAX_PRE_APPROVED_HASHES {
            mobile.set_signing_pre_approved((i as u32).to_be_bytes().to_vec());
        }
        mobile.set_signing_pre_approved(7u32.to_be_bytes().to_vec());
        let held = mobile.pre_approved_hashes.lock().unwrap();
        assert_eq!(held.len(), MAX_PRE_APPROVED_HASHES);
        for i in 0..MAX_PRE_APPROVED_HASHES {
            assert!(held.contains_key(&message_hash(&(i as u32).to_be_bytes())));
        }
    }

    #[test]
    fn an_own_request_leaves_the_in_flight_set_when_its_last_guard_drops() {
        let hooks = own_request_hooks(KillSwitchOffStorage::with_switch_off());
        let message = [5u8; 32];
        let first = OwnRequestGuard::hold(&hooks.own_requests_in_flight, &message);
        let second = OwnRequestGuard::hold(&hooks.own_requests_in_flight, &message);
        drop(first);
        hooks
            .pre_sign(&nostr_session(1, &message))
            .expect("the identical request still running is let through");
        drop(second);
        assert!(hooks.own_requests_in_flight.lock().unwrap().is_empty());
        let err = hooks
            .pre_sign(&nostr_session(1, &message))
            .expect_err("goes to the prompt, which is closed here");
        assert!(format!("{err}").contains("Channel closed"), "{err}");
    }
}

#[cfg(test)]
mod dkg_pending_share_tests {
    use super::*;
    use crate::storage::{SecureStorage, ShareMetadataInfo};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex as StdMutex;

    /// Secure storage that can be told to fail writes for real share records
    /// (any key not using the reserved `__keep_` namespace), modelling the
    /// full-store / encrypted-write failure that drops a completed DKG share.
    #[derive(Default)]
    struct FailingShareStorage {
        data: StdMutex<HashMap<String, Vec<u8>>>,
        active: StdMutex<Option<String>>,
        fail_shares: AtomicBool,
        fail_all: AtomicBool,
        fail_delete_of: StdMutex<Option<&'static str>>,
    }

    impl SecureStorage for FailingShareStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, _: Vec<u8>, _: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            Err(KeepMobileError::StorageNotFound)
        }
        fn has_share(&self) -> bool {
            false
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            None
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            _: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            if self.fail_all.load(Ordering::Relaxed)
                || !key.starts_with("__keep_") && self.fail_shares.load(Ordering::Relaxed)
            {
                return Err(KeepMobileError::StorageError {
                    msg: "simulated full store".into(),
                });
            }
            self.data.lock().unwrap().insert(key, data);
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            self.data
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound)
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            Vec::new()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            if *self.fail_delete_of.lock().unwrap() == Some(key.as_str()) {
                return Err(KeepMobileError::StorageError {
                    msg: "simulated failed delete".into(),
                });
            }
            self.data.lock().unwrap().remove(&key);
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            self.active.lock().unwrap().clone()
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, key: Option<String>) -> Result<(), KeepMobileError> {
            *self.active.lock().unwrap() = key;
            Ok(())
        }
    }

    /// Build a valid passphrase-encrypted share export string, as a completed
    /// DKG would hand to `import_share`.
    fn share_export(passphrase: &str, name: &str) -> String {
        let key_bytes = Zeroizing::new(hex::decode("07".repeat(32)).unwrap());
        let (key_package, pubkey_package, vk_bytes) =
            KeepMobile::build_nsec_packages(&key_bytes).unwrap();
        let group_pubkey: [u8; 32] = vk_bytes[1..33].try_into().unwrap();
        let metadata = ShareMetadata::new(1, 1, 1, group_pubkey, name.into());
        let share = SharePackage::new(metadata, &key_package, &pubkey_package).unwrap();
        ShareExport::from_share(&share, passphrase)
            .unwrap()
            .to_json()
            .unwrap()
    }

    /// Stash a share the manual-QR way: the user knows the passphrase, so the
    /// secret carries none and the marker records `vault_protected = false`.
    fn stash_passphrase_protected(
        storage: &Arc<dyn SecureStorage>,
        export: &str,
        name: &str,
        group: &str,
    ) {
        persistence::persist_pending_dkg_secret(
            storage,
            DKG_PENDING_SECRET_KEY,
            &persistence::PendingDkgSecret {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                share_export: Zeroizing::new(export.into()),
                vault_passphrase: None,
            },
        )
        .unwrap();
        persistence::persist_pending_dkg_marker(
            storage,
            DKG_PENDING_MARKER_KEY,
            &persistence::PendingDkgMarker {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                name: name.into(),
                group_pubkey_hex: group.into(),
                vault_protected: false,
            },
        )
        .unwrap();
    }

    // A stash written before names were checked recovers under the cleaned
    // name, and shows that name while pending, rather than strand the share.
    #[test]
    fn a_stashed_name_recovers_without_its_hidden_characters() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();

        let passphrase = "f00dbabe".repeat(8);
        let name = "\u{202E}vault-share\u{200B}";
        let export = share_export(&passphrase, name);

        persistence::persist_pending_dkg_secret(
            &(storage.clone() as Arc<dyn SecureStorage>),
            DKG_PENDING_SECRET_KEY,
            &persistence::PendingDkgSecret {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                share_export: Zeroizing::new(export),
                vault_passphrase: Some(Zeroizing::new(passphrase)),
            },
        )
        .unwrap();
        persistence::persist_pending_dkg_marker(
            &(storage.clone() as Arc<dyn SecureStorage>),
            DKG_PENDING_MARKER_KEY,
            &persistence::PendingDkgMarker {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                name: name.into(),
                group_pubkey_hex: "cafe".into(),
                vault_protected: true,
            },
        )
        .unwrap();

        assert_eq!(
            mobile.pending_dkg_share().unwrap().unwrap().name,
            "vault-share"
        );
        let info = mobile.recover_dkg_share(None).unwrap();
        assert_eq!(info.name, "vault-share");
        assert!(mobile.pending_dkg_share().unwrap().is_none());
    }

    // The DKG path stashes its ephemeral passphrase inside the auth-gated secret
    // and marks the stash vault-protected. Recovery must then complete from the
    // vault alone — `recover_dkg_share(None)` — with no user-supplied passphrase,
    // which is the whole point of keep-6ik (the ceremony passphrase is never
    // shown or stored anywhere the user could re-enter it).
    #[test]
    fn vault_protected_stash_recovers_without_a_supplied_passphrase() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();

        let passphrase = "f00dbabe".repeat(8); // stand-in for the 256-bit ceremony secret
        let name = "vault-share";
        let export = share_export(&passphrase, name);

        persistence::persist_pending_dkg_secret(
            &(storage.clone() as Arc<dyn SecureStorage>),
            DKG_PENDING_SECRET_KEY,
            &persistence::PendingDkgSecret {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                share_export: Zeroizing::new(export),
                vault_passphrase: Some(Zeroizing::new(passphrase)),
            },
        )
        .unwrap();
        persistence::persist_pending_dkg_marker(
            &(storage.clone() as Arc<dyn SecureStorage>),
            DKG_PENDING_MARKER_KEY,
            &persistence::PendingDkgMarker {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                name: name.into(),
                group_pubkey_hex: "cafe".into(),
                vault_protected: true,
            },
        )
        .unwrap();

        // The marker surfaces the protection mode without a vault unlock.
        let pending = mobile.pending_dkg_share().unwrap().unwrap();
        assert!(pending.vault_protected);

        // No passphrase supplied: recovery draws it from the vault-decrypted secret.
        let info = mobile
            .recover_dkg_share(None)
            .expect("vault-protected recovery must not need a supplied passphrase");
        assert_eq!(info.name, name);
        assert!(mobile.pending_dkg_share().unwrap().is_none());
        assert!(mobile.get_active_share().is_some());
    }

    // A storage failure during the post-ceremony import must leave the finalized
    // share export durably stashed (never silently dropped), and a later
    // `recover_dkg_share` must complete the import and clear the stash.
    #[test]
    fn stash_survives_import_failure_and_recovers() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();

        let passphrase = "correct horse battery staple";
        let name = "ceremony-share";
        let export = share_export(passphrase, name);

        let store = || {
            let result = DkgResult {
                group_pubkey: "deadbeef".into(),
                share_export: export.clone(),
            };
            mobile.store_finished_dkg(result, &Zeroizing::new(passphrase.into()), name.into())
        };

        // Neither the stash nor the import could be written: the share is gone,
        // and the other devices hold the group.
        storage.fail_all.store(true, Ordering::Relaxed);
        assert!(matches!(
            store(),
            Err(KeepMobileError::DkgAbortedAfterConfirming { .. })
        ));
        assert!(mobile.pending_dkg_share().unwrap().is_none());
        storage.fail_all.store(false, Ordering::Relaxed);

        // Only the import fails, the way a full store would make it.
        storage.fail_shares.store(true, Ordering::Relaxed);
        assert!(matches!(store(), Err(KeepMobileError::StorageError { .. })));

        // The share is not lost: it is surfaced as pending for recovery.
        let pending = mobile
            .pending_dkg_share()
            .expect("loading the stash must not error")
            .expect("a failed import must leave a recoverable stash");
        assert_eq!(pending.name, name);
        assert_eq!(pending.group_pubkey, "deadbeef");

        // Storage recovers; finishing the import stores the share and clears the
        // stash so it is not replayed.
        storage.fail_shares.store(false, Ordering::Relaxed);
        let info = mobile
            .recover_dkg_share(Some(passphrase.into()))
            .expect("recovery must complete the import once storage is healthy");
        assert_eq!(info.name, name);
        assert!(
            mobile.pending_dkg_share().unwrap().is_none(),
            "a completed recovery must clear the stash"
        );
        assert!(
            mobile.get_active_share().is_some(),
            "the recovered share must be stored and active"
        );
    }

    // Clearing the stash can fail at either record. A stash still reported as
    // pending must be recoverable, and a retry must clear what is left.
    #[test]
    fn a_failed_stash_cleanup_never_leaves_a_marker_without_its_secret() {
        for failing in [DKG_PENDING_MARKER_KEY, DKG_PENDING_SECRET_KEY] {
            let storage = Arc::new(FailingShareStorage::default());
            let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();
            let result = DkgResult {
                group_pubkey: "deadbeef".into(),
                share_export: share_export("pass", "share"),
            };

            *storage.fail_delete_of.lock().unwrap() = Some(failing);
            mobile
                .store_finished_dkg(result, &Zeroizing::new("pass".into()), "share".into())
                .expect("the share is stored even if the stash is not cleared");
            assert!(mobile.discard_pending_dkg_share().is_err(), "{failing}");
            let pending = mobile.pending_dkg_share().unwrap().is_some();
            assert_eq!(pending, failing == DKG_PENDING_MARKER_KEY);

            *storage.fail_delete_of.lock().unwrap() = None;
            if pending {
                mobile
                    .recover_dkg_share(None)
                    .expect("a pending stash still has its secret");
            } else {
                mobile.discard_pending_dkg_share().unwrap();
            }
            let data = storage.data.lock().unwrap();
            assert!(!data.contains_key(DKG_PENDING_MARKER_KEY), "{failing}");
            assert!(!data.contains_key(DKG_PENDING_SECRET_KEY), "{failing}");
        }
    }

    // `frost_cancel_dkg` must target a run by id: a stale id for a run that has
    // since finished must not flip a later run's cancel flag (§8, GH #969).
    #[test]
    fn cancel_targets_run_by_id() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();

        // Register run 1 the way `frost_run_dkg` does.
        let cancel1 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        *mobile.dkg_active.lock().unwrap() = Some(DkgActiveRun {
            id: 1,
            cancel: cancel1.clone(),
        });

        // A cancel for a different (already-finished) run is ignored.
        mobile.frost_cancel_dkg(2);
        assert!(
            !cancel1.load(std::sync::atomic::Ordering::Relaxed),
            "a mismatched run id must not cancel the active run"
        );

        // A cancel for the active run flips its flag.
        mobile.frost_cancel_dkg(1);
        assert!(
            cancel1.load(std::sync::atomic::Ordering::Relaxed),
            "the matching run id must cancel the active run"
        );

        // Simulate run 1 finishing (guard deregisters) and run 2 starting fresh.
        let cancel2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        *mobile.dkg_active.lock().unwrap() = Some(DkgActiveRun {
            id: 2,
            cancel: cancel2.clone(),
        });

        // The stale cancel for run 1 must not touch run 2.
        mobile.frost_cancel_dkg(1);
        assert!(
            !cancel2.load(std::sync::atomic::Ordering::Relaxed),
            "a cancel for a finished run must not abort the next run"
        );

        // With no active run, a cancel is a harmless no-op.
        *mobile.dkg_active.lock().unwrap() = None;
        mobile.frost_cancel_dkg(2);
    }

    // A group or share name that holds a hidden character can display as
    // another account in the switcher, so every name path refuses one while
    // visible non-ASCII stays allowed.
    #[test]
    fn a_name_with_a_hidden_character_is_refused() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();

        for name in [
            "Vault\u{200B}",
            "\u{202E}tluaV",
            "Va\u{061C}ult",
            "\u{FEFF}Vault",
            "Vault\u{E0041}",
            "Vault\u{2028}2",
            "Vault\n",
            "Vault\u{034F}",
            "Vault\u{115F}",
            "Vault\u{180E}",
            "Va\u{3000}ult",
            "Va\u{00A0}ult",
            "\u{E000}Vault",
            "Vault\u{2800}",
            "Vault ",
            " Vault",
            "\u{200D}",
            "\u{200C}\u{FE0F}",
        ] {
            assert!(
                matches!(
                    KeepMobile::validate_share_name(name),
                    Err(KeepMobileError::InvalidShare { .. })
                ),
                "{name:?}"
            );
            assert!(
                matches!(
                    mobile.frost_dkg_begin(name.into()),
                    Err(KeepMobileError::FrostError { .. })
                ),
                "{name:?}"
            );
        }
        assert!(mobile.dkg_subkeys.lock().unwrap().is_empty());

        for name in [
            "Familie Müller",
            "家族の金庫",
            "🔑 Vault",
            "👨\u{200D}👩\u{200D}👧 Family",
            "می\u{200C}خواهم",
            "❤\u{FE0F} Vault",
        ] {
            KeepMobile::validate_share_name(name).unwrap();
            mobile.frost_dkg_begin(name.into()).unwrap();
        }
    }

    #[test]
    fn a_cleaned_name_is_always_a_valid_name() {
        assert_eq!(
            recovered_name("\u{FEFF} Vault\u{E0041}\n", "abcdef0123"),
            "Vault"
        );
        assert_eq!(
            recovered_name("\u{200B}", "abcdef0123"),
            "Recovered abcdef01"
        );
        assert_eq!(
            recovered_name("\u{200B}\u{200D}", "abcdef0123"),
            "Recovered abcdef01"
        );
        assert_eq!(recovered_name("\u{200B}", ""), "Recovered");
        assert_eq!(recovered_name("\u{200B}", "\u{202E}zz"), "Recovered");
        assert_eq!(shown_name("\u{202E}tluaV", &[0xab; 32]), "tluaV");
        assert_eq!(shown_name("\u{200B}", &[0xab; 32]), "Account abababab");
        assert_eq!(shown_name("Familie Müller", &[0xab; 32]), "Familie Müller");
        let long = format!("{}\u{200B}{}", "a".repeat(40), "b".repeat(40));
        assert_eq!(
            recovered_name(&long, "ab").chars().count(),
            MAX_SHARE_NAME_LENGTH
        );
        for name in [
            "\u{202E} x \u{3000}",
            "  ",
            "\u{E000}",
            "\u{200D} \u{FE0F}",
            &long,
        ] {
            for hex in ["abcdef0123", "", "\u{202E}"] {
                KeepMobile::validate_share_name(&recovered_name(name, hex)).unwrap();
            }
        }
    }

    // `frost_dkg_begin` stashes a per-group subkey secret; an abandoned begin
    // (never followed by `frost_run_dkg`) must be discardable so it can't
    // accumulate for the process lifetime (GH #970).
    #[test]
    fn discard_drops_pending_dkg_subkey() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();

        mobile.frost_dkg_begin("group-a".into()).unwrap();
        mobile.frost_dkg_begin("group-b".into()).unwrap();
        assert_eq!(mobile.dkg_subkeys.lock().unwrap().len(), 2);

        // Discarding one abandoned begin drops only that group's subkey.
        mobile.frost_dkg_discard("group-a".into());
        let map = mobile.dkg_subkeys.lock().unwrap();
        assert!(!map.contains_key("group-a"));
        assert!(map.contains_key("group-b"));
        drop(map);

        // Discarding a group with no pending subkey is a harmless no-op.
        mobile.frost_dkg_discard("group-a".into());
        assert_eq!(mobile.dkg_subkeys.lock().unwrap().len(), 1);
    }

    // A preflight failure in `frost_run_dkg` (here: no relay clears TLS pinning,
    // failing before the ceremony starts) must leave the pending subkey stashed
    // so the run can be retried without re-minting — which would otherwise force
    // a fresh roster across every participant.
    #[test]
    fn run_dkg_preflight_failure_retains_pending_subkey() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();

        struct NoopProgress;
        impl dkg::DkgProgressCallback for NoopProgress {
            fn on_progress(&self, _: DkgProgressUpdate) {}
        }

        mobile.frost_dkg_begin("group-a".into()).unwrap();

        // Empty relay set: nothing passes TLS pinning, so `frost_run_dkg` fails
        // in preflight, before any ceremony network I/O.
        let config = DkgConfig {
            group_name: "group-a".into(),
            threshold: 2,
            participants: 3,
            our_index: 1,
            relays: Vec::new(),
            roster: Vec::new(),
        };
        let err = mobile
            .frost_run_dkg(
                config,
                "group-a-share".into(),
                "pass".into(),
                30,
                Arc::new(NoopProgress),
            )
            .expect_err("a run with no verifiable relay must fail in preflight");
        assert!(
            matches!(err, KeepMobileError::NetworkError { .. }),
            "expected a network/transport error, got {err:?}"
        );

        // The subkey survives the failed preflight, so a retry needs no re-mint.
        assert!(mobile.dkg_subkeys.lock().unwrap().contains_key("group-a"));
    }

    // A scanned relay is checked before the certificate probe dials it: one
    // whose userinfo hides another host reaches neither that host nor the
    // proxy, saves no pin, and leaves the subkey for a retry.
    #[test]
    fn a_dkg_relay_with_userinfo_is_refused_before_it_is_dialed_or_pinned() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();

        struct NoopProgress;
        impl dkg::DkgProgressCallback for NoopProgress {
            fn on_progress(&self, _: DkgProgressUpdate) {}
        }

        let proxy = listener.local_addr().unwrap();
        mobile
            .save_proxy_config(ProxyConfigInfo {
                enabled: true,
                port: proxy.port(),
            })
            .unwrap();
        mobile.frost_dkg_begin("group-a".into()).unwrap();
        let config = DkgConfig {
            group_name: "group-a".into(),
            threshold: 2,
            participants: 3,
            our_index: 1,
            relays: vec![
                "wss://relay.example.com".into(),
                "wss://relay.damus.io@evil.example".into(),
            ],
            roster: Vec::new(),
        };
        let err = mobile
            .frost_run_dkg(
                config,
                "group-a-share".into(),
                "pass".into(),
                30,
                Arc::new(NoopProgress),
            )
            .expect_err("a relay URL with userinfo must be refused");
        assert!(
            matches!(err, KeepMobileError::InvalidRelayUrl { .. }),
            "{err:?}"
        );
        assert_eq!(
            listener.accept().map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::WouldBlock),
            "the probe must not reach the proxy for the host the userinfo hides"
        );
        assert!(persistence::load_cert_pins(&mobile.storage)
            .unwrap()
            .unwrap_or_default()
            .is_empty());
        assert!(mobile.dkg_subkeys.lock().unwrap().contains_key("group-a"));

        let too_many = (0..=keep_core::relay::MAX_RELAYS)
            .map(|i| format!("wss://relay{i}.example.com"))
            .collect::<Vec<_>>();
        let err = mobile
            .runtime
            .block_on(mobile.verify_and_pin_relays(&too_many, Some(proxy)))
            .expect_err("more relays than the cap must be refused");
        assert!(
            matches!(err, KeepMobileError::InvalidRelayUrl { .. }),
            "{err:?}"
        );
        assert_eq!(
            listener.accept().map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::WouldBlock),
            "nothing is dialed when the set is over the cap"
        );
    }

    // Relays that cannot be connected to are named as that. One skipped for its
    // pin is not, so the user is not sent to check their connection.
    #[test]
    fn run_dkg_says_when_no_relay_could_be_reached() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();

        struct NoopProgress;
        impl dkg::DkgProgressCallback for NoopProgress {
            fn on_progress(&self, _: DkgProgressUpdate) {}
        }

        // A proxy port nothing listens on, so every dial is refused.
        mobile
            .save_proxy_config(ProxyConfigInfo {
                enabled: true,
                port: 1,
            })
            .unwrap();
        mobile.frost_dkg_begin("group-a".into()).unwrap();
        let run = || {
            let config = DkgConfig {
                group_name: "group-a".into(),
                threshold: 2,
                participants: 3,
                our_index: 1,
                relays: vec![
                    "wss://relay.example.com".into(),
                    "wss://relay2.example.com".into(),
                ],
                roster: Vec::new(),
            };
            mobile
                .frost_run_dkg(
                    config,
                    "group-a-share".into(),
                    "pass".into(),
                    30,
                    Arc::new(NoopProgress),
                )
                .expect_err("no relay is reachable")
        };
        let err = run();
        assert!(
            matches!(err, KeepMobileError::DkgNoRelayReachable),
            "{err:?}"
        );
        assert!(mobile.dkg_subkeys.lock().unwrap().contains_key("group-a"));

        // A pin on record from an earlier run does not make a relay reachable.
        let mut store = persistence::load_pin_store(&mobile.storage).unwrap();
        store.pins.add_pin("relay.example.com".into(), [7; 32]);
        persistence::persist_pin_store(&mobile.storage, &store).unwrap();
        let err = run();
        assert!(
            matches!(err, KeepMobileError::DkgNoRelayReachable),
            "{err:?}"
        );

        // Relays that answer with a TLS session that is refused are reachable,
        // and the pin on record does not let the run start.
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = proxy.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in proxy.incoming() {
                let mut stream = stream.unwrap();
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&[5, 0]);
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]);
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(&[0xff; 64]);
                let _ = stream.read(&mut buf);
            }
        });
        mobile
            .save_proxy_config(ProxyConfigInfo {
                enabled: true,
                port,
            })
            .unwrap();
        let err = run();
        assert!(
            matches!(&err, KeepMobileError::NetworkError { msg } if msg.contains("certificate")),
            "{err:?}"
        );
        assert!(mobile.dkg_subkeys.lock().unwrap().contains_key("group-a"));

        // Nor is a relay skipped for its pin reported as unreachable.
        let mut store = persistence::load_pin_store(&mobile.storage).unwrap();
        store.pins = Default::default();
        store.holds.hosts.insert("relay.example.com".into());
        persistence::persist_pin_store(&mobile.storage, &store).unwrap();
        mobile
            .save_proxy_config(ProxyConfigInfo {
                enabled: true,
                port: 1,
            })
            .unwrap();
        let err = run();
        assert!(
            matches!(err, KeepMobileError::NetworkError { .. }),
            "{err:?}"
        );
    }

    // The pinned transport cannot pin a socket the proxy opens, so a DKG run
    // under strict pinning and a proxy is refused before any relay is dialed.
    #[test]
    fn run_dkg_refuses_strict_pinning_behind_the_proxy() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();

        struct NoopProgress;
        impl dkg::DkgProgressCallback for NoopProgress {
            fn on_progress(&self, _: DkgProgressUpdate) {}
        }

        mobile.set_strict_cert_pinning(true).unwrap();
        mobile
            .save_proxy_config(ProxyConfigInfo {
                enabled: true,
                port: 9050,
            })
            .unwrap();
        mobile.frost_dkg_begin("group-a".into()).unwrap();
        let config = DkgConfig {
            group_name: "group-a".into(),
            threshold: 2,
            participants: 3,
            our_index: 1,
            relays: vec!["wss://relay.example.com".into()],
            roster: Vec::new(),
        };
        let err = mobile
            .frost_run_dkg(
                config,
                "group-a-share".into(),
                "pass".into(),
                30,
                Arc::new(NoopProgress),
            )
            .expect_err("strict pinning behind the proxy must be refused");
        assert!(
            matches!(&err, KeepMobileError::InvalidInput { msg } if msg.contains("Strict certificate pinning")),
            "{err:?}"
        );
        assert!(mobile.dkg_subkeys.lock().unwrap().contains_key("group-a"));
    }

    // A wrong passphrase must not clear the stash: the share stays recoverable.
    #[test]
    fn failed_recovery_retains_stash() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();

        let export = share_export("right-pass", "share");
        stash_passphrase_protected(
            &(storage.clone() as Arc<dyn SecureStorage>),
            &export,
            "share",
            "abc123",
        );

        assert!(mobile.recover_dkg_share(Some("wrong-pass".into())).is_err());
        assert!(
            mobile.pending_dkg_share().unwrap().is_some(),
            "a failed recovery must keep the share recoverable"
        );
    }

    // With nothing stashed, recovery reports there is nothing to do.
    #[test]
    fn recover_without_pending_share_errors() {
        let storage: Arc<dyn SecureStorage> = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage).unwrap();
        assert!(mobile.pending_dkg_share().unwrap().is_none());
        assert!(mobile.recover_dkg_share(Some("pass".into())).is_err());
    }

    // A new DKG run must refuse to start while an earlier share is still pending
    // recovery, so its completion can't overwrite the single-slot stash and lose
    // the earlier share. The reject happens in pre-flight, before any network I/O.
    #[test]
    fn run_dkg_rejected_while_share_pending_recovery() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();

        stash_passphrase_protected(
            &(storage.clone() as Arc<dyn SecureStorage>),
            &share_export("pass", "prior"),
            "prior",
            "abc123",
        );

        struct NoopProgress;
        impl dkg::DkgProgressCallback for NoopProgress {
            fn on_progress(&self, _: DkgProgressUpdate) {}
        }

        let config = DkgConfig {
            group_name: "new-group".into(),
            threshold: 2,
            participants: 3,
            our_index: 1,
            relays: vec!["wss://relay.example".into()],
            roster: Vec::new(),
        };
        let err = mobile
            .frost_run_dkg(
                config,
                "new-share".into(),
                "pass".into(),
                30,
                Arc::new(NoopProgress),
            )
            .expect_err("a new run must be refused while a share is pending recovery");
        assert!(
            matches!(err, KeepMobileError::StorageError { .. }),
            "expected a storage error, got {err:?}"
        );

        // The prior stash is untouched and still recoverable.
        assert!(mobile.pending_dkg_share().unwrap().is_some());
    }

    // A secret left without its marker is swept before a run. One that is still
    // pending, or whose marker cannot be read, is not.
    #[test]
    fn a_run_sweeps_only_a_secret_that_nothing_points_at() {
        struct NoopProgress;
        impl dkg::DkgProgressCallback for NoopProgress {
            fn on_progress(&self, _: DkgProgressUpdate) {}
        }
        for marker in ["missing", "valid", "corrupt"] {
            let storage = Arc::new(FailingShareStorage::default());
            let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();
            stash_passphrase_protected(
                &(storage.clone() as Arc<dyn SecureStorage>),
                &share_export("pass", "prior"),
                "prior",
                "abc123",
            );
            if marker == "missing" {
                *storage.fail_delete_of.lock().unwrap() = Some(DKG_PENDING_SECRET_KEY);
                assert!(mobile.discard_pending_dkg_share().is_err());
                *storage.fail_delete_of.lock().unwrap() = None;
            }
            if marker == "corrupt" {
                *storage
                    .data
                    .lock()
                    .unwrap()
                    .get_mut(DKG_PENDING_MARKER_KEY)
                    .unwrap() = b"not valid json".to_vec();
            }
            let config = DkgConfig {
                group_name: "new-group".into(),
                threshold: 2,
                participants: 3,
                our_index: 1,
                relays: Vec::new(),
                roster: Vec::new(),
            };
            mobile
                .frost_run_dkg(
                    config,
                    "new-share".into(),
                    "pass".into(),
                    30,
                    Arc::new(NoopProgress),
                )
                .expect_err("the run must not start");
            let kept = storage
                .data
                .lock()
                .unwrap()
                .contains_key(DKG_PENDING_SECRET_KEY);
            assert_eq!(kept, marker != "missing", "{marker}");
        }
    }

    // A corrupt stash must surface as an error, not be masked as "nothing
    // pending" — otherwise a live share would look absent and never recover.
    #[test]
    fn unreadable_stash_surfaces_as_error() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();

        storage
            .store_share_by_key(
                DKG_PENDING_MARKER_KEY.into(),
                b"not valid json".to_vec(),
                ShareMetadataInfo {
                    name: "dkg_pending".into(),
                    identifier: 0,
                    threshold: 0,
                    total_shares: 0,
                    group_pubkey: Vec::new(),
                    did_backup: false,
                },
            )
            .unwrap();

        assert!(
            mobile.pending_dkg_share().is_err(),
            "a corrupt stash must not be reported as nothing pending"
        );
    }

    // An unrecoverable stash (its ceremony passphrase is gone, or it is corrupt)
    // must not brick group creation for good: discarding it clears the stash and
    // lets the pending guard pass again. Discard is also idempotent.
    #[test]
    fn discard_clears_unrecoverable_stash() {
        let storage = Arc::new(FailingShareStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();

        // Nothing pending: discard is a no-op that still succeeds.
        mobile.discard_pending_dkg_share().unwrap();

        // A corrupt stash refuses new runs (guard fails closed on load error) and
        // cannot be recovered; without discard the device is stuck here.
        storage
            .store_share_by_key(
                DKG_PENDING_MARKER_KEY.into(),
                b"not valid json".to_vec(),
                ShareMetadataInfo {
                    name: "dkg_pending".into(),
                    identifier: 0,
                    threshold: 0,
                    total_shares: 0,
                    group_pubkey: Vec::new(),
                    did_backup: false,
                },
            )
            .unwrap();
        assert!(mobile.pending_dkg_share().is_err());

        mobile.discard_pending_dkg_share().unwrap();

        // Stash gone: the guard reports nothing pending, so a new run is unblocked.
        assert!(mobile.pending_dkg_share().unwrap().is_none());
    }
}

#[cfg(test)]
mod velocity_fault_tests {
    use super::*;
    use crate::storage::{SecureStorage, ShareMetadataInfo};
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    // Reads of `unreadable` fault rather than report absence, which is the
    // distinction the fix turns on: an absent record is a history of nothing,
    // a faulted one is a history we do not know.
    #[derive(Default)]
    struct FaultingStorage {
        records: StdMutex<HashMap<String, Vec<u8>>>,
        unreadable: StdMutex<Vec<String>>,
        /// Reads of these fault with `InvalidPolicy`, which the storage error
        /// type admits, to pin that a caller does not read meaning into it.
        misreported: StdMutex<Vec<String>>,
        /// Reads of a key fault once it has been read this many times, to
        /// fail a read-back that follows a successful read and write.
        fault_from_read: StdMutex<HashMap<String, usize>>,
        unwritable: StdMutex<Vec<String>>,
        undeletable: StdMutex<Vec<String>>,
        reads: StdMutex<HashMap<String, usize>>,
    }

    impl FaultingStorage {
        /// Fault reads of `key` from the one after the next `after`, counting
        /// from now.
        fn fault_after_reads(&self, key: &str, after: usize) {
            let so_far = self.reads_of(key);
            self.fault_from_read
                .lock()
                .unwrap()
                .insert(key.into(), so_far + after + 1);
        }

        fn fault(&self, key: &str) {
            self.unreadable.lock().unwrap().push(key.into());
        }

        fn misreport(&self, key: &str) {
            self.misreported.lock().unwrap().push(key.into());
        }

        fn fault_write(&self, key: &str) {
            self.unwritable.lock().unwrap().push(key.into());
        }

        fn heal(&self) {
            self.unreadable.lock().unwrap().clear();
            self.unwritable.lock().unwrap().clear();
            self.fault_from_read.lock().unwrap().clear();
        }

        fn heal_delete(&self) {
            self.undeletable.lock().unwrap().clear();
        }

        fn fault_delete(&self, key: &str) {
            self.undeletable.lock().unwrap().push(key.into());
        }

        /// How many reads of `key` the backend has served, for pinning that a
        /// permanent fault is not re-read on every decision.
        fn reads_of(&self, key: &str) -> usize {
            *self.reads.lock().unwrap().get(key).unwrap_or(&0)
        }

        fn plant(&self, key: &str, data: Vec<u8>) {
            self.records.lock().unwrap().insert(key.into(), data);
        }

        fn raw(&self, key: &str) -> Option<Vec<u8>> {
            self.records.lock().unwrap().get(key).cloned()
        }
    }

    impl SecureStorage for FaultingStorage {
        crate::storage::quarantine_unsupported!();
        fn store_share(&self, _: Vec<u8>, _: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            unimplemented!()
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            Err(KeepMobileError::StorageNotFound)
        }
        fn has_share(&self) -> bool {
            false
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            None
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            _: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            if self.unwritable.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::StorageError {
                    msg: "cannot write right now".into(),
                });
            }
            self.records.lock().unwrap().insert(key, data);
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            let reads = {
                let mut reads = self.reads.lock().unwrap();
                let count = reads.entry(key.clone()).or_insert(0);
                *count += 1;
                *count
            };
            if self
                .fault_from_read
                .lock()
                .unwrap()
                .get(&key)
                .is_some_and(|&from| reads >= from)
            {
                return Err(KeepMobileError::StorageError {
                    msg: "cannot decrypt right now".into(),
                });
            }
            if self.unreadable.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::StorageError {
                    msg: "cannot decrypt right now".into(),
                });
            }
            if self.misreported.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::InvalidPolicy {
                    msg: "reported by storage".into(),
                });
            }
            self.records
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .ok_or(KeepMobileError::StorageNotFound)
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            Vec::new()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: vec![],
            }
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            if self.undeletable.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::StorageError {
                    msg: "cannot delete right now".into(),
                });
            }
            self.records.lock().unwrap().remove(&key);
            Ok(())
        }
        fn get_active_share_key(&self) -> Option<String> {
            None
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, _: Option<String>) -> Result<(), KeepMobileError> {
            Ok(())
        }
    }

    // The constructor used to propagate this read fault, and keep-android
    // builds KeepMobile before it assigns anything, so the throw left the app
    // with no account switcher, no import, no export and no kill switch, every
    // launch, because the same read faults every time. Its neighbours in the
    // constructor already degraded instead.
    #[test]
    fn an_unreadable_velocity_record_still_opens_the_app() {
        let storage = Arc::new(FaultingStorage::default());
        storage.fault(VELOCITY_STORAGE_KEY);

        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>)
            .expect("an unreadable velocity record must not stop the app opening");
        assert!(mobile.velocity_lock().unwrap().is_none());
    }

    // Degrading is only safe because the counters stay unknown: recording into
    // them is refused rather than silently starting a fresh history, and
    // clearing them is the deliberate way back.
    #[test]
    fn clearing_the_counters_recovers_from_an_unreadable_record() {
        let storage = Arc::new(FaultingStorage::default());
        storage.fault(VELOCITY_STORAGE_KEY);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        assert!(mobile.record_policy_transaction(1_000).is_err());
        assert!(storage.raw(VELOCITY_STORAGE_KEY).is_none());

        mobile.clear_velocity_tracker().unwrap();

        let stored = storage
            .raw(VELOCITY_STORAGE_KEY)
            .expect("clearing must overwrite the unreadable record");
        assert!(VelocityTracker::from_bytes(&stored).is_ok());
        mobile.record_policy_transaction(1_000).unwrap();
        assert_eq!(
            mobile
                .velocity_lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .daily_total(),
            1_000
        );
    }
    // The recovery path must not half-complete. A Keystore that cannot decrypt
    // the record is the same fault class as one that cannot write it, so these
    // two arrive together: if clearing flipped the counters to known-empty and
    // then failed to persist, the refusal would be lifted for the rest of the
    // process against a history that is still unknown, which is the fail-open
    // the refusal exists to close, reached through its own recovery.
    #[test]
    fn a_clear_that_cannot_be_persisted_leaves_the_counters_unknown() {
        let storage = Arc::new(FaultingStorage::default());
        storage.fault(VELOCITY_STORAGE_KEY);
        storage.fault_write(VELOCITY_STORAGE_KEY);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        assert!(mobile.clear_velocity_tracker().is_err());
        assert!(
            mobile.velocity_lock().unwrap().is_none(),
            "a failed clear must not leave the counters reading as empty"
        );
    }
    // A Keystore decrypt failure can be transient with the record intact, so
    // the refusal must not outlast its cause and must not cost the history to
    // leave. The retry recovers the real counters, which clearing cannot.
    #[test]
    fn counters_that_become_readable_again_are_the_real_ones() {
        let storage = Arc::new(FaultingStorage::default());
        let mut seeded = VelocityTracker::new();
        seeded.record(5_000);
        storage.plant(VELOCITY_STORAGE_KEY, seeded.to_bytes().unwrap());
        storage.fault(VELOCITY_STORAGE_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(mobile.velocity_lock().unwrap().is_none());

        storage.heal();
        mobile
            .evaluate_policy(
                TransactionContext {
                    amount_sats: 1,
                    fee_sats: 1,
                    destinations: vec![],
                    has_unknown_destination: false,
                },
                None,
            )
            .unwrap();

        assert_eq!(
            mobile
                .velocity_lock()
                .unwrap()
                .as_ref()
                .expect("a readable record must be adopted")
                .daily_total(),
            5_000,
            "the recovered history must be the stored one, not an empty one"
        );
    }
    use crate::policy::{
        create_test_bundle, create_test_bundle_at, create_test_bundle_with, PolicyRules,
        MAX_POLICY_AGE_SECS, MAX_POLICY_FUTURE_SECS, POLICY_VERSION,
    };
    use chrono::Utc;

    fn plant_policy(storage: &FaultingStorage, rules: &PolicyRules, trust_warden: bool) -> Vec<u8> {
        plant_signed_policy(storage, rules, trust_warden)
            .1
            .warden_pubkey
            .to_vec()
    }

    fn new_warden() -> k256::schnorr::SigningKey {
        k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng)
    }

    fn pubkey_of(key: &k256::schnorr::SigningKey) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&key.verifying_key().to_bytes());
        out
    }

    /// `plant_policy`, keeping the warden's signing key so a test can sign the
    /// authorizations that removing the policy or changing wardens now needs.
    fn plant_signed_policy(
        storage: &FaultingStorage,
        rules: &PolicyRules,
        trust_warden: bool,
    ) -> (k256::schnorr::SigningKey, crate::policy::PolicyBundle) {
        let key = new_warden();
        let bundle = create_test_bundle_with(&key, rules, Utc::now().timestamp() as u64);
        storage.plant(
            POLICY_STORAGE_KEY,
            serde_json::to_vec(&bundle).expect("serialize policy"),
        );
        if trust_warden {
            storage.plant(
                TRUSTED_WARDENS_KEY,
                serde_json::to_vec(&vec![hex::encode(bundle.warden_pubkey)])
                    .expect("serialize wardens"),
            );
        }
        (key, bundle)
    }

    /// The device id and epoch the next authorization has to name.
    fn governance(mobile: &KeepMobile) -> ([u8; 32], u64) {
        let governance = mobile.warden_governance().unwrap();
        let device = hex::decode(governance.device_id)
            .unwrap()
            .try_into()
            .unwrap();
        (device, governance.epoch)
    }

    /// A revocation of `subject`, signed by `key` at the device's current epoch.
    fn revocation(
        mobile: &KeepMobile,
        key: &k256::schnorr::SigningKey,
        subject: &[u8; 32],
    ) -> String {
        let (device, epoch) = governance(mobile);
        crate::warden_auth::sign_authorization(
            key,
            crate::warden_auth::WardenAction::RevokePolicy,
            subject,
            &device,
            epoch,
        )
    }

    /// An authorization from `key` to add or remove `warden`, at the current
    /// epoch.
    fn warden_change(
        mobile: &KeepMobile,
        key: &k256::schnorr::SigningKey,
        action: crate::warden_auth::WardenAction,
        warden: &[u8; 32],
    ) -> String {
        let (device, epoch) = governance(mobile);
        crate::warden_auth::sign_authorization(key, action, warden, &device, epoch)
    }

    fn a_spend() -> TransactionContext {
        TransactionContext {
            amount_sats: 1,
            fee_sats: 1,
            destinations: vec![],
            has_unknown_destination: false,
        }
    }

    fn plant_bundle(storage: &FaultingStorage, bundle: &crate::policy::PolicyBundle) {
        storage.plant(
            POLICY_STORAGE_KEY,
            serde_json::to_vec(bundle).expect("serialize policy"),
        );
    }

    fn status_of(storage: &Arc<FaultingStorage>) -> PolicyStatus {
        KeepMobile::new(Arc::clone(storage) as Arc<dyn SecureStorage>)
            .unwrap()
            .policy_status(None)
            .unwrap()
    }

    /// Two policies from one warden, the older first installed and the newer
    /// imported over it, on a device that now holds the newer.
    fn older_then_newer() -> (
        Arc<FaultingStorage>,
        KeepMobile,
        k256::schnorr::SigningKey,
        crate::policy::PolicyBundle,
        crate::policy::PolicyBundle,
    ) {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        let older = create_test_bundle_with(&warden, &PolicyRules::default(), now - 120);
        plant_bundle(&storage, &older);
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(older.warden_pubkey)]).expect("serialize wardens"),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let newer = create_test_bundle_with(&warden, &capped_rules(), now - 60);
        mobile.import_policy(hex::encode(newer.to_bytes())).unwrap();
        (storage, mobile, warden, older, newer)
    }

    // A record rolled back to an older warden-signed bundle verifies and is in
    // date, so it would load with its older rules; the mark kept outside it is
    // what refuses it. The current policy then installs over it again.
    #[test]
    fn a_policy_rolled_back_to_an_older_signed_bundle_is_refused() {
        let (storage, _, _, older, newer) = older_then_newer();
        plant_bundle(&storage, &older);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Superseded
            }
        ));
        assert!(matches!(
            reopened.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
        reopened
            .import_policy(hex::encode(newer.to_bytes()))
            .expect("the current policy installs over the rolled-back record");
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    // A bundle of the same second with other contents is not the one accepted.
    #[test]
    fn a_policy_of_the_same_second_with_other_rules_is_refused() {
        let (storage, _, warden, _, newer) = older_then_newer();
        let twin = create_test_bundle_with(&warden, &PolicyRules::default(), newer.created_at);
        assert_ne!(twin.policy_hash, newer.policy_hash);
        plant_bundle(&storage, &twin);
        assert!(matches!(
            status_of(&storage),
            PolicyStatus::Faulted {
                fault: PolicyFault::Superseded
            }
        ));
    }

    // With the policy revoked nothing is enforced, so any bundle is stricter
    // than that and the mark protects nothing: it is cleared with the policy,
    // so one pushed ahead cannot refuse correctly dated installs.
    #[test]
    fn revoking_the_policy_clears_the_mark() {
        let (storage, mobile, warden, older, newer) = older_then_newer();
        assert!(storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).is_some());
        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &newer.digest())))
            .unwrap();
        assert!(storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).is_none());
        mobile
            .import_policy(hex::encode(older.to_bytes()))
            .expect("with no policy, an older bundle is still stricter than none");
    }

    // A mark that will not read cannot say how old the stored policy is, so
    // the policy refuses, and is read again in case the fault clears.
    #[test]
    fn an_unreadable_mark_refuses_the_stored_policy() {
        let (storage, _, _, _, _) = older_then_newer();
        storage.fault(POLICY_HIGH_WATER_STORAGE_KEY);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unreadable
            }
        ));
        storage.heal();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    // A mark that cannot be written refuses the import, rather than installing
    // the bundle with the mark left behind it.
    #[test]
    fn a_mark_that_cannot_be_raised_refuses_the_import() {
        let (storage, mobile, warden, _, newer) = older_then_newer();
        storage.fault_write(POLICY_HIGH_WATER_STORAGE_KEY);
        let newest =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        assert!(matches!(
            mobile.import_policy(hex::encode(newest.to_bytes())),
            Err(KeepMobileError::StorageError { .. })
        ));
        storage.heal();
        assert_eq!(
            storage.raw(POLICY_STORAGE_KEY).unwrap(),
            serde_json::to_vec(&newer).unwrap(),
            "the stored policy stays"
        );
        let kept: crate::persistence::PolicyHighWater =
            serde_json::from_slice(&storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).unwrap()).unwrap();
        assert_eq!(kept, crate::persistence::PolicyHighWater::of(&newer));
    }

    // The mark rises before the record is written, so a failed write leaves
    // the older policy stored behind the mark: it refuses, and the import
    // succeeds when retried.
    #[test]
    fn a_policy_that_failed_to_store_refuses_until_imported_again() {
        let (storage, mobile, warden, _, _) = older_then_newer();
        storage.fault_write(POLICY_STORAGE_KEY);
        let newest =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        assert!(mobile
            .import_policy(hex::encode(newest.to_bytes()))
            .is_err());
        storage.heal();
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Superseded
            }
        ));
        reopened
            .import_policy(hex::encode(newest.to_bytes()))
            .expect("the retried import installs");
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    // A revocation deletes the mark before the record, so a mark that will
    // not delete fails it with the policy still stored and enforced, and a
    // fresh revocation removes it once storage recovers.
    #[test]
    fn a_revocation_whose_mark_will_not_delete_leaves_the_policy_in_force() {
        let (storage, mobile, warden, _, newer) = older_then_newer();
        storage.fault_delete(POLICY_HIGH_WATER_STORAGE_KEY);
        assert!(mobile
            .delete_policy(Some(revocation(&mobile, &warden, &newer.digest())))
            .is_err());
        assert!(storage.raw(POLICY_STORAGE_KEY).is_some());
        assert!(matches!(status_of(&storage), PolicyStatus::Active { .. }));
        storage.heal_delete();
        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &newer.digest())))
            .unwrap();
        assert!(matches!(status_of(&storage), PolicyStatus::NotConfigured));
    }

    // A record that will not delete after the mark did gets its mark back at
    // once, so a rollback of the record before the next load is still seen.
    #[test]
    fn a_revocation_whose_record_will_not_delete_keeps_the_mark() {
        let (storage, mobile, warden, older, newer) = older_then_newer();
        storage.fault_delete(POLICY_STORAGE_KEY);
        assert!(mobile
            .delete_policy(Some(revocation(&mobile, &warden, &newer.digest())))
            .is_err());
        let kept: crate::persistence::PolicyHighWater =
            serde_json::from_slice(&storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).unwrap()).unwrap();
        assert_eq!(kept, crate::persistence::PolicyHighWater::of(&newer));
        plant_bundle(&storage, &older);
        assert!(matches!(
            status_of(&storage),
            PolicyStatus::Faulted {
                fault: PolicyFault::Superseded
            }
        ));
    }

    fn remove_policy_record(storage: &Arc<FaultingStorage>) {
        storage
            .delete_share_by_key(POLICY_STORAGE_KEY.into())
            .unwrap();
    }

    // Deleting the record outside a revocation leaves the mark, which says a
    // policy was accepted here, so the device refuses rather than running
    // with no rules.
    #[test]
    fn a_deleted_policy_record_refuses_instead_of_lifting_the_policy() {
        let (storage, _, _, _, _) = older_then_newer();
        remove_policy_record(&storage);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Missing
            }
        ));
        assert!(matches!(
            reopened.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    // The mark stands in for the missing baseline: the policy accepted here
    // installs again, and an older one is refused.
    #[test]
    fn the_accepted_policy_installs_over_a_missing_record_and_an_older_one_does_not() {
        let (storage, _, _, older, newer) = older_then_newer();
        remove_policy_record(&storage);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let err = reopened
            .import_policy(hex::encode(older.to_bytes()))
            .expect_err("an older bundle is refused over a missing record");
        assert!(matches!(err, KeepMobileError::InvalidPolicy { .. }));
        reopened
            .import_policy(hex::encode(newer.to_bytes()))
            .expect("the accepted policy installs again");
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    // Clearing the mark left by a deleted record takes a trusted warden's
    // revocation, named by the fixed subject since no record is there.
    #[test]
    fn a_missing_record_is_cleared_only_by_a_revocation() {
        let (storage, _, warden, older, _) = older_then_newer();
        remove_policy_record(&storage);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let err = reopened
            .delete_policy(None)
            .expect_err("no revocation, no clearing");
        assert!(matches!(err, KeepMobileError::InvalidPolicy { .. }));
        assert!(storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).is_some());
        reopened
            .delete_policy(Some(revocation(
                &reopened,
                &warden,
                &crate::warden_auth::unreadable_policy_subject(),
            )))
            .unwrap();
        assert!(storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).is_none());
        assert!(matches!(status_of(&storage), PolicyStatus::NotConfigured));
        reopened
            .import_policy(hex::encode(older.to_bytes()))
            .expect("with the policy revoked, any bundle installs");
    }

    // A corrupt mark with no record still says a policy was accepted here.
    #[test]
    fn a_corrupt_mark_with_no_record_refuses_as_missing() {
        let (storage, _, _, _, _) = older_then_newer();
        remove_policy_record(&storage);
        storage.plant(POLICY_HIGH_WATER_STORAGE_KEY, b"not json".to_vec());
        assert!(matches!(
            status_of(&storage),
            PolicyStatus::Faulted {
                fault: PolicyFault::Missing
            }
        ));
    }

    // A mark that will not read with no record cannot say whether a policy was
    // accepted, so it refuses and is read again.
    #[test]
    fn an_unreadable_mark_with_no_record_refuses_until_it_reads() {
        let (storage, _, _, _, _) = older_then_newer();
        remove_policy_record(&storage);
        storage.fault(POLICY_HIGH_WATER_STORAGE_KEY);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unreadable
            }
        ));
        storage.heal();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Missing
            }
        ));
    }

    // With the wardens record deleted beside the policy record, the mark still
    // says a policy was accepted here, so the first warden added is not taken
    // as a fresh device's: the set cannot be rebuilt and the device is wiped.
    #[test]
    fn a_missing_record_does_not_let_a_first_warden_in() {
        let (storage, _, _, _, _) = older_then_newer();
        remove_policy_record(&storage);
        storage
            .delete_share_by_key(TRUSTED_WARDENS_KEY.into())
            .unwrap();
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let intruder = new_warden();
        assert!(reopened
            .add_trusted_warden(hex::encode(pubkey_of(&intruder)), None)
            .is_err());
        assert!(storage.raw(TRUSTED_WARDENS_KEY).is_none());
        assert!(matches!(
            reopened.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    // Nor when an empty wardens record from before any warden was trusted is
    // put back: the set reads, and the mark still refuses the bootstrap.
    #[test]
    fn a_missing_record_beside_an_empty_wardens_record_does_not_let_a_first_warden_in() {
        let (storage, _, _, _, _) = older_then_newer();
        remove_policy_record(&storage);
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&Vec::<String>::new()).expect("serialize wardens"),
        );
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let intruder = new_warden();
        assert!(reopened
            .add_trusted_warden(hex::encode(pubkey_of(&intruder)), None)
            .is_err());
        assert!(reopened.list_trusted_wardens().unwrap().is_empty());
    }

    // The last warden stays while a policy is held, and a missing record is
    // still one held.
    #[test]
    fn the_last_warden_stays_while_the_record_is_missing() {
        let (storage, _, warden, _, _) = older_then_newer();
        remove_policy_record(&storage);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let me = pubkey_of(&warden);
        let remove = warden_change(
            &reopened,
            &warden,
            crate::warden_auth::WardenAction::RemoveWarden,
            &me,
        );
        assert!(reopened
            .remove_trusted_warden(hex::encode(me), remove)
            .is_err());
        assert_eq!(reopened.list_trusted_wardens().unwrap().len(), 1);
    }

    // A time floor that cannot be written at startup leaves the policy out of
    // memory; with the record missing and the mark present that has to refuse,
    // not read as a device with no policy.
    #[test]
    fn a_floor_fault_at_startup_with_the_record_missing_refuses() {
        let (storage, _, _, _, _) = older_then_newer();
        remove_policy_record(&storage);
        storage
            .delete_share_by_key(CLOCK_FLOOR_STORAGE_KEY.into())
            .ok();
        storage.fault_write(CLOCK_FLOOR_STORAGE_KEY);
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.evaluate_policy(a_spend(), None),
            Ok(PolicyDecision::Deny { .. })
        ));
    }

    // A corrupt floor is replaced at startup only on a device with no policy;
    // a missing record with the mark present is not one.
    #[test]
    fn a_corrupt_floor_is_not_replaced_while_the_record_is_missing() {
        let (storage, _, _, _, _) = older_then_newer();
        remove_policy_record(&storage);
        storage.plant(CLOCK_FLOOR_STORAGE_KEY, b"not json".to_vec());
        let _reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert_eq!(
            storage.raw(CLOCK_FLOOR_STORAGE_KEY).unwrap(),
            b"not json".to_vec()
        );
    }

    // An instance that loaded no policy does not replace a corrupt mark left
    // beside a missing record, which would admit any bundle.
    #[test]
    fn a_corrupt_mark_beside_a_missing_record_is_not_replaced_by_a_stale_instance() {
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden))]).expect("serialize wardens"),
        );
        let stale = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        storage.plant(POLICY_HIGH_WATER_STORAGE_KEY, b"not json".to_vec());
        let bundle =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        assert!(stale.import_policy(hex::encode(bundle.to_bytes())).is_err());
        assert_eq!(
            storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).unwrap(),
            b"not json".to_vec()
        );
    }

    #[test]
    fn a_signed_policy_with_an_unknown_rule_is_refused_at_import() {
        use sha2::Digest;
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden))]).expect("serialize wardens"),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let now = Utc::now().timestamp() as u64;
        for rules_json in [
            r#"{"max_ammount":1000}"#,
            r#"{"allowed_hours":{"start":9,"end":17,"tz":"local"}}"#,
        ] {
            let mut bundle = create_test_bundle_with(&warden, &PolicyRules::default(), now);
            bundle.rules_json = rules_json.to_string();
            bundle.policy_hash = sha2::Sha256::digest(rules_json.as_bytes()).into();
            crate::policy::resign_test_bundle(&warden, &mut bundle);
            assert!(
                matches!(
                    mobile.import_policy(hex::encode(bundle.to_bytes())),
                    Err(KeepMobileError::InvalidPolicy { .. })
                ),
                "{rules_json} must not install as a policy that enforces nothing"
            );
        }
        assert!(!storage
            .records
            .lock()
            .unwrap()
            .contains_key(POLICY_STORAGE_KEY));
        let bundle = create_test_bundle_with(&warden, &capped_rules(), now);
        mobile
            .import_policy(hex::encode(bundle.to_bytes()))
            .expect("known rules install");
    }

    // A bundle stored before unknown keys were refused still loads, and has to
    // refuse rather than hand the caller an error to interpret.
    #[test]
    fn a_stored_policy_whose_rules_do_not_parse_refuses_every_spend() {
        use sha2::Digest;
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden))]).expect("serialize wardens"),
        );
        let rules_json = r#"{"max_ammount":1000}"#;
        let mut bundle = create_test_bundle_with(
            &warden,
            &PolicyRules::default(),
            Utc::now().timestamp() as u64,
        );
        bundle.rules_json = rules_json.to_string();
        bundle.policy_hash = sha2::Sha256::digest(rules_json.as_bytes()).into();
        crate::policy::resign_test_bundle(&warden, &mut bundle);
        plant_bundle(&storage, &bundle);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        match mobile.evaluate_policy(a_spend(), None).unwrap() {
            PolicyDecision::Deny { reason } => assert!(!reason.contains("max_ammount")),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    // A first install whose record failed to store after the mark rose leaves
    // a mark with no record, which refuses until the import is retried.
    #[test]
    fn a_first_install_that_failed_to_store_refuses_until_imported_again() {
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden))]).expect("serialize wardens"),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let bundle =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        storage.fault_write(POLICY_STORAGE_KEY);
        assert!(mobile
            .import_policy(hex::encode(bundle.to_bytes()))
            .is_err());
        storage.heal();
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Missing
            }
        ));
        reopened
            .import_policy(hex::encode(bundle.to_bytes()))
            .expect("the retried import installs");
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    // A bundle dated ahead of the clock is no evidence of age, so loading it
    // does not raise the mark, which would refuse every correctly dated
    // replacement.
    #[test]
    fn a_future_dated_policy_does_not_raise_the_mark() {
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        let ahead = create_test_bundle_with(
            &warden,
            &capped_rules(),
            Utc::now().timestamp() as u64 + MAX_POLICY_FUTURE_SECS + 3600,
        );
        plant_bundle(&storage, &ahead);
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(ahead.warden_pubkey)]).expect("serialize wardens"),
        );
        assert!(matches!(
            status_of(&storage),
            PolicyStatus::Faulted {
                fault: PolicyFault::NotYetValid
            }
        ));
        assert!(storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).is_none());
    }

    // A mark that will not read says nothing about whether a policy was
    // accepted, so an install is refused over it; a revocation clears it, so
    // one that never reads again does not refuse every install for good.
    #[test]
    fn an_unreadable_mark_with_no_record_is_cleared_by_a_revocation() {
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden))]).expect("serialize wardens"),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        storage.plant(POLICY_HIGH_WATER_STORAGE_KEY, b"{}".to_vec());
        storage.fault(POLICY_HIGH_WATER_STORAGE_KEY);
        let bundle =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        assert!(mobile
            .import_policy(hex::encode(bundle.to_bytes()))
            .is_err());
        assert!(mobile.delete_policy(None).is_err());
        mobile
            .delete_policy(Some(revocation(
                &mobile,
                &warden,
                &crate::warden_auth::unreadable_policy_subject(),
            )))
            .unwrap();
        storage.heal();
        mobile
            .import_policy(hex::encode(bundle.to_bytes()))
            .expect("with the mark cleared, the install goes ahead");
        let kept: crate::persistence::PolicyHighWater =
            serde_json::from_slice(&storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).unwrap()).unwrap();
        assert_eq!(kept, crate::persistence::PolicyHighWater::of(&bundle));
    }

    // An instance that has not loaded a policy another one stored does not take
    // its own empty memory for "nothing depends on the mark": an unreadable
    // mark still refuses, so an older bundle cannot replace the stored one.
    #[test]
    fn an_unreadable_mark_is_not_replaced_over_a_policy_another_instance_stored() {
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden))]).expect("serialize wardens"),
        );
        let stale = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let now = Utc::now().timestamp() as u64;
        let newer = create_test_bundle_with(&warden, &capped_rules(), now - 60);
        plant_bundle(&storage, &newer);
        storage.fault(POLICY_HIGH_WATER_STORAGE_KEY);
        let older = create_test_bundle_with(&warden, &PolicyRules::default(), now - 120);
        assert!(stale.import_policy(hex::encode(older.to_bytes())).is_err());
        assert_eq!(
            storage.raw(POLICY_STORAGE_KEY).unwrap(),
            serde_json::to_vec(&newer).unwrap(),
            "the stored policy stays"
        );
    }

    // A policy stored before the mark existed loads as before and sets it.
    #[test]
    fn a_policy_stored_before_the_mark_loads_and_sets_it() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        assert!(storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).is_none());
        assert!(matches!(status_of(&storage), PolicyStatus::Active { .. }));
        assert!(storage.raw(POLICY_HIGH_WATER_STORAGE_KEY).is_some());
    }

    // A corrupt mark says nothing about age, so a stored policy refuses on it;
    // with the policy revoked nothing depends on it and an import replaces it.
    #[test]
    fn a_corrupt_mark_refuses_until_no_policy_depends_on_it() {
        let (storage, _, warden, _, newer) = older_then_newer();
        storage.plant(POLICY_HIGH_WATER_STORAGE_KEY, b"not json".to_vec());
        let reopened = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Superseded
            }
        ));
        reopened
            .delete_policy(Some(revocation(&reopened, &warden, &newer.digest())))
            .unwrap();
        let later =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        reopened
            .import_policy(hex::encode(later.to_bytes()))
            .expect("with no policy depending on it, the mark is replaced");
        assert!(matches!(
            reopened.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    fn capped_rules() -> PolicyRules {
        PolicyRules {
            max_amount: Some(100_000),
            ..Default::default()
        }
    }

    /// The headline case, through the real load. One flipped byte in the stored
    /// record used to leave the evaluator holding no policy, which allowed
    /// everything; a policy whose own tamper evidence disarms the policy is
    /// worse than no policy, because the result reads like configuration.
    ///
    /// Deliberately asserts only that it faults. Where the flipped byte lands
    /// decides whether the record stops parsing or survives and fails the
    /// signature, and that moves with the generated key, so the arm is pinned
    /// by `a_record_whose_rules_were_edited_faults_as_unverified` and
    /// `an_unparseable_record_is_not_re_read_on_every_decision` instead. What
    /// this one is for is the broad property: any corruption refuses.
    #[test]
    fn a_tampered_policy_record_refuses_instead_of_vanishing() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);

        let mut tampered = storage.raw(POLICY_STORAGE_KEY).expect("planted");
        let at = tampered.len() / 2;
        tampered[at] ^= 0x01;
        storage.plant(POLICY_STORAGE_KEY, tampered);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let PolicyDecision::Deny { reason } = mobile.evaluate_policy(a_spend(), None).unwrap()
        else {
            panic!("a tampered policy record must refuse, not allow everything");
        };
        assert!(reason.contains("policy"), "{reason}");
        assert!(
            matches!(
                mobile.policy_status(None).unwrap(),
                PolicyStatus::Faulted { .. }
            ),
            "the refusal has to be explainable, so it must not report as unconfigured"
        );
        assert!(mobile.get_policy_info(None).is_none());
    }

    /// A verified record still works, so the refusals above cannot be a policy
    /// engine that simply says no.
    #[test]
    fn a_verified_policy_record_is_enforced() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
        assert_eq!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Allow
        );
        let over = TransactionContext {
            amount_sats: 200_000,
            ..a_spend()
        };
        assert!(matches!(
            mobile.evaluate_policy(over, None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// No record at all is the one state that means there are no rules.
    #[test]
    fn no_policy_record_allows() {
        let storage = Arc::new(FaultingStorage::default());
        let mobile = KeepMobile::new(storage as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
        assert_eq!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Allow
        );
    }

    /// An unreadable record is retried, because a Keystore decrypt fault can be
    /// transient with the record intact. Until it reads it refuses, and when it
    /// reads the real rules come back rather than the policy being discarded.
    #[test]
    fn an_unreadable_policy_record_refuses_and_then_recovers() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        storage.fault(POLICY_STORAGE_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unreadable
            }
        ));
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));

        storage.heal();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
        assert_eq!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Allow
        );
    }

    /// A wardens record lost beside a stored policy, as a power loss can do to
    /// one file and not the other, is rebuilt from the policy's signer. The
    /// policy stays in force rather than refusing until a wipe, and the new
    /// device id leaves nothing signed before the loss usable.
    #[test]
    fn a_lost_wardens_record_is_restored_from_the_policy_signer() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let before = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let (device_before, _) = governance(&before);
        let held = revocation(&before, &warden, &bundle.digest());
        assert!(!before.warden_governance().unwrap().restored);
        storage.records.lock().unwrap().remove(TRUSTED_WARDENS_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
        assert_eq!(
            mobile.list_trusted_wardens().unwrap(),
            vec![hex::encode(bundle.warden_pubkey)]
        );
        let (device, epoch) = governance(&mobile);
        assert_ne!(device, device_before);
        assert_eq!(epoch, 0);
        assert!(mobile.warden_governance().unwrap().restored);

        let relaunched = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert_eq!(governance(&relaunched), (device, 0));
        assert!(relaunched.warden_governance().unwrap().restored);

        assert!(mobile.delete_policy(Some(held)).is_err());
        let fresh = revocation(&mobile, &warden, &bundle.digest());
        mobile.delete_policy(Some(fresh)).unwrap();
        assert!(!mobile.warden_governance().unwrap().restored);
    }

    /// A policy that does not verify names no signer, so a lost wardens record
    /// beside one is not rebuilt, and not replaced by an empty set either,
    /// which would leave the policy with nothing able to revoke it.
    #[test]
    fn a_lost_wardens_record_beside_an_unverified_policy_stays_refused() {
        let storage = Arc::new(FaultingStorage::default());
        plant_signed_policy(&storage, &capped_rules(), false);
        let text = String::from_utf8(storage.raw(POLICY_STORAGE_KEY).unwrap()).unwrap();
        let edited = text.replace("100000", "900000");
        assert_ne!(edited, text, "the fixture must contain the cap to edit");
        storage.plant(POLICY_STORAGE_KEY, edited.into_bytes());

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted { .. }
        ));
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
        assert!(mobile.warden_governance().is_err());
        assert!(storage.raw(TRUSTED_WARDENS_KEY).is_none());
    }

    /// The lockout this refusal could otherwise cause has a way out that keeps
    /// the rules: trust the signer and the stored bundle verifies again. This is
    /// the warden-rotation path, and it is why refusing an unattributable policy
    /// does not require throwing it away.
    #[test]
    fn trusting_the_warden_brings_the_stored_policy_back_into_force() {
        // A key rotation: the policy is signed by a new key the device does not
        // trust yet, and the warden it does trust authorizes that key.
        let storage = Arc::new(FaultingStorage::default());
        let (_rotated, bundle) = plant_signed_policy(&storage, &capped_rules(), false);
        let trusted = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&trusted))]).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted { .. }
        ));

        let add = warden_change(
            &mobile,
            &trusted,
            crate::warden_auth::WardenAction::AddWarden,
            &bundle.warden_pubkey,
        );
        mobile
            .add_trusted_warden(hex::encode(bundle.warden_pubkey), Some(add))
            .unwrap();

        assert!(
            matches!(
                mobile.policy_status(None).unwrap(),
                PolicyStatus::Active { .. }
            ),
            "trusting the signer must re-run the stored policy, not leave it faulted"
        );
        let over = TransactionContext {
            amount_sats: 200_000,
            ..a_spend()
        };
        assert!(matches!(
            mobile.evaluate_policy(over, None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// Installing over a record that cannot be checked against would hand a
    /// rollback to anyone able to corrupt storage: the downgrade check compares
    /// against the policy in force, and a faulted record has none, so an older
    /// bundle carrying a real warden signature would install cleanly.
    #[test]
    fn a_policy_cannot_be_installed_over_one_that_will_not_verify() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        storage.fault(POLICY_STORAGE_KEY);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let replacement = create_test_bundle(&PolicyRules::default());
        let hex_bundle = hex::encode(replacement.to_bytes());
        let err = mobile
            .import_policy(hex_bundle)
            .expect_err("installing over an unverifiable record must be refused");
        // `InvalidPolicy`'s Display drops `msg`, so the reason is only in the
        // field a caller destructures.
        let KeepMobileError::InvalidPolicy { msg } = err else {
            panic!("expected the install to be refused for the fault, got {err:?}");
        };
        assert!(msg.contains("revoke the stored policy first"), "{msg}");

        // While the record will not read, nothing can say it is that bundle,
        // so a revocation naming its digest does not apply. The fault is never
        // healed here: a record whose key alias was invalidated never reads
        // again, and the warden's revocation of an unreadable policy has to be
        // the way out of it.
        assert!(mobile
            .delete_policy(Some(revocation(&mobile, &warden, &bundle.digest())))
            .is_err());
        assert!(mobile.delete_policy(None).is_err());
        mobile
            .delete_policy(Some(revocation(
                &mobile,
                &warden,
                &crate::warden_auth::unreadable_policy_subject(),
            )))
            .unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
    }
    /// An unreadable wardens record leaves a stored bundle unattributable on a
    /// fresh evaluator, which is a refusal and not an absence.
    #[test]
    fn an_unreadable_wardens_record_refuses_a_stored_policy() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        storage.fault(TRUSTED_WARDENS_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unverified
            }
        ));
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// The warden set survives a record that cannot be read back after a
    /// change. Without that, adding a warden would persist it and then lose it
    /// on the very reload meant to put the policy back in force, so the
    /// rotation would fail exactly when storage is already misbehaving.
    #[test]
    fn adding_a_warden_survives_a_wardens_record_that_cannot_be_read_back() {
        let storage = Arc::new(FaultingStorage::default());
        let (_rotated, bundle) = plant_signed_policy(&storage, &capped_rules(), false);
        let trusted = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&trusted))]).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted { .. }
        ));

        let add = warden_change(
            &mobile,
            &trusted,
            crate::warden_auth::WardenAction::AddWarden,
            &bundle.warden_pubkey,
        );
        // The change reads the record once to check the epoch; the read-back
        // in the reload that follows the write is the one that fails.
        storage.fault_after_reads(TRUSTED_WARDENS_KEY, 1);
        let reads_before = storage.reads_of(TRUSTED_WARDENS_KEY);
        mobile
            .add_trusted_warden(hex::encode(bundle.warden_pubkey), Some(add))
            .unwrap();
        assert_eq!(
            storage.reads_of(TRUSTED_WARDENS_KEY),
            reads_before + 2,
            "the read-back must actually have been attempted and failed"
        );

        assert!(
            matches!(
                mobile.policy_status(None).unwrap(),
                PolicyStatus::Active { .. }
            ),
            "the warden just added must not be dropped by the reload that follows it"
        );
        let mut listed = mobile.list_trusted_wardens().unwrap();
        listed.sort();
        let mut expected = vec![
            hex::encode(pubkey_of(&trusted)),
            hex::encode(bundle.warden_pubkey),
        ];
        expected.sort();
        assert_eq!(listed, expected);
    }

    /// A change to the wardens is refused while their record cannot be read,
    /// because the epoch that stops an authorization being replayed lives in
    /// that record, and without it there is no saying whether this one was
    /// already used.
    #[test]
    fn changing_wardens_is_refused_while_their_record_cannot_be_read() {
        let storage = Arc::new(FaultingStorage::default());
        let (_rotated, bundle) = plant_signed_policy(&storage, &capped_rules(), false);
        let trusted = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&trusted))]).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let add = warden_change(
            &mobile,
            &trusted,
            crate::warden_auth::WardenAction::AddWarden,
            &bundle.warden_pubkey,
        );

        storage.fault(TRUSTED_WARDENS_KEY);
        assert!(mobile
            .add_trusted_warden(hex::encode(bundle.warden_pubkey), Some(add))
            .is_err());
    }
    /// Deterministic, unlike flipping a byte at the record's midpoint: a byte
    /// inside `rules_json` always survives parsing and always breaks the hash,
    /// so this pins the arm and not merely that something faulted.
    #[test]
    fn a_record_whose_rules_were_edited_faults_as_unverified() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);

        let raw = storage.raw(POLICY_STORAGE_KEY).expect("planted");
        let text = String::from_utf8(raw).expect("json");
        let edited = text.replace("100000", "900000");
        assert_ne!(edited, text, "the fixture must contain the cap to edit");
        storage.plant(POLICY_STORAGE_KEY, edited.into_bytes());

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unverified
            }
        ));
        let over = TransactionContext {
            amount_sats: 500_000,
            ..a_spend()
        };
        assert!(
            matches!(
                mobile.evaluate_policy(over, None).unwrap(),
                PolicyDecision::Deny { .. }
            ),
            "the raised cap must not take effect, and the record must not read as no policy"
        );
    }

    /// A record that will not parse will not parse next time either, so it must
    /// not be the retryable arm. Classified as unreadable it would put two
    /// Keystore decrypts on every decision for the life of the process, for a
    /// condition that cannot resolve.
    #[test]
    fn an_unparseable_record_is_not_re_read_on_every_decision() {
        let storage = Arc::new(FaultingStorage::default());
        storage.plant(POLICY_STORAGE_KEY, b"not json at all".to_vec());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unverified
            }
        ));
        let after_load = storage.reads_of(POLICY_STORAGE_KEY);
        for _ in 0..5 {
            assert!(matches!(
                mobile.evaluate_policy(a_spend(), None).unwrap(),
                PolicyDecision::Deny { .. }
            ));
        }
        assert_eq!(
            storage.reads_of(POLICY_STORAGE_KEY),
            after_load,
            "a permanent fault must not be re-read per decision"
        );
    }

    /// A device that boots before its clock syncs dates a good policy in the
    /// future. That resolves by itself within seconds, so it refuses meanwhile
    /// and keeps looking, rather than holding the refusal for the whole process
    /// and offering only deletion as the way out.
    #[test]
    fn a_policy_dated_ahead_of_the_clock_refuses_and_keeps_retrying() {
        let storage = Arc::new(FaultingStorage::default());
        let ahead = chrono::Utc::now().timestamp() as u64 + 7 * 24 * 60 * 60;
        let bundle = create_test_bundle_at(&capped_rules(), ahead);
        storage.plant(POLICY_STORAGE_KEY, serde_json::to_vec(&bundle).unwrap());
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(bundle.warden_pubkey)]).unwrap(),
        );

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::NotYetValid
            }
        ));
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));

        let after_load = storage.reads_of(POLICY_STORAGE_KEY);
        mobile.evaluate_policy(a_spend(), None).unwrap();
        assert!(
            storage.reads_of(POLICY_STORAGE_KEY) > after_load,
            "a fault that resolves on its own has to be looked at again"
        );
    }

    /// Renewal must not require destroying the policy first. By the time the
    /// clock check fails the signature and signer already held, so the expired
    /// bundle is still a sound baseline to measure the replacement against.
    #[test]
    fn a_replacement_installs_over_an_expired_policy_without_deleting_it() {
        let storage = Arc::new(FaultingStorage::default());
        let long_ago = chrono::Utc::now().timestamp() as u64 - 400 * 24 * 60 * 60;
        // The warden renewing its own policy, which needs no change to the
        // trusted set.
        let warden = new_warden();
        let old = create_test_bundle_with(&warden, &capped_rules(), long_ago);
        storage.plant(POLICY_STORAGE_KEY, serde_json::to_vec(&old).unwrap());
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(old.warden_pubkey)]).unwrap(),
        );

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Expired
            }
        ));
        assert!(
            matches!(
                mobile.evaluate_policy(a_spend(), None).unwrap(),
                PolicyDecision::Deny { .. }
            ),
            "stale rules are neither enforced nor ignored"
        );

        let fresh = create_test_bundle_with(
            &warden,
            &capped_rules(),
            chrono::Utc::now().timestamp() as u64,
        );
        mobile
            .import_policy(hex::encode(fresh.to_bytes()))
            .expect("a replacement must install over an expired policy");

        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// The escape hatch must not report success on a delete that did not
    /// happen: memory would open the gate for this process while the record
    /// stayed put and faulted again at the next launch.
    #[test]
    fn a_delete_that_fails_leaves_the_policy_refusing() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        storage.fault_delete(POLICY_STORAGE_KEY);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        // A valid revocation, so the refusal is the storage delete failing and
        // not anything before it.
        let revoke = revocation(&mobile, &warden, &bundle.digest());
        assert!(mobile.delete_policy(Some(revoke.clone())).is_err());
        assert!(
            matches!(
                mobile.policy_status(None).unwrap(),
                PolicyStatus::Active { .. }
            ),
            "a failed delete must not leave memory reading as no policy"
        );

        // And the revocation was spent before the delete was tried, so it
        // cannot be used again once storage recovers; a new one is needed.
        storage.heal_delete();
        assert!(mobile.delete_policy(Some(revoke)).is_err());
        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &bundle.digest())))
            .unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
    }

    /// A transient fault must not push the caller into discarding a
    /// warden-signed policy, so an install reads the record again first.
    ///
    /// Both bundles come from one warden on purpose. Trusting a new warden
    /// re-runs the load itself, which would mask whether the install does, so
    /// this leaves the install as the only thing that can clear the fault.
    #[test]
    fn an_install_retries_a_fault_that_has_already_healed() {
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let now = chrono::Utc::now().timestamp() as u64;
        let stored = create_test_bundle_with(&warden, &capped_rules(), now - 60);

        let storage = Arc::new(FaultingStorage::default());
        storage.plant(POLICY_STORAGE_KEY, serde_json::to_vec(&stored).unwrap());
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(stored.warden_pubkey)]).unwrap(),
        );
        storage.fault(POLICY_STORAGE_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unreadable
            }
        ));

        storage.heal();
        let replacement = create_test_bundle_with(&warden, &capped_rules(), now);
        mobile
            .import_policy(hex::encode(replacement.to_bytes()))
            .expect("a healed fault must not force a delete");
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// A policy that could not be stored must not take effect. Committing to
    /// memory before the write means a failed persist returns an error while
    /// the process enforces the bundle anyway, and on a faulted record that is
    /// a deny-all lifted by a write that never landed.
    #[test]
    fn a_policy_that_cannot_be_stored_does_not_take_effect() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let stale =
            create_test_bundle_with(&warden, &capped_rules(), now - MAX_POLICY_AGE_SECS - 3600);
        storage.plant(
            POLICY_STORAGE_KEY,
            serde_json::to_vec(&stale).expect("serialize policy"),
        );
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(stale.warden_pubkey)]).expect("serialize wardens"),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Expired
            }
        ));

        storage.fault_write(POLICY_STORAGE_KEY);
        let replacement = create_test_bundle_with(&warden, &PolicyRules::default(), now);
        mobile
            .import_policy(hex::encode(replacement.to_bytes()))
            .expect_err("an unstorable policy must not install");

        // The refusal has to outlive the failed write, or the gate is open for
        // the life of the process on a policy storage never accepted.
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted { .. }
        ));
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// The rollback check has to run against the stored bundle, not against
    /// nothing. Without the baseline an older warden-signed bundle installs
    /// over a newer one.
    #[test]
    fn an_older_bundle_cannot_be_installed_over_the_stored_one() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let current = create_test_bundle_with(&warden, &capped_rules(), now);
        storage.plant(
            POLICY_STORAGE_KEY,
            serde_json::to_vec(&current).expect("serialize policy"),
        );
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(current.warden_pubkey)])
                .expect("serialize wardens"),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));

        let older = create_test_bundle_with(&warden, &PolicyRules::default(), now - 3600);
        let err = mobile
            .import_policy(hex::encode(older.to_bytes()))
            .expect_err("an older bundle must not install over a newer one");
        let KeepMobileError::InvalidPolicy { msg } = err else {
            panic!("expected a downgrade refusal, got {err:?}");
        };
        assert!(msg.contains("Cannot downgrade"), "{msg}");
    }

    /// A warden the device could not record must not be trusted in memory
    /// either. One that is would attribute a stored bundle to a signer this
    /// process trusts and the next one does not.
    #[test]
    fn a_warden_that_cannot_be_stored_is_not_trusted() {
        let storage = Arc::new(FaultingStorage::default());
        let (_rotated, bundle) = plant_signed_policy(&storage, &capped_rules(), false);
        let trusted = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&trusted))]).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let add = warden_change(
            &mobile,
            &trusted,
            crate::warden_auth::WardenAction::AddWarden,
            &bundle.warden_pubkey,
        );

        storage.fault_write(TRUSTED_WARDENS_KEY);
        let err = mobile
            .add_trusted_warden(hex::encode(bundle.warden_pubkey), Some(add))
            .expect_err("a warden that cannot be persisted must not be trusted");
        assert!(
            matches!(err, KeepMobileError::StorageError { .. }),
            "refused for the write, not the authorization: {err:?}"
        );

        assert_eq!(
            mobile.list_trusted_wardens().unwrap(),
            vec![hex::encode(pubkey_of(&trusted))],
            "memory must not hold a warden storage refused"
        );
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted { .. }
        ));
    }

    /// A bundle dated ahead of the clock is attributed and still not a
    /// baseline. Treating it as one measures every honestly dated replacement
    /// against a time that has not happened, so all of them read as downgrades
    /// and the device can only be recovered by discarding the policy.
    #[test]
    fn a_future_dated_policy_does_not_refuse_its_own_replacement() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let ahead = create_test_bundle_with(
            &warden,
            &capped_rules(),
            now + MAX_POLICY_FUTURE_SECS + 3600,
        );
        storage.plant(
            POLICY_STORAGE_KEY,
            serde_json::to_vec(&ahead).expect("serialize policy"),
        );
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(ahead.warden_pubkey)]).expect("serialize wardens"),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::NotYetValid
            }
        ));

        let replacement = create_test_bundle_with(&warden, &PolicyRules::default(), now);
        let err = mobile
            .import_policy(hex::encode(replacement.to_bytes()))
            .expect_err("a future-dated record cannot be checked against");
        let KeepMobileError::InvalidPolicy { msg } = err else {
            panic!("expected the fault refusal, got {err:?}");
        };
        // The actionable refusal, not "Cannot downgrade": the stored record is
        // the problem, and deleting it is what the caller can do about it.
        assert!(msg.contains("revoke the stored policy first"), "{msg}");

        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &ahead.digest())))
            .unwrap();
        mobile
            .import_policy(hex::encode(replacement.to_bytes()))
            .expect("a correctly dated bundle must install once the record is gone");
    }

    /// An oversized stored record is refused before it is parsed.
    ///
    /// The padding sits in a field the bundle does not declare, so serde
    /// ignores it and the rules themselves stay inside their own cap: without
    /// the length check ahead of the parse this record verifies and loads. That
    /// is what makes this a test of the pre-parse bound rather than of the
    /// rules-field bound, which catches a different record.
    #[test]
    fn an_oversized_policy_record_is_refused() {
        let storage = Arc::new(FaultingStorage::default());
        let bundle = create_test_bundle(&capped_rules());
        let mut record: serde_json::Value = serde_json::to_value(&bundle).unwrap();
        record
            .as_object_mut()
            .unwrap()
            .insert("padding".into(), serde_json::json!("x".repeat(64 * 1024)));
        storage.plant(POLICY_STORAGE_KEY, serde_json::to_vec(&record).unwrap());
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(bundle.warden_pubkey)])
                .expect("serialize wardens"),
        );

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unverified
            }
        ));
    }

    /// A record whose version this build does not know faults rather than being
    /// enforced under the rule semantics of a different version.
    #[test]
    fn a_stored_policy_of_an_unknown_version_faults() {
        let storage = Arc::new(FaultingStorage::default());
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let mut bundle =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        bundle.version = POLICY_VERSION + 1;
        // Signed at the new version, so the signature holds and the version
        // gate is the only thing that can refuse this record. Without the
        // re-signing the altered version breaks the signature and the test
        // passes whether the gate exists or not.
        crate::policy::resign_test_bundle(&warden, &mut bundle);
        storage.plant(
            POLICY_STORAGE_KEY,
            serde_json::to_vec(&bundle).expect("serialize policy"),
        );
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(bundle.warden_pubkey)])
                .expect("serialize wardens"),
        );

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unverified
            }
        ));
    }

    /// A counters record holding more than the cap is refused, not trimmed.
    /// Trimming on load is the shape that let a moved clock erase the history,
    /// and the counters already deny every rule that depends on them while they
    /// are unknown.
    #[test]
    fn an_over_capacity_velocity_record_refuses_rather_than_being_trimmed() {
        use crate::velocity::MAX_TRACKED_TRANSACTIONS;

        let storage = Arc::new(FaultingStorage::default());
        let mut tracker = VelocityTracker::new();
        for _ in 0..MAX_TRACKED_TRANSACTIONS + 1 {
            tracker.record(1);
        }
        // `record` enforces the cap, so the over-capacity record has to be
        // built by hand: this is a record that arrived from somewhere the cap
        // was not applied.
        let mut raw: serde_json::Value =
            serde_json::from_slice(&tracker.to_bytes().expect("serialize")).unwrap();
        let entries = raw
            .get_mut("transactions")
            .and_then(|t| t.as_array_mut())
            .expect("transactions array");
        let one = entries[0].clone();
        while entries.len() <= MAX_TRACKED_TRANSACTIONS {
            entries.push(one.clone());
        }
        storage.plant(VELOCITY_STORAGE_KEY, serde_json::to_vec(&raw).unwrap());

        let rules = PolicyRules {
            daily_limit: Some(100_000),
            ..Default::default()
        };
        plant_policy(&storage, &rules, true);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// Winding the device clock back must not put an expired policy back in
    /// force. The stored floor is the time already known to have passed, so
    /// validity is judged against it rather than against the date setting.
    ///
    /// The attack cannot be staged by moving the real clock under test, so it
    /// is staged from the other side: the bundle is dated now, and the floor
    /// says a time past its window has already been observed, which is the same
    /// relation as a bundle whose window closed while the clock was later and
    /// has now been wound back inside it.
    #[test]
    fn a_clock_wound_back_does_not_revive_an_expired_policy() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        // Past the thirty-day window, and the anchor is ahead of the reading
        // the test passes in, so the reload takes the reboot path and leaves
        // the floor where it was planted.
        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor {
                floor_secs: now + 40 * 24 * 3600,
                anchor_elapsed_ms: Some(5_000),
            })
            .unwrap(),
        );

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(
            matches!(
                mobile.policy_status(None).unwrap(),
                PolicyStatus::Faulted {
                    fault: PolicyFault::Expired
                }
            ),
            "a bundle whose window closed against the floor must stay expired"
        );
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));

        // And it cannot be reinstalled by the same wound-back clock: the import
        // is judged against the floor too.
        let bundle = create_test_bundle(&capped_rules());
        mobile
            .import_policy(hex::encode(bundle.to_bytes()))
            .expect_err("an import judged against the floor is expired too");
    }

    /// A corrupt floor with a policy depending on it refuses, and says so as a
    /// fault that is not retried. Reporting it as unreadable would tell a caller
    /// to wait for a fault that never clears, when deleting the policy is the
    /// only way out.
    #[test]
    fn a_corrupt_floor_refuses_as_untrusted_while_a_policy_depends_on_it() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        storage.plant(CLOCK_FLOOR_STORAGE_KEY, b"not json".to_vec());

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        // Unwrapped rather than defaulted: the distinction this pins is a
        // refusal as opposed to an error, and a default would pass on either.
        let status = mobile.policy_status(None).unwrap();
        assert!(
            matches!(
                status,
                PolicyStatus::Faulted {
                    fault: PolicyFault::ClockUntrusted
                }
            ),
            "{status:?}"
        );
        assert!(!PolicyFault::ClockUntrusted.is_transient());
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// A floor that cannot be read, as opposed to one that will not parse, may
    /// clear, so with a policy depending on it it refuses as the fault that is
    /// retried.
    #[test]
    fn an_unreadable_floor_refuses_as_retryable_while_a_policy_depends_on_it() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor::new(1, None)).unwrap(),
        );
        storage.fault(CLOCK_FLOOR_STORAGE_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unreadable
            }
        ));
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// An unreadable floor must not lock a device with no policy out of ever
    /// installing one. A read that fails is not always transient: a record
    /// whose key alias was invalidated comes back as an error and never
    /// recovers, so refusing on it was the corrupt-record lockout again
    /// through a different door.
    #[test]
    fn an_unreadable_floor_does_not_block_installing_a_first_policy() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let bundle = create_test_bundle_with(&warden, &capped_rules(), now);
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(bundle.warden_pubkey)])
                .expect("serialize wardens"),
        );
        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor::new(1, None)).unwrap(),
        );
        storage.fault(CLOCK_FLOOR_STORAGE_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        mobile
            .import_policy(hex::encode(bundle.to_bytes()))
            .expect("no policy depends on the floor, so it must not block the first one");

        // Now one does. A floor that still will not read is the only thing that
        // would say the clock was not wound back, so the policy refuses on it
        // rather than enforcing unchecked, and it is the retried fault.
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unreadable
            }
        ));

        // And once the record reads again, which is what the replacement write
        // is for, the policy is in force. Whether that write repairs a read on
        // a real invalidated key alias is the platform's to answer.
        storage.heal();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// The floor has to advance on an install where nothing is wrong, which is
    /// the only kind the attack is run against. A floor that moved only while
    /// the policy happened to be faulted would never move at all on a working
    /// device, so the record would keep the value it was written with at first
    /// launch and a wound-back clock would sail past it.
    #[test]
    fn the_floor_advances_on_an_install_with_nothing_faulted() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        // Nothing is faulted, so the reload path returns without doing
        // anything; only a floor advanced ahead of that check can move.
        assert!(matches!(
            mobile.policy_status(Some(1_000)).unwrap(),
            PolicyStatus::Active { .. }
        ));

        let written: crate::clock_floor::ClockFloor =
            serde_json::from_slice(&storage.raw(CLOCK_FLOOR_STORAGE_KEY).expect("floor written"))
                .unwrap();
        assert_eq!(
            written.anchor_elapsed_ms,
            Some(1_000),
            "the reading has to reach the floor on a healthy install"
        );

        // An hour of monotonic time later the floor still cannot pass the real
        // clock, which has barely moved, so it advances by less than the
        // quantum and the record is left as it was: no write, and the stored
        // anchor stays put so that hour remains available to credit later.
        mobile.evaluate_policy(a_spend(), Some(3_601_000)).unwrap();
        let later: crate::clock_floor::ClockFloor =
            serde_json::from_slice(&storage.raw(CLOCK_FLOOR_STORAGE_KEY).unwrap()).unwrap();
        assert_eq!(later.anchor_elapsed_ms, written.anchor_elapsed_ms);
        assert_eq!(later.floor_secs, written.floor_secs);
    }

    /// A policy that was in force when it was read must stop being enforced
    /// once it expires, without waiting for anything to re-read it. Nothing
    /// re-reads a policy that is not faulted, so judging validity only where
    /// the record is loaded leaves a running process enforcing retired rules
    /// for as long as it stays up.
    #[test]
    fn an_active_policy_stops_being_enforced_once_it_expires() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));

        // Time moves past the window. Staged through the floor because the real
        // clock cannot be moved under test; the anchor is ahead of the reading
        // passed in, so the observation leaves the planted floor alone.
        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor {
                floor_secs: now + 40 * 24 * 3600,
                anchor_elapsed_ms: Some(9_000_000),
            })
            .unwrap(),
        );

        assert!(
            matches!(
                mobile.evaluate_policy(a_spend(), None).unwrap(),
                PolicyDecision::Deny { .. }
            ),
            "an expired bundle must refuse even while memory still holds it as active"
        );
    }

    /// Status and the decision have to agree. Reporting the stored state alone
    /// said `Active`, with the retired limits, about a bundle the decision path
    /// had already started refusing because its window closed while the process
    /// stayed up, which leaves a caller unable to explain the refusals.
    #[test]
    fn status_and_the_decision_agree_once_a_policy_expires() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));

        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor {
                floor_secs: now + 40 * 24 * 3600,
                anchor_elapsed_ms: Some(9_000_000),
            })
            .unwrap(),
        );

        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
        assert!(
            matches!(
                mobile.policy_status(None).unwrap(),
                PolicyStatus::Faulted {
                    fault: PolicyFault::Expired
                }
            ),
            "status must say why the spend was refused"
        );
        assert!(
            mobile.get_policy_info(None).is_none(),
            "a bundle out of its window is not the policy in force"
        );
    }

    /// A spend made with the clock set back behind the floor is dated at the
    /// floor. Dated by the clock, it would leave the daily window early once
    /// the clock was put right, and the limit could be spent again.
    #[test]
    fn a_spend_made_with_the_clock_set_back_is_dated_at_the_floor() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        let floor_secs = now + 20 * 3600;
        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor {
                floor_secs,
                anchor_elapsed_ms: Some(9_000_000),
            })
            .unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        mobile.record_policy_transaction(1_000).unwrap();

        let velocity = mobile.velocity_lock().unwrap();
        let dated = velocity.as_ref().unwrap().last_timestamp().unwrap();
        assert!(
            dated.timestamp() as u64 >= floor_secs,
            "dated {dated}, floor {floor_secs}"
        );
    }

    /// A floor that cannot be used refuses the spend while a policy depends on
    /// it, rather than dating it by a clock that may have been set back.
    #[test]
    fn a_spend_is_refused_when_the_floor_is_unusable_under_a_policy() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        storage.plant(CLOCK_FLOOR_STORAGE_KEY, b"not a floor".to_vec());

        assert!(mobile.record_policy_transaction(1_000).is_err());
        let velocity = mobile.velocity_lock().unwrap();
        assert_eq!(velocity.as_ref().unwrap().last_timestamp(), None);
    }

    /// With no policy configured the floor guards nothing, so a record that
    /// cannot be read must not refuse. Nothing deletes it, so refusing would
    /// outlive every restart on a device that never had a policy, with no
    /// policy to delete to recover.
    #[test]
    fn an_unreadable_floor_does_not_refuse_when_no_policy_is_configured() {
        let storage = Arc::new(FaultingStorage::default());
        storage.plant(CLOCK_FLOOR_STORAGE_KEY, b"not json".to_vec());

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Allow
        ));

        // The corrupt record was replaced, because nothing depended on it.
        assert!(matches!(
            crate::persistence::load_clock_floor(&(Arc::clone(&storage) as Arc<dyn SecureStorage>)),
            Ok(crate::persistence::ClockFloorRead::Found(_))
        ));

        // And with a policy present a corrupt record refuses, because then it
        // is the only thing saying the clock was not wound back.
        plant_policy(&storage, &capped_rules(), true);
        storage.plant(CLOCK_FLOOR_STORAGE_KEY, b"not json".to_vec());
        let guarded = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            guarded.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));
    }

    /// A corrupt floor must not leave a device unable to install a policy
    /// ever again. Nothing rewrites the record, so before the fix the way out
    /// of every other fault, deleting the policy, left it in place and every
    /// later import refused on it for good.
    #[test]
    fn a_corrupt_floor_has_a_way_out_through_deleting_the_policy() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let stored = create_test_bundle_with(&warden, &capped_rules(), now);
        storage.plant(
            POLICY_STORAGE_KEY,
            serde_json::to_vec(&stored).expect("serialize policy"),
        );
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(stored.warden_pubkey)])
                .expect("serialize wardens"),
        );
        storage.plant(CLOCK_FLOOR_STORAGE_KEY, b"not json".to_vec());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        // A policy depends on the floor, so it refuses rather than replacing it.
        assert!(matches!(
            mobile.evaluate_policy(a_spend(), None).unwrap(),
            PolicyDecision::Deny { .. }
        ));

        // Deleting the policy is the deliberate act that lets it go; the
        // warden is still trusted, so a replacement installs.
        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &stored.digest())))
            .unwrap();
        let replacement = create_test_bundle_with(&warden, &capped_rules(), now);
        mobile
            .import_policy(hex::encode(replacement.to_bytes()))
            .expect("a device with no policy must be able to install one");
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// A read failure the storage reports with `InvalidPolicy` is still a read
    /// failure. That variant is how the floor says its record is corrupt, which
    /// is a fault that is never retried, so taking it at face value from
    /// storage would hold a transient fault for the life of the process.
    #[test]
    fn a_storage_error_is_not_mistaken_for_a_corrupt_floor() {
        let storage = Arc::new(FaultingStorage::default());
        plant_policy(&storage, &capped_rules(), true);
        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor::new(1, None)).unwrap(),
        );
        storage.misreport(CLOCK_FLOOR_STORAGE_KEY);

        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let status = mobile.policy_status(None).unwrap();
        assert!(
            matches!(
                status,
                PolicyStatus::Faulted {
                    fault: PolicyFault::Unreadable
                }
            ),
            "{status:?}"
        );
    }

    /// A floor seeded from a clock that was far ahead must have a way out. It is
    /// written from the wall clock before anything can bound it, so it holds a
    /// time in the future that nothing lowers, and every bundle, including one
    /// signed today, reads as expired. Deleting the policy is that way out.
    #[test]
    fn deleting_the_policy_resets_a_floor_seeded_from_a_clock_far_ahead() {
        let now = Utc::now().timestamp() as u64;
        let storage = Arc::new(FaultingStorage::default());
        let warden = k256::schnorr::SigningKey::random(&mut k256::elliptic_curve::rand_core::OsRng);
        let bundle = create_test_bundle_with(&warden, &capped_rules(), now);
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(bundle.warden_pubkey)]).unwrap(),
        );
        storage.plant(
            CLOCK_FLOOR_STORAGE_KEY,
            serde_json::to_vec(&crate::clock_floor::ClockFloor::new(
                now + 40 * 24 * 3600,
                None,
            ))
            .unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        // No policy is stored, so the floor is reset without a revocation:
        // with nothing to protect, it guards nothing.
        mobile.delete_policy(None).unwrap();
        mobile
            .import_policy(hex::encode(bundle.to_bytes()))
            .expect("deleting the policy must be a way out of a floor parked ahead");
    }

    // Warden-authorized governance. Every test here is an attempt to remove
    // the policy, or to gain the authority to, without a trusted warden.

    use crate::warden_auth::{unreadable_policy_subject, WardenAction};

    /// The attack this whole change exists for: whoever holds the device
    /// removes the policy and spends without limit.
    #[test]
    fn removing_the_policy_needs_a_trusted_wardens_revocation() {
        let storage = Arc::new(FaultingStorage::default());
        let (_warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        assert!(mobile.delete_policy(None).is_err(), "no revocation");
        let stranger = new_warden();
        assert!(
            mobile
                .delete_policy(Some(revocation(&mobile, &stranger, &bundle.digest())))
                .is_err(),
            "a revocation from a key the device does not trust"
        );
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// Gating removal is worth nothing if the holder can add their own warden
    /// and sign the revocation themselves, so adding one needs a trusted
    /// warden's authorization too.
    #[test]
    fn a_caller_cannot_make_their_own_key_a_trusted_warden() {
        let storage = Arc::new(FaultingStorage::default());
        let (_warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let attacker = new_warden();
        let self_signed = warden_change(
            &mobile,
            &attacker,
            WardenAction::AddWarden,
            &pubkey_of(&attacker),
        );
        assert!(mobile
            .add_trusted_warden(hex::encode(pubkey_of(&attacker)), Some(self_signed))
            .is_err());
        assert!(mobile
            .add_trusted_warden(hex::encode(pubkey_of(&attacker)), None)
            .is_err());

        assert_eq!(
            mobile.list_trusted_wardens().unwrap(),
            vec![hex::encode(bundle.warden_pubkey)]
        );
        // And so the revocation they would then sign is refused.
        assert!(mobile
            .delete_policy(Some(revocation(&mobile, &attacker, &bundle.digest())))
            .is_err());
    }

    /// The first warden is accepted without an authorization, and only on a
    /// device with no warden and no policy: there is nobody yet to authorize
    /// it and nothing to protect. After that, every addition is authorized.
    #[test]
    fn only_the_first_warden_on_a_fresh_device_needs_no_authorization() {
        let storage = Arc::new(FaultingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let first = new_warden();
        mobile
            .add_trusted_warden(hex::encode(pubkey_of(&first)), None)
            .unwrap();

        let second = new_warden();
        assert!(mobile
            .add_trusted_warden(hex::encode(pubkey_of(&second)), None)
            .is_err());
        let add = warden_change(
            &mobile,
            &first,
            WardenAction::AddWarden,
            &pubkey_of(&second),
        );
        mobile
            .add_trusted_warden(hex::encode(pubkey_of(&second)), Some(add))
            .unwrap();
        assert_eq!(mobile.list_trusted_wardens().unwrap().len(), 2);
    }

    /// A device holding a policy that has lost every warden accepts no new
    /// one. Accepting the first one unauthorized there would hand the policy
    /// to whoever asked first; wiping the app data is the way out instead.
    #[test]
    fn a_policy_with_no_wardens_left_takes_no_new_one() {
        let storage = Arc::new(FaultingStorage::default());
        plant_signed_policy(&storage, &capped_rules(), false);
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&Vec::<String>::new()).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let err = mobile
            .add_trusted_warden(hex::encode(pubkey_of(&new_warden())), None)
            .expect_err("no first-warden exception while a policy is stored");
        let KeepMobileError::InvalidPolicy { msg } = err else {
            panic!("expected the locked refusal, got {err:?}");
        };
        assert!(msg.contains("wipe the app data"), "{msg}");
    }

    /// Every authorization is single-use. The case that makes binding to the
    /// warden set insufficient: a key is added, then removed as compromised,
    /// which returns the set to what it was. Replaying the original addition
    /// must not bring the compromised key back.
    #[test]
    fn a_used_authorization_cannot_be_replayed() {
        let storage = Arc::new(FaultingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let warden = new_warden();
        mobile
            .add_trusted_warden(hex::encode(pubkey_of(&warden)), None)
            .unwrap();

        let compromised = new_warden();
        let add = warden_change(
            &mobile,
            &warden,
            WardenAction::AddWarden,
            &pubkey_of(&compromised),
        );
        mobile
            .add_trusted_warden(hex::encode(pubkey_of(&compromised)), Some(add.clone()))
            .unwrap();
        let remove = warden_change(
            &mobile,
            &warden,
            WardenAction::RemoveWarden,
            &pubkey_of(&compromised),
        );
        mobile
            .remove_trusted_warden(hex::encode(pubkey_of(&compromised)), remove)
            .unwrap();
        assert_eq!(mobile.list_trusted_wardens().unwrap().len(), 1);

        assert!(
            mobile
                .add_trusted_warden(hex::encode(pubkey_of(&compromised)), Some(add))
                .is_err(),
            "the set is back where it was, and the old addition must still be spent"
        );
        assert_eq!(mobile.list_trusted_wardens().unwrap().len(), 1);
    }

    /// A revocation removes the one policy it names and no other.
    #[test]
    fn a_revocation_removes_only_the_policy_it_names() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, stored) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let other = create_test_bundle_with(&warden, &PolicyRules::default(), stored.created_at);
        assert_ne!(other.digest(), stored.digest());
        assert!(mobile
            .delete_policy(Some(revocation(&mobile, &warden, &other.digest())))
            .is_err());
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &stored.digest())))
            .unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
    }

    /// A stored record that will not parse has no digest, so it is named by
    /// the fixed subject for an unreadable policy, and only while it is in
    /// that state. Otherwise it could never be removed at all.
    #[test]
    fn an_unparseable_policy_is_revoked_by_the_unreadable_subject() {
        let storage = Arc::new(FaultingStorage::default());
        let warden = new_warden();
        storage.plant(POLICY_STORAGE_KEY, b"not a policy".to_vec());
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden))]).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        mobile
            .delete_policy(Some(revocation(
                &mobile,
                &warden,
                &unreadable_policy_subject(),
            )))
            .unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));

        // Not accepted against a policy that verifies.
        let bundle =
            create_test_bundle_with(&warden, &capped_rules(), Utc::now().timestamp() as u64);
        storage.plant(POLICY_STORAGE_KEY, serde_json::to_vec(&bundle).unwrap());
        assert!(mobile
            .delete_policy(Some(revocation(
                &mobile,
                &warden,
                &unreadable_policy_subject()
            )))
            .is_err());
    }

    /// A warden's signature over the policy cannot be spliced in as a
    /// revocation of it.
    #[test]
    fn a_policy_signature_is_not_a_revocation() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let genuine = revocation(&mobile, &warden, &bundle.digest());
        let mut forged = hex::decode(&genuine).unwrap();
        let sig_at = forged.len() - 64;
        forged[sig_at..].copy_from_slice(&bundle.signature);
        assert!(matches!(
            mobile.delete_policy(Some(hex::encode(forged))),
            Err(KeepMobileError::PolicySignatureInvalid)
        ));
    }

    /// Removing a warden is authorized too, and the device stays at the old
    /// epoch when it is refused.
    #[test]
    fn removing_a_warden_needs_authorization() {
        let storage = Arc::new(FaultingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let warden = new_warden();
        mobile
            .add_trusted_warden(hex::encode(pubkey_of(&warden)), None)
            .unwrap();
        let epoch = mobile.warden_governance().unwrap().epoch;

        let stranger = new_warden();
        let bad = warden_change(
            &mobile,
            &stranger,
            WardenAction::RemoveWarden,
            &pubkey_of(&warden),
        );
        assert!(mobile
            .remove_trusted_warden(hex::encode(pubkey_of(&warden)), bad)
            .is_err());
        assert_eq!(mobile.warden_governance().unwrap().epoch, epoch);
        assert_eq!(mobile.list_trusted_wardens().unwrap().len(), 1);
    }

    /// A wardens record written before the epoch existed is a bare list, and
    /// reads as epoch 0 with its wardens intact, so an existing install keeps
    /// its trust and can be governed from there.
    #[test]
    fn a_wardens_record_from_before_the_epoch_reads_as_epoch_zero() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert_eq!(mobile.warden_governance().unwrap().epoch, 0);
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));

        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &bundle.digest())))
            .unwrap();
        assert_eq!(mobile.warden_governance().unwrap().epoch, 1);
        let raw: serde_json::Value =
            serde_json::from_slice(&storage.raw(TRUSTED_WARDENS_KEY).unwrap()).unwrap();
        assert_eq!(raw["epoch"], 1, "rewritten in the current format");
        assert_eq!(
            raw["wardens"],
            serde_json::json!([hex::encode(pubkey_of(&warden))]),
            "the wardens carried over"
        );
    }

    /// The last warden cannot be removed while a policy is stored, since
    /// nothing would be left able to revoke it and the only way out would be a
    /// wipe that loses the share. Once the policy is revoked it can.
    #[test]
    fn the_last_warden_stays_while_a_policy_is_stored() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let me = pubkey_of(&warden);

        let remove = warden_change(&mobile, &warden, WardenAction::RemoveWarden, &me);
        let err = mobile
            .remove_trusted_warden(hex::encode(me), remove)
            .expect_err("emptying the wardens under a policy must be refused");
        let KeepMobileError::InvalidPolicy { msg } = err else {
            panic!("expected the removal to be refused, got {err:?}");
        };
        assert!(msg.contains("revoke the policy first"), "{msg}");
        assert_eq!(mobile.warden_governance().unwrap().epoch, 0);
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));

        mobile
            .delete_policy(Some(revocation(&mobile, &warden, &bundle.digest())))
            .unwrap();
        let remove = warden_change(&mobile, &warden, WardenAction::RemoveWarden, &me);
        mobile
            .remove_trusted_warden(hex::encode(me), remove)
            .unwrap();
        assert!(mobile.list_trusted_wardens().unwrap().is_empty());
    }

    /// An authorization names the device it was signed for. Two co-signers
    /// holding the same bundle at the same epoch are exactly where one would
    /// otherwise replay on the other.
    #[test]
    fn an_authorization_for_one_device_does_not_apply_to_another() {
        let storage_a = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage_a, &capped_rules(), true);
        let storage_b = Arc::new(FaultingStorage::default());
        storage_b.plant(
            POLICY_STORAGE_KEY,
            storage_a.raw(POLICY_STORAGE_KEY).unwrap(),
        );
        storage_b.plant(
            TRUSTED_WARDENS_KEY,
            storage_a.raw(TRUSTED_WARDENS_KEY).unwrap(),
        );
        let a = KeepMobile::new(Arc::clone(&storage_a) as Arc<dyn SecureStorage>).unwrap();
        let b = KeepMobile::new(Arc::clone(&storage_b) as Arc<dyn SecureStorage>).unwrap();
        assert_eq!(
            a.warden_governance().unwrap().epoch,
            b.warden_governance().unwrap().epoch
        );
        assert_ne!(
            a.warden_governance().unwrap().device_id,
            b.warden_governance().unwrap().device_id
        );

        let for_a = revocation(&a, &warden, &bundle.digest());
        assert!(b.delete_policy(Some(for_a.clone())).is_err());
        assert!(matches!(
            b.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
        a.delete_policy(Some(for_a)).unwrap();
    }

    /// Installing a policy spends any authorization outstanding, so a
    /// revocation held back while a read was failing cannot later remove the
    /// policy that replaced the one it was meant for.
    #[test]
    fn an_install_spends_a_held_revocation() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let held = revocation(&mobile, &warden, &unreadable_policy_subject());
        let epoch = mobile.warden_governance().unwrap().epoch;

        let renewal = create_test_bundle_with(&warden, &capped_rules(), bundle.created_at + 1);
        mobile
            .import_policy(hex::encode(renewal.to_bytes()))
            .unwrap();
        assert_eq!(mobile.warden_governance().unwrap().epoch, epoch + 1);

        storage.fault(POLICY_STORAGE_KEY);
        assert!(mobile.delete_policy(Some(held)).is_err());
        storage.heal();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// A key that is not a curve point is refused before it is trusted, since
    /// it could never sign and taking the first-warden slot with it would
    /// leave the device ungovernable.
    #[test]
    fn a_warden_key_that_is_not_a_point_is_refused() {
        let storage = Arc::new(FaultingStorage::default());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        // x = 0 is not on secp256k1: 0^3 + 7 = 7 is not a square mod p.
        assert!(mobile
            .add_trusted_warden(hex::encode([0u8; 32]), None)
            .is_err());
        assert!(mobile.list_trusted_wardens().unwrap().is_empty());
        assert_eq!(mobile.warden_governance().unwrap().epoch, 0);
    }

    /// A wardens record from before the device id gets one the first time it
    /// is governed, and keeps it, so a warden can read it once and sign.
    #[test]
    fn a_device_id_is_generated_once_and_kept() {
        let storage = Arc::new(FaultingStorage::default());
        plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let first = mobile.warden_governance().unwrap();
        assert_eq!(first.device_id.len(), 64);
        let again = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>)
            .unwrap()
            .warden_governance()
            .unwrap();
        assert_eq!(first, again);
        let raw: serde_json::Value =
            serde_json::from_slice(&storage.raw(TRUSTED_WARDENS_KEY).unwrap()).unwrap();
        assert_eq!(raw["device"], first.device_id);
    }

    /// A record that parses but fails verification, here one whose rules were
    /// edited, has a digest no warden knows, so it is named by the fixed
    /// subject. Requiring its digest left a device holding one refusing every
    /// spend until it was wiped, since an install is refused over it too.
    #[test]
    fn an_edited_policy_is_revoked_by_the_unattributable_subject() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let text = String::from_utf8(storage.raw(POLICY_STORAGE_KEY).unwrap()).unwrap();
        let edited = text.replace("100000", "900000");
        assert_ne!(edited, text);
        storage.plant(POLICY_STORAGE_KEY, edited.into_bytes());
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unverified
            }
        ));

        assert!(mobile
            .delete_policy(Some(revocation(&mobile, &warden, &bundle.digest())))
            .is_err());
        mobile
            .delete_policy(Some(revocation(
                &mobile,
                &warden,
                &unreadable_policy_subject(),
            )))
            .unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
    }

    /// The stored policy's signer cannot be removed while that policy is in
    /// place, so a lost wardens record rebuilt from the signer never trusts a
    /// warden that was taken out. Installing a replacement signed by another
    /// warden first lets the removal through.
    #[test]
    fn the_stored_policy_signer_stays_until_the_policy_is_replaced() {
        let storage = Arc::new(FaultingStorage::default());
        let (signer, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let other = new_warden();
        let add = warden_change(
            &mobile,
            &signer,
            WardenAction::AddWarden,
            &pubkey_of(&other),
        );
        mobile
            .add_trusted_warden(hex::encode(pubkey_of(&other)), Some(add))
            .unwrap();

        let remove = warden_change(
            &mobile,
            &other,
            WardenAction::RemoveWarden,
            &pubkey_of(&signer),
        );
        assert!(mobile
            .remove_trusted_warden(hex::encode(pubkey_of(&signer)), remove)
            .is_err());

        let replacement = create_test_bundle_with(&other, &capped_rules(), bundle.created_at + 1);
        mobile
            .import_policy(hex::encode(replacement.to_bytes()))
            .unwrap();
        let remove = warden_change(
            &mobile,
            &other,
            WardenAction::RemoveWarden,
            &pubkey_of(&signer),
        );
        mobile
            .remove_trusted_warden(hex::encode(pubkey_of(&signer)), remove)
            .unwrap();
        assert_eq!(
            mobile.list_trusted_wardens().unwrap(),
            vec![hex::encode(pubkey_of(&other))]
        );
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// A policy whose signer is no longer trusted, as on a device that removed
    /// it before the signer had to stay, does not verify, so the warden left is
    /// not expected to know its digest; it revokes it by the fixed subject.
    #[test]
    fn a_policy_whose_signer_was_removed_is_revoked_by_the_remaining_warden() {
        let storage = Arc::new(FaultingStorage::default());
        plant_signed_policy(&storage, &capped_rules(), false);
        let other = new_warden();
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&other))]).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Faulted {
                fault: PolicyFault::Unverified
            }
        ));

        mobile
            .delete_policy(Some(revocation(
                &mobile,
                &other,
                &unreadable_policy_subject(),
            )))
            .unwrap();
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
    }

    /// The fixed subject is not accepted for a policy that verifies: that one
    /// is named by its digest, which the warden who signed it knows.
    #[test]
    fn a_verified_policy_is_not_revoked_by_the_unattributable_subject() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, _bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        assert!(mobile
            .delete_policy(Some(revocation(
                &mobile,
                &warden,
                &unreadable_policy_subject(),
            )))
            .is_err());
        assert!(matches!(
            mobile.policy_status(None).unwrap(),
            PolicyStatus::Active { .. }
        ));
    }

    /// A delete that fails leaves a faulted policy faulted, not cleared.
    #[test]
    fn a_delete_that_fails_leaves_a_faulted_policy_refusing() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, _bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        storage.fault(POLICY_STORAGE_KEY);
        storage.fault_delete(POLICY_STORAGE_KEY);
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let revoke = revocation(&mobile, &warden, &unreadable_policy_subject());
        assert!(mobile.delete_policy(Some(revoke)).is_err());
        assert!(
            matches!(
                mobile.policy_status(None).unwrap(),
                PolicyStatus::Faulted { .. }
            ),
            "a failed delete must not leave memory reading as no policy"
        );
    }

    /// With nothing stored, deleting clears a policy memory still holds, such
    /// as one another instance on the same storage revoked, rather than
    /// reporting success while still enforcing it.
    #[test]
    fn deleting_with_nothing_stored_clears_memory() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), true);
        let a = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        let b = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();
        a.delete_policy(Some(revocation(&a, &warden, &bundle.digest())))
            .unwrap();
        b.delete_policy(None).unwrap();
        assert!(matches!(
            b.policy_status(None).unwrap(),
            PolicyStatus::NotConfigured
        ));
    }

    /// A key that is not a curve point, stored before keys were checked, can
    /// still be removed, and does not count as a warden able to revoke the
    /// policy when deciding whether the last one is being removed.
    #[test]
    fn a_stored_key_that_cannot_sign_is_removable_and_does_not_count() {
        let storage = Arc::new(FaultingStorage::default());
        let (warden, bundle) = plant_signed_policy(&storage, &capped_rules(), false);
        let dead = [0u8; 32];
        storage.plant(
            TRUSTED_WARDENS_KEY,
            serde_json::to_vec(&vec![hex::encode(pubkey_of(&warden)), hex::encode(dead)]).unwrap(),
        );
        let mobile = KeepMobile::new(Arc::clone(&storage) as Arc<dyn SecureStorage>).unwrap();

        let remove = warden_change(
            &mobile,
            &warden,
            WardenAction::RemoveWarden,
            &pubkey_of(&warden),
        );
        assert!(mobile
            .remove_trusted_warden(hex::encode(pubkey_of(&warden)), remove)
            .is_err());

        let remove = warden_change(&mobile, &warden, WardenAction::RemoveWarden, &dead);
        mobile
            .remove_trusted_warden(hex::encode(dead), remove)
            .unwrap();
        assert_eq!(
            mobile.list_trusted_wardens().unwrap(),
            vec![hex::encode(bundle.warden_pubkey)]
        );
    }
}

#[cfg(test)]
mod share_registry_tests {
    use super::*;
    use crate::storage::{SecureStorage, ShareMetadataInfo};
    use keep_core::frost::{ThresholdConfig, TrustedDealer};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex as StdMutex;

    /// Behaves like the Android store on a fault: `list_all_shares` drops a
    /// share it cannot read, and an empty list stands in for a registry it
    /// cannot read, while `read_share_registry` reports both.
    #[derive(Default)]
    struct RegistryStorage {
        records: StdMutex<HashMap<String, (Vec<u8>, ShareMetadataInfo)>>,
        unreadable: StdMutex<Vec<String>>,
        failing: StdMutex<Vec<String>>,
        loaded: StdMutex<Vec<String>>,
        registry_unavailable: AtomicBool,
        active: StdMutex<Option<String>>,
        quarantined: StdMutex<Vec<String>>,
        /// While set, quarantined keys stay listed.
        list_quarantined: AtomicBool,
        /// Listed unreadable while their record still loads, as when only
        /// the metadata of a share cannot be read.
        metadata_unreadable: StdMutex<Vec<String>>,
        /// Probed as lost.
        undecryptable: StdMutex<Vec<String>>,
        /// Probed as unknown, as when the device is not authenticated.
        probe_unknown: StdMutex<Vec<String>>,
        quarantine_list_fails: AtomicBool,
        quarantine_fails: AtomicBool,
        probe_fails: AtomicBool,
        clear_pointer_fails: AtomicBool,
        /// Fails the delete of every share record, leaving the app's own.
        delete_fails: AtomicBool,
        pointer_unavailable: AtomicBool,
        legacy_deleted: AtomicBool,
        /// While set, each registry read waits briefly for a read from a
        /// second thread, so two writers that check before either writes are
        /// made to overlap.
        rendezvous: AtomicBool,
        readers: StdMutex<std::collections::HashSet<std::thread::ThreadId>>,
    }

    impl RegistryStorage {
        fn mark_unreadable(&self, key: String) {
            self.unreadable.lock().unwrap().push(key);
        }
        fn fail_loads_of(&self, key: String) {
            self.failing.lock().unwrap().push(key);
        }
        fn raw(&self, key: &str) -> Option<Vec<u8>> {
            self.records
                .lock()
                .unwrap()
                .get(key)
                .map(|(data, _)| data.clone())
        }
    }

    impl SecureStorage for RegistryStorage {
        fn store_share(&self, _: Vec<u8>, _: ShareMetadataInfo) -> Result<(), KeepMobileError> {
            Ok(())
        }
        fn load_share(&self) -> Result<Vec<u8>, KeepMobileError> {
            Err(KeepMobileError::StorageNotFound)
        }
        fn has_share(&self) -> bool {
            false
        }
        fn get_share_metadata(&self) -> Option<ShareMetadataInfo> {
            None
        }
        fn delete_share(&self) -> Result<(), KeepMobileError> {
            self.legacy_deleted.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn store_share_by_key(
            &self,
            key: String,
            data: Vec<u8>,
            meta: ShareMetadataInfo,
        ) -> Result<(), KeepMobileError> {
            if self.quarantined.lock().unwrap().contains(&key) {
                return Err(KeepMobileError::StorageError {
                    msg: "share is set aside".into(),
                });
            }
            self.records.lock().unwrap().insert(key, (data, meta));
            Ok(())
        }
        fn load_share_by_key(&self, key: String) -> Result<Vec<u8>, KeepMobileError> {
            self.loaded.lock().unwrap().push(key.clone());
            if self.unreadable.lock().unwrap().contains(&key)
                || self.failing.lock().unwrap().contains(&key)
            {
                return Err(KeepMobileError::StorageError {
                    msg: "key alias invalidated".into(),
                });
            }
            self.raw(&key).ok_or(KeepMobileError::StorageNotFound)
        }
        fn list_all_shares(&self) -> Vec<ShareMetadataInfo> {
            if self.registry_unavailable.load(Ordering::SeqCst) {
                return Vec::new();
            }
            let unreadable = self.unreadable.lock().unwrap();
            let quarantined = self.quarantined.lock().unwrap();
            self.records
                .lock()
                .unwrap()
                .iter()
                .filter(|(key, (_, meta))| {
                    !meta.group_pubkey.is_empty()
                        && !unreadable.contains(key)
                        && (self.list_quarantined.load(Ordering::SeqCst)
                            || !quarantined.contains(key))
                        && !self.metadata_unreadable.lock().unwrap().contains(key)
                })
                .map(|(_, (_, meta))| meta.clone())
                .collect()
        }
        fn read_share_registry(&self) -> crate::storage::ShareRegistryRead {
            if self.registry_unavailable.load(Ordering::SeqCst) {
                return crate::storage::ShareRegistryRead::Unavailable;
            }
            let quarantined = self.quarantined.lock().unwrap().clone();
            let read = crate::storage::ShareRegistryRead::Readable {
                shares: self.list_all_shares(),
                unreadable: self
                    .unreadable
                    .lock()
                    .unwrap()
                    .iter()
                    .chain(self.metadata_unreadable.lock().unwrap().iter())
                    .filter(|key| !quarantined.contains(key))
                    .cloned()
                    .collect(),
            };
            if self.rendezvous.load(Ordering::SeqCst) {
                self.readers
                    .lock()
                    .unwrap()
                    .insert(std::thread::current().id());
                let until = std::time::Instant::now() + std::time::Duration::from_millis(300);
                while self.readers.lock().unwrap().len() < 2 && std::time::Instant::now() < until {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            read
        }
        fn delete_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            if self.delete_fails.load(Ordering::SeqCst) && !key.starts_with("__keep_") {
                return Err(KeepMobileError::StorageError {
                    msg: "delete failed".into(),
                });
            }
            self.records.lock().unwrap().remove(&key);
            self.unreadable.lock().unwrap().retain(|k| k != &key);
            self.quarantined.lock().unwrap().retain(|k| k != &key);
            Ok(())
        }
        fn quarantine_share_by_key(&self, key: String) -> Result<(), KeepMobileError> {
            if self.quarantine_fails.load(Ordering::SeqCst) {
                return Err(KeepMobileError::StorageError {
                    msg: "quarantine failed".into(),
                });
            }
            let mut quarantined = self.quarantined.lock().unwrap();
            if !quarantined.contains(&key) {
                quarantined.push(key);
            }
            Ok(())
        }
        fn restore_quarantined_share(&self, key: String) -> Result<(), KeepMobileError> {
            self.quarantined.lock().unwrap().retain(|k| k != &key);
            Ok(())
        }
        fn list_quarantined_share_keys(&self) -> Result<Vec<String>, KeepMobileError> {
            if self.quarantine_list_fails.load(Ordering::SeqCst) {
                return Err(KeepMobileError::StorageError {
                    msg: "quarantine marks unreadable".into(),
                });
            }
            Ok(self.quarantined.lock().unwrap().clone())
        }
        fn probe_share_by_key(
            &self,
            key: String,
        ) -> Result<crate::storage::ShareProbe, KeepMobileError> {
            if self.probe_fails.load(Ordering::SeqCst) {
                return Err(KeepMobileError::StorageError {
                    msg: "probe threw".into(),
                });
            }
            if self.undecryptable.lock().unwrap().contains(&key) {
                return Ok(crate::storage::ShareProbe::Lost);
            }
            if self.probe_unknown.lock().unwrap().contains(&key) {
                return Ok(crate::storage::ShareProbe::Unknown);
            }
            Ok(match self.raw(&key) {
                Some(data) => crate::storage::ShareProbe::Loads { data },
                None => crate::storage::ShareProbe::Unknown,
            })
        }
        fn get_active_share_key(&self) -> Option<String> {
            self.active.lock().unwrap().clone()
        }
        fn read_active_share_key(&self) -> crate::signing_policy::StorageRead {
            if self.pointer_unavailable.load(Ordering::SeqCst) {
                return crate::signing_policy::StorageRead::Unavailable;
            }
            match self.get_active_share_key() {
                Some(value) => crate::signing_policy::StorageRead::Found { value },
                None => crate::signing_policy::StorageRead::Absent,
            }
        }
        fn set_active_share_key(&self, key: Option<String>) -> Result<(), KeepMobileError> {
            if key.is_none() && self.clear_pointer_fails.load(Ordering::SeqCst) {
                return Err(KeepMobileError::StorageError {
                    msg: "pointer write failed".into(),
                });
            }
            *self.active.lock().unwrap() = key;
            Ok(())
        }
    }

    const PASS: &str = "a-sufficiently-long-passphrase";

    fn setup() -> (Arc<RegistryStorage>, KeepMobile) {
        let storage = Arc::new(RegistryStorage::default());
        let mobile = KeepMobile::new(storage.clone() as Arc<dyn SecureStorage>).unwrap();
        (storage, mobile)
    }

    fn group_shares() -> Vec<SharePackage> {
        TrustedDealer::new(ThresholdConfig::new(2, 3).unwrap())
            .generate("group")
            .unwrap()
            .0
    }

    fn import_nsec(mobile: &KeepMobile) -> Result<ShareInfo, KeepMobileError> {
        use nostr_sdk::prelude::{SecretKey, ToBech32};
        let nsec = SecretKey::from_slice(&[1u8; 32])
            .unwrap()
            .to_bech32()
            .unwrap();
        mobile.import_nsec(nsec.into_bytes(), "imported".into())
    }

    fn stored_identifier(storage: &RegistryStorage, key: &str) -> u16 {
        let stored: StoredShareData = serde_json::from_slice(&storage.raw(key).unwrap()).unwrap();
        serde_json::from_str::<ShareMetadata>(&stored.metadata_json)
            .unwrap()
            .identifier
    }

    #[test]
    fn share_store_status_reports_each_variant() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        assert_eq!(mobile.share_store_status(), ShareStoreStatus::Readable);

        let missing = "ab".repeat(32);
        storage.mark_unreadable(missing.clone());
        assert_eq!(
            mobile.share_store_status(),
            ShareStoreStatus::SomeUnreadable {
                group_pubkeys: vec![missing]
            }
        );

        storage.registry_unavailable.store(true, Ordering::SeqCst);
        assert_eq!(mobile.share_store_status(), ShareStoreStatus::Unavailable);
    }

    #[test]
    fn an_unreadable_share_is_set_aside_not_destroyed() {
        let (storage, mobile) = setup();
        let share = group_shares().swap_remove(0);
        let group = mobile
            .store_share_package(&share, false)
            .unwrap()
            .group_pubkey;
        assert_eq!(*storage.active.lock().unwrap(), Some(group.clone()));

        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Readable
        );
        assert_eq!(
            mobile.remove_unreadable_share("cd".repeat(32)).unwrap(),
            UnreadableShareRemoval::Absent
        );
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::RegistryUnavailable
        );
        storage.registry_unavailable.store(false, Ordering::SeqCst);
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());

        let record = storage.raw(&group).unwrap();
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: true
            }
        );
        assert_eq!(
            mobile.list_quarantined_shares().unwrap(),
            vec![group.clone()]
        );
        assert_eq!(storage.raw(&group), Some(record), "the record is kept");
        assert_eq!(mobile.share_store_status(), ShareStoreStatus::Readable);
        assert_eq!(*storage.active.lock().unwrap(), None);

        let import = mobile.store_share_package(&share, false);
        assert!(
            matches!(&import, Err(KeepMobileError::StorageError { msg }) if msg.contains("restore or discard it first")),
            "got {import:?}"
        );

        mobile.restore_quarantined_share(group.clone()).unwrap();
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
        assert_eq!(
            mobile.share_store_status(),
            ShareStoreStatus::SomeUnreadable {
                group_pubkeys: vec![group.clone()]
            }
        );

        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: false
            }
        );
        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Discarded {
                cleared_active_pointer: false
            }
        );
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
        assert_eq!(storage.raw(&group), None);
        assert_eq!(
            mobile.discard_lost_share(group).unwrap(),
            QuarantineDiscard::NotSetAside
        );
    }

    #[test]
    fn a_share_whose_record_loads_is_never_set_aside_or_discarded() {
        let (storage, mobile) = setup();
        let group = mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap()
            .group_pubkey;
        storage
            .metadata_unreadable
            .lock()
            .unwrap()
            .push(group.clone());
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Recoverable
        );
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());

        storage.quarantine_share_by_key(group.clone()).unwrap();
        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Readable
        );
        assert!(storage.raw(&group).is_some());
    }

    #[test]
    fn a_set_aside_share_is_not_restored_over_a_listed_one() {
        let (storage, mobile) = setup();
        let group = mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap()
            .group_pubkey;
        // A bridge that still lists the slot, as when a share was stored there
        // after the one set aside.
        storage.quarantined.lock().unwrap().push(group.clone());
        storage.list_quarantined.store(true, Ordering::SeqCst);
        assert!(matches!(
            mobile.restore_quarantined_share(group.clone()),
            Err(KeepMobileError::ShareAlreadyStored)
        ));
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        assert!(matches!(
            mobile.restore_quarantined_share(group),
            Err(KeepMobileError::StorageError { .. })
        ));
    }

    fn stored_group(mobile: &KeepMobile, share: &SharePackage) -> String {
        mobile
            .store_share_package(share, false)
            .unwrap()
            .group_pubkey
    }

    #[test]
    fn an_unreadable_share_that_cannot_be_probed_is_kept() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        let record = storage.raw(&group).unwrap();
        storage.mark_unreadable(group.clone());
        storage.probe_unknown.lock().unwrap().push(group.clone());
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Unverified
        );
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
        assert_eq!(storage.raw(&group), Some(record));
        assert_eq!(*storage.active.lock().unwrap(), Some(group));
    }

    #[test]
    fn an_unreadable_share_that_decrypts_is_recoverable() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.mark_unreadable(group.clone());
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Recoverable
        );
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
        assert_eq!(*storage.active.lock().unwrap(), Some(group));
    }

    #[test]
    fn an_unreadable_share_that_decrypts_to_junk_is_set_aside() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.mark_unreadable(group.clone());
        storage.records.lock().unwrap().get_mut(&group).unwrap().0 = b"junk".to_vec();
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: true
            }
        );
        assert_eq!(
            mobile.list_quarantined_shares().unwrap(),
            vec![group.clone()]
        );
        assert_eq!(storage.raw(&group), Some(b"junk".to_vec()));
    }

    #[test]
    fn a_set_aside_share_is_discarded_only_when_lost() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: true
            }
        );
        storage.undecryptable.lock().unwrap().clear();

        storage.probe_unknown.lock().unwrap().push(group.clone());
        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Unverified
        );
        assert!(storage.raw(&group).is_some());
        storage.probe_unknown.lock().unwrap().clear();

        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Readable
        );
        assert!(storage.raw(&group).is_some());

        storage.records.lock().unwrap().get_mut(&group).unwrap().0 = b"junk".to_vec();
        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Readable
        );
        assert!(storage.raw(&group).is_some());
        assert_eq!(
            mobile.list_quarantined_shares().unwrap(),
            vec![group.clone()]
        );

        storage.undecryptable.lock().unwrap().push(group.clone());
        storage.quarantine_list_fails.store(true, Ordering::SeqCst);
        assert!(mobile.discard_lost_share(group.clone()).is_err());
        assert!(storage.raw(&group).is_some());
        storage.quarantine_list_fails.store(false, Ordering::SeqCst);

        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Discarded {
                cleared_active_pointer: false
            }
        );
        assert_eq!(storage.raw(&group), None);
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
    }

    #[test]
    fn discarding_the_active_share_clears_the_pointer() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.quarantine_share_by_key(group.clone()).unwrap();
        storage.undecryptable.lock().unwrap().push(group.clone());
        assert_eq!(*storage.active.lock().unwrap(), Some(group.clone()));
        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Discarded {
                cleared_active_pointer: true
            }
        );
        assert_eq!(*storage.active.lock().unwrap(), None);
        assert_eq!(storage.raw(&group), None);
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
    }

    #[test]
    fn a_delete_in_other_hex_case_removes_the_stored_share() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        assert_eq!(*storage.active.lock().unwrap(), Some(group.clone()));
        mobile.delete_share_by_key(group.to_uppercase()).unwrap();
        assert_eq!(storage.raw(&group), None);
        assert_eq!(*storage.active.lock().unwrap(), None);
    }

    #[test]
    fn a_pointer_in_other_hex_case_is_still_cleared_on_discard() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.quarantine_share_by_key(group.clone()).unwrap();
        storage.undecryptable.lock().unwrap().push(group.clone());
        *storage.active.lock().unwrap() = Some(group.to_uppercase());
        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Discarded {
                cleared_active_pointer: true
            }
        );
        assert_eq!(*storage.active.lock().unwrap(), None);
        assert_eq!(storage.raw(&group), None);
    }

    fn lost_set_aside_share(storage: &RegistryStorage, mobile: &KeepMobile) -> String {
        let group = stored_group(mobile, &group_shares()[0]);
        storage.quarantine_share_by_key(group.clone()).unwrap();
        storage.undecryptable.lock().unwrap().push(group.clone());
        group
    }

    #[test]
    fn a_discard_whose_delete_fails_is_an_error() {
        let (storage, mobile) = setup();
        let group = lost_set_aside_share(&storage, &mobile);
        assert_eq!(*storage.active.lock().unwrap(), Some(group.clone()));
        storage.delete_fails.store(true, Ordering::SeqCst);
        let discard = mobile.discard_lost_share(group.clone());
        assert!(
            matches!(&discard, Err(KeepMobileError::StorageError { msg }) if msg.contains("delete failed")),
            "got {discard:?}"
        );
        assert!(storage.raw(&group).is_some());
        assert_eq!(*storage.active.lock().unwrap(), None);
    }

    #[test]
    fn a_discard_with_an_unreadable_pointer_is_refused() {
        let (storage, mobile) = setup();
        let group = lost_set_aside_share(&storage, &mobile);
        storage.pointer_unavailable.store(true, Ordering::SeqCst);
        let discard = mobile.discard_lost_share(group.clone());
        assert!(
            matches!(&discard, Err(KeepMobileError::StorageError { msg }) if msg.contains("active account could not be read")),
            "got {discard:?}"
        );
        assert!(storage.raw(&group).is_some());
        assert_eq!(mobile.list_quarantined_shares().unwrap(), vec![group]);
    }

    #[test]
    fn a_discard_whose_pointer_clear_fails_keeps_the_share() {
        let (storage, mobile) = setup();
        let group = lost_set_aside_share(&storage, &mobile);
        assert_eq!(*storage.active.lock().unwrap(), Some(group.clone()));
        storage.clear_pointer_fails.store(true, Ordering::SeqCst);
        let discard = mobile.discard_lost_share(group.clone());
        assert!(
            matches!(&discard, Err(KeepMobileError::StorageError { msg }) if msg.contains("pointer write failed")),
            "got {discard:?}"
        );
        assert!(storage.raw(&group).is_some());
        assert_eq!(
            mobile.list_quarantined_shares().unwrap(),
            vec![group.clone()]
        );
        assert_eq!(*storage.active.lock().unwrap(), Some(group));
    }

    #[test]
    fn setting_a_share_aside_tears_down_the_live_node() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        crate::import_teardown_tests::seed_pending_request(&mobile);
        assert_eq!(
            mobile.remove_unreadable_share(group).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: true
            }
        );
        mobile.runtime.block_on(async {
            assert!(mobile.pending_requests.lock().await.is_empty());
        });
    }

    #[test]
    fn a_failed_set_aside_keeps_the_active_pointer() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        storage.quarantine_fails.store(true, Ordering::SeqCst);
        crate::import_teardown_tests::seed_pending_request(&mobile);
        assert!(mobile.remove_unreadable_share(group.clone()).is_err());
        assert_eq!(*storage.active.lock().unwrap(), Some(group));
        mobile.runtime.block_on(async {
            assert!(mobile.pending_requests.lock().await.is_empty());
        });
    }

    #[test]
    fn set_aside_restore_and_discard_take_uppercase_hex() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        let upper = group.to_uppercase();
        assert_ne!(upper, group);
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        assert_eq!(
            mobile.remove_unreadable_share(upper.clone()).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: true
            }
        );
        assert_eq!(
            mobile.list_quarantined_shares().unwrap(),
            vec![group.clone()]
        );
        mobile.restore_quarantined_share(upper.clone()).unwrap();
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());
        assert_eq!(
            mobile.remove_unreadable_share(upper.clone()).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: false
            }
        );
        assert_eq!(
            mobile.discard_lost_share(upper).unwrap(),
            QuarantineDiscard::Discarded {
                cleared_active_pointer: false
            }
        );
        assert_eq!(storage.raw(&group), None);
    }

    #[test]
    fn restoring_a_backup_over_a_set_aside_share_is_refused() {
        let shares = group_shares();
        let (_, source) = setup();
        source.store_share_package(&shares[1], false).unwrap();
        let backup = source.create_backup(PASS.into()).unwrap();

        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &shares[0]);
        storage.quarantine_share_by_key(group.clone()).unwrap();
        let result = mobile.restore_backup(backup, PASS.into());
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("restore or discard it first")),
            "got {result:?}"
        );
        assert_eq!(
            stored_identifier(&storage, &group),
            shares[0].metadata.identifier
        );
        assert_eq!(mobile.list_quarantined_shares().unwrap(), vec![group]);
    }

    #[test]
    fn a_set_aside_share_cannot_be_selected_loaded_or_deleted() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.quarantine_share_by_key(group.clone()).unwrap();

        let load = mobile.load_share_package();
        assert!(
            matches!(&load, Err(KeepMobileError::StorageError { msg }) if msg.contains("set aside")),
            "got {:?}",
            load.err()
        );

        *storage.active.lock().unwrap() = None;
        let select = mobile.set_active_share(group.clone());
        assert!(
            matches!(&select, Err(KeepMobileError::StorageError { msg }) if msg.contains("set aside")),
            "got {select:?}"
        );
        assert_eq!(*storage.active.lock().unwrap(), None);

        let delete = mobile.delete_share_by_key(group.to_uppercase());
        assert!(
            matches!(&delete, Err(KeepMobileError::InvalidInput { msg }) if msg.contains("discard_lost_share")),
            "got {delete:?}"
        );
        assert!(storage.raw(&group).is_some());
        assert_eq!(mobile.list_quarantined_shares().unwrap(), vec![group]);
    }

    #[test]
    fn an_unreadable_quarantine_list_refuses_an_import() {
        let (storage, mobile) = setup();
        storage.quarantine_list_fails.store(true, Ordering::SeqCst);
        let share = &group_shares()[0];
        let result = mobile.store_share_package(share, false);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { .. })),
            "got {result:?}"
        );
        let key = hex::encode(share.group_pubkey());
        assert!(storage.raw(&key).is_none());
        assert!(mobile.listed_share(&key).is_err());
        assert!(mobile.ensure_share_capacity().is_err());
        assert!(mobile.list_quarantined_shares().is_err());
    }

    #[test]
    fn share_cap_counts_set_aside_shares() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        for i in 0..MAX_STORED_SHARES - 2 {
            storage
                .quarantined
                .lock()
                .unwrap()
                .push(format!("{i:064x}"));
        }
        import_nsec(&mobile).unwrap();

        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        for i in 0..MAX_STORED_SHARES - 1 {
            storage
                .quarantined
                .lock()
                .unwrap()
                .push(format!("{i:064x}"));
        }
        let result = import_nsec(&mobile);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("Maximum")),
            "set-aside shares must count toward the cap, got {result:?}"
        );
    }

    #[test]
    fn a_probe_that_throws_neither_sets_aside_nor_discards() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        storage.probe_fails.store(true, Ordering::SeqCst);
        assert_eq!(
            mobile.remove_unreadable_share(group.clone()).unwrap(),
            UnreadableShareRemoval::Unverified
        );
        assert!(mobile.list_quarantined_shares().unwrap().is_empty());

        storage.quarantine_share_by_key(group.clone()).unwrap();
        assert_eq!(
            mobile.discard_lost_share(group.clone()).unwrap(),
            QuarantineDiscard::Unverified
        );
        assert!(storage.raw(&group).is_some());
    }

    #[test]
    fn a_pointer_left_by_a_failed_clear_is_refused() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        storage.clear_pointer_fails.store(true, Ordering::SeqCst);
        let removal = mobile.remove_unreadable_share(group.clone());
        assert!(
            matches!(&removal, Err(KeepMobileError::StorageError { msg }) if msg.contains("pointer write failed")),
            "got {removal:?}"
        );
        assert_eq!(
            mobile.list_quarantined_shares().unwrap(),
            vec![group.clone()]
        );
        assert_eq!(*storage.active.lock().unwrap(), Some(group.clone()));
        let load = mobile.load_share_package();
        assert!(
            matches!(&load, Err(KeepMobileError::StorageError { msg }) if msg.contains("set aside")),
            "got {:?}",
            load.err()
        );
        assert_eq!(
            mobile.remove_unreadable_share(group).unwrap(),
            UnreadableShareRemoval::Absent
        );
    }

    #[test]
    fn the_legacy_share_is_not_deleted_while_a_share_is_set_aside() {
        let (storage, mobile) = setup();
        storage.quarantined.lock().unwrap().push("ab".repeat(32));
        let delete = mobile.delete_share();
        assert!(
            matches!(&delete, Err(KeepMobileError::StorageError { msg }) if msg.contains("set aside")),
            "got {delete:?}"
        );
        assert!(!storage.legacy_deleted.load(Ordering::SeqCst));

        storage.quarantined.lock().unwrap().clear();
        storage.quarantine_list_fails.store(true, Ordering::SeqCst);
        assert!(mobile.delete_share().is_err());
        assert!(!storage.legacy_deleted.load(Ordering::SeqCst));

        storage.quarantine_list_fails.store(false, Ordering::SeqCst);
        mobile.delete_share().unwrap();
        assert!(storage.legacy_deleted.load(Ordering::SeqCst));
    }

    #[test]
    fn a_set_aside_share_is_not_renamed_or_marked_backed_up() {
        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &group_shares()[0]);
        storage.quarantine_share_by_key(group.clone()).unwrap();
        let record = storage.raw(&group);
        let rename = mobile.rename_share(group.clone(), "renamed".into());
        assert!(
            matches!(&rename, Err(KeepMobileError::StorageError { msg }) if msg.contains("restore it first")),
            "got {rename:?}"
        );
        let mark = mobile.mark_share_backed_up(group.clone());
        assert!(
            matches!(&mark, Err(KeepMobileError::StorageError { msg }) if msg.contains("restore it first")),
            "got {mark:?}"
        );
        assert_eq!(storage.raw(&group), record);
    }

    #[test]
    fn restoring_beside_a_set_aside_share_keeps_the_device_settings() {
        let shares = group_shares();
        let (_, source) = setup();
        source
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        let backup = source.create_backup(PASS.into()).unwrap();

        let (storage, mobile) = setup();
        let group = stored_group(&mobile, &shares[0]);
        storage.mark_unreadable(group.clone());
        storage.undecryptable.lock().unwrap().push(group.clone());
        assert_eq!(
            mobile.remove_unreadable_share(group).unwrap(),
            UnreadableShareRemoval::Removed {
                cleared_active_pointer: true
            }
        );
        assert_eq!(storage.get_active_share_key(), None);
        mobile.restore_backup(backup.clone(), PASS.into()).unwrap();
        assert_eq!(storage.get_active_share_key(), None);
        assert!(storage.raw(KILL_SWITCH_STORAGE_KEY).is_none());

        let (storage, mobile) = setup();
        storage.quarantine_list_fails.store(true, Ordering::SeqCst);
        assert!(mobile.restore_backup(backup, PASS.into()).is_err());
    }

    #[test]
    fn create_backup_holds_every_readable_share() {
        let (_, mobile) = setup();
        let share = &group_shares()[0];
        mobile.store_share_package(share, false).unwrap();
        let bytes = mobile.create_backup(PASS.into()).unwrap();
        let decrypted = decrypt_backup_data(&bytes, PASS).unwrap();
        assert_eq!(decrypted.shares.len(), 1);
        assert_eq!(
            decrypted.shares[0].group_pubkey,
            hex::encode(share.group_pubkey())
        );
    }

    #[test]
    fn create_backup_refuses_when_a_share_is_unreadable() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        storage.mark_unreadable("ab".repeat(32));
        let result = mobile.create_backup(PASS.into());
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("cannot be read")),
            "a backup missing a share must be refused, got {result:?}"
        );
    }

    #[test]
    fn create_backup_refuses_when_the_registry_is_unavailable() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        let result = mobile.create_backup(PASS.into());
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("cannot be read")),
            "a backup over an unreadable registry must be refused, got {result:?}"
        );
    }

    #[test]
    fn share_cap_counts_unreadable_shares() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        for i in 0..MAX_STORED_SHARES - 2 {
            storage.mark_unreadable(format!("{i:064x}"));
        }
        import_nsec(&mobile).unwrap();

        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        for i in 0..MAX_STORED_SHARES - 1 {
            storage.mark_unreadable(format!("{i:064x}"));
        }
        let result = import_nsec(&mobile);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("Maximum")),
            "unreadable shares must count toward the cap, got {result:?}"
        );
    }

    #[test]
    fn share_cap_refuses_when_the_registry_is_unavailable() {
        let (storage, mobile) = setup();
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        let result = import_nsec(&mobile);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("cannot be read")),
            "an unreadable registry must refuse, got {result:?}"
        );
        let result = mobile.ensure_share_capacity();
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("unknown")),
            "an unknown share count must refuse, got {result:?}"
        );
        storage.registry_unavailable.store(false, Ordering::SeqCst);
        assert!(storage.list_all_shares().is_empty());
    }

    #[test]
    fn importing_a_key_never_replaces_a_threshold_share_of_its_group() {
        let (storage, mobile) = setup();
        let key = import_nsec(&mobile).unwrap().group_pubkey;

        let (storage2, mobile2) = setup();
        let mut meta = storage.records.lock().unwrap()[&key].1.clone();
        meta.threshold = 2;
        meta.total_shares = 3;
        storage2
            .store_share_by_key(key.clone(), b"share".to_vec(), meta)
            .unwrap();
        let result = import_nsec(&mobile2);
        assert!(
            matches!(&result, Err(KeepMobileError::GroupShareAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage2.raw(&key).unwrap(), b"share");

        let (storage3, mobile3) = setup();
        storage3.mark_unreadable(key.clone());
        let result = import_nsec(&mobile3);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("not replaced")),
            "got {result:?}"
        );
        assert!(storage3.raw(&key).is_none());
    }

    #[test]
    fn importing_a_stored_key_again_is_refused_and_keeps_its_seed_words() {
        const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let (storage, mobile) = setup();
        let created = mobile
            .create_account_from_mnemonic(WORDS.as_bytes().to_vec(), String::new(), "a".into())
            .unwrap();
        let before = storage.raw(&created.group_pubkey).unwrap();
        let key = keep_core::nip06::derive_nostr_key(WORDS, "", 0).unwrap();
        let nsec = {
            use nostr_sdk::prelude::{SecretKey, ToBech32};
            SecretKey::from_slice(&*key).unwrap().to_bech32().unwrap()
        };
        let already = |r: Result<ShareInfo, KeepMobileError>| {
            matches!(&r, Err(KeepMobileError::KeyAlreadyStored))
        };
        assert!(already(mobile.import_nsec(nsec.into_bytes(), "b".into())));
        assert!(already(mobile.create_account_from_mnemonic(
            WORDS.as_bytes().to_vec(),
            String::new(),
            "c".into()
        )));
        let export = mobile.export_share("passphrase-123".into()).unwrap();
        assert!(already(mobile.import_share(
            export,
            "passphrase-123".into(),
            "d".into()
        )));
        assert_eq!(storage.raw(&created.group_pubkey).unwrap(), before);
        assert!(mobile
            .get_seed_words(created.group_pubkey)
            .unwrap()
            .is_some());
    }

    #[test]
    fn a_share_never_replaces_a_stored_key_of_its_group() {
        let (storage, mobile) = setup();
        let share = &group_shares()[0];
        let key = hex::encode(share.group_pubkey());
        let mut meta: ShareMetadataInfo = (&share.metadata).into();
        meta.threshold = 1;
        meta.total_shares = 1;
        storage
            .store_share_by_key(key.clone(), b"key".to_vec(), meta)
            .unwrap();
        let result = mobile.store_share_package(share, false);
        assert!(
            matches!(&result, Err(KeepMobileError::KeyAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage.raw(&key).unwrap(), b"key");
    }

    #[test]
    fn importing_another_share_of_a_stored_group_is_refused() {
        let (storage, mobile) = setup();
        let shares = group_shares();
        mobile.store_share_package(&shares[0], false).unwrap();
        let key = hex::encode(shares[0].group_pubkey());
        let before = storage.raw(&key).unwrap();

        let export = ShareExport::from_share(&shares[1], "pass").unwrap();
        let result = mobile.import_share(export.to_json().unwrap(), "pass".into(), "other".into());
        assert!(
            matches!(&result, Err(KeepMobileError::GroupShareAlreadyStored)),
            "another identifier of a stored group must be refused, got {result:?}"
        );
        assert_eq!(storage.raw(&key).unwrap(), before);
    }

    // An export holds nothing an attacker cannot forge for a group and index,
    // so a stored threshold share is never written over by an import, the same
    // share included. This device's own DKG result finds it landed and writes
    // nothing.
    #[test]
    fn a_stored_share_is_never_written_over_even_by_its_own_dkg_result() {
        let (storage, mobile) = setup();
        let mut shares = group_shares();
        let other = shares.remove(1);
        let mut share = shares.remove(0);
        let info = mobile.store_share_package(&share, false).unwrap();
        let before = storage.raw(&info.group_pubkey).unwrap();
        share.metadata.name = "renamed".into();
        let result = mobile.store_share_package(&share, false);
        assert!(
            matches!(&result, Err(KeepMobileError::ShareAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage.raw(&info.group_pubkey).unwrap(), before);
        let export = ShareExport::from_share(&share, PASS)
            .unwrap()
            .to_json()
            .unwrap();
        let result = mobile.import_share(export.clone(), PASS.into(), "renamed".into());
        assert!(
            matches!(&result, Err(KeepMobileError::ShareAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage.raw(&info.group_pubkey).unwrap(), before);

        // Its own result finds the share landed and writes nothing.
        let landed = mobile
            .import_share_export(export, PASS.into(), "renamed".into(), true)
            .unwrap();
        assert_eq!(landed.name, info.name);
        assert_eq!(storage.raw(&info.group_pubkey).unwrap(), before);
        // Even its own result never replaces another share of the group.
        let export = ShareExport::from_share(&other, PASS)
            .unwrap()
            .to_json()
            .unwrap();
        assert!(mobile
            .import_share_export(export, PASS.into(), "x".into(), true)
            .is_err());
    }

    #[test]
    fn importing_over_an_unreadable_record_is_refused() {
        let (storage, mobile) = setup();
        let shares = group_shares();
        mobile.store_share_package(&shares[0], false).unwrap();
        let key = hex::encode(shares[0].group_pubkey());
        storage.mark_unreadable(key.clone());

        let result = mobile.store_share_package(&shares[1], false);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("not replaced")),
            "got {result:?}"
        );
        storage.unreadable.lock().unwrap().clear();
        assert_eq!(
            stored_identifier(&storage, &key),
            shares[0].metadata.identifier
        );

        storage.delete_share_by_key(key.clone()).unwrap();
        mobile.store_share_package(&shares[1], false).unwrap();
        assert_eq!(
            stored_identifier(&storage, &key),
            shares[1].metadata.identifier
        );
    }

    #[test]
    fn importing_a_share_loads_no_record() {
        let (storage, mobile) = setup();
        let shares = group_shares();
        mobile.store_share_package(&shares[0], false).unwrap();
        assert!(mobile.store_share_package(&shares[0], false).is_err());
        assert!(mobile.store_share_package(&shares[1], false).is_err());
        let key = hex::encode(shares[0].group_pubkey());
        assert!(!storage.loaded.lock().unwrap().contains(&key));
    }

    #[test]
    fn importing_over_a_malformed_record_is_refused_until_it_is_removed() {
        let (storage, mobile) = setup();
        let share = &group_shares()[1];
        let key = hex::encode(share.group_pubkey());
        storage
            .store_share_by_key(key.clone(), b"not json".to_vec(), (&share.metadata).into())
            .unwrap();

        assert!(mobile.store_share_package(share, false).is_err());
        assert_eq!(storage.raw(&key).unwrap(), b"not json");
        storage.delete_share_by_key(key.clone()).unwrap();
        mobile.store_share_package(share, false).unwrap();
        assert_eq!(stored_identifier(&storage, &key), share.metadata.identifier);
    }

    #[test]
    fn repairing_the_descriptor_index_keeps_an_unreadable_shares_group() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        let unreadable = "ab".repeat(32);
        let meta = persistence::storage_metadata("descriptor");
        storage
            .store_share_by_key(
                format!("{DESCRIPTOR_KEY_PREFIX}{unreadable}"),
                b"{}".to_vec(),
                meta.clone(),
            )
            .unwrap();
        storage
            .store_share_by_key(DESCRIPTOR_INDEX_KEY.into(), b"not json".to_vec(), meta)
            .unwrap();
        storage.mark_unreadable(unreadable.to_ascii_uppercase());
        storage.mark_unreadable("not a group".into());
        storage
            .store_share_by_key(
                format!("{DESCRIPTOR_KEY_PREFIX}not a group"),
                b"{}".to_vec(),
                persistence::storage_metadata("descriptor"),
            )
            .unwrap();

        assert_eq!(mobile.wallet_descriptor_repair_index(true).unwrap(), 1);
        let index: Vec<String> =
            serde_json::from_slice(&storage.raw(DESCRIPTOR_INDEX_KEY).unwrap()).unwrap();
        assert_eq!(index, vec![unreadable]);
    }

    #[test]
    fn backup_relay_config_gaps_refuses_when_the_registry_is_unavailable() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        assert!(mobile.backup_relay_config_gaps().unwrap().is_empty());
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        let result = mobile.backup_relay_config_gaps();
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("registry cannot be read")),
            "got {result:?}"
        );
    }

    #[test]
    fn repairing_the_descriptor_index_refuses_when_the_registry_is_unavailable() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        let result = mobile.wallet_descriptor_repair_index(true);
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("registry cannot be read")),
            "got {result:?}"
        );
    }

    #[test]
    fn resolving_the_active_share_counts_unreadable_shares() {
        let (storage, mobile) = setup();
        let share = &group_shares()[0];
        mobile.store_share_package(share, false).unwrap();
        assert_eq!(
            mobile.resolve_active_share().unwrap(),
            hex::encode(share.group_pubkey())
        );

        storage.mark_unreadable("ab".repeat(32));
        assert!(mobile.resolve_active_share().is_err());
    }

    #[test]
    fn resolving_the_active_share_refuses_an_unreadable_one() {
        let (storage, mobile) = setup();
        storage.mark_unreadable("ab".repeat(32));
        let result = mobile.resolve_active_share();
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("cannot be read")),
            "got {result:?}"
        );
    }

    #[test]
    fn resolving_the_active_share_refuses_when_the_registry_is_unavailable() {
        let (storage, mobile) = setup();
        mobile
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        let result = mobile.resolve_active_share();
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("registry cannot be read")),
            "got {result:?}"
        );
    }

    #[test]
    fn restoring_beside_an_unreadable_share_leaves_the_pointer_unset() {
        let (_, source) = setup();
        source
            .store_share_package(&group_shares()[0], false)
            .unwrap();
        let backup = source.create_backup(PASS.into()).unwrap();

        let (storage, mobile) = setup();
        storage.mark_unreadable("ab".repeat(32));
        mobile.restore_backup(backup.clone(), PASS.into()).unwrap();
        assert_eq!(storage.get_active_share_key(), None);

        let (storage, mobile) = setup();
        storage.registry_unavailable.store(true, Ordering::SeqCst);
        assert!(mobile.restore_backup(backup.clone(), PASS.into()).is_err());
        assert_eq!(storage.get_active_share_key(), None);
        assert!(storage
            .records
            .lock()
            .unwrap()
            .keys()
            .all(|k| k == CLOCK_FLOOR_STORAGE_KEY));

        let (storage, mobile) = setup();
        mobile.restore_backup(backup, PASS.into()).unwrap();
        assert!(storage.get_active_share_key().is_some());
    }

    #[test]
    fn importing_over_a_record_that_failed_to_load_is_refused() {
        let (storage, mobile) = setup();
        let shares = group_shares();
        mobile.store_share_package(&shares[0], false).unwrap();
        let key = hex::encode(shares[0].group_pubkey());
        storage.fail_loads_of(key.clone());

        let result = mobile.store_share_package(&shares[1], false);
        assert!(
            matches!(&result, Err(KeepMobileError::GroupShareAlreadyStored)),
            "got {result:?}"
        );
        storage.failing.lock().unwrap().clear();
        assert_eq!(
            stored_identifier(&storage, &key),
            shares[0].metadata.identifier
        );
    }

    #[test]
    fn restoring_over_a_stored_or_unreadable_share_is_refused() {
        let shares = group_shares();
        let (_, source) = setup();
        source.store_share_package(&shares[1], false).unwrap();
        let backup = source.create_backup(PASS.into()).unwrap();

        let (storage, mobile) = setup();
        mobile.store_share_package(&shares[0], false).unwrap();
        let key = hex::encode(shares[0].group_pubkey());
        storage.fail_loads_of(key.clone());
        assert!(mobile.restore_backup(backup.clone(), PASS.into()).is_err());
        storage.failing.lock().unwrap().clear();
        assert_eq!(
            stored_identifier(&storage, &key),
            shares[0].metadata.identifier
        );

        storage.mark_unreadable(key.clone());
        assert!(mobile.restore_backup(backup, PASS.into()).is_err());
        storage.unreadable.lock().unwrap().clear();
        assert_eq!(
            stored_identifier(&storage, &key),
            shares[0].metadata.identifier
        );
    }

    #[test]
    fn resolving_with_only_unreadable_shares_says_they_cannot_be_read() {
        let (storage, mobile) = setup();
        storage.mark_unreadable("ab".repeat(32));
        storage.mark_unreadable("cd".repeat(32));
        let result = mobile.resolve_active_share();
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("cannot be read")),
            "got {result:?}"
        );
    }

    #[test]
    fn descriptor_gaps_cover_the_group_of_an_unreadable_share() {
        let (storage, mobile) = setup();
        let group = "ab".repeat(32);
        let descriptor = format!("{DESCRIPTOR_KEY_PREFIX}{group}");
        let meta = persistence::storage_metadata("descriptor");
        storage
            .store_share_by_key(descriptor.clone(), b"{}".to_vec(), meta.clone())
            .unwrap();
        storage
            .store_share_by_key(DESCRIPTOR_INDEX_KEY.into(), b"not json".to_vec(), meta)
            .unwrap();
        storage.mark_unreadable(group.clone());
        storage.mark_unreadable(descriptor);

        assert_eq!(
            mobile.backup_descriptor_gaps(),
            BackupDescriptorGaps {
                index_unreadable: true,
                unreadable_groups: vec![group],
            }
        );
    }

    #[test]
    fn active_share_metadata_follows_the_pointer() {
        let (storage, mobile) = setup();
        let share = &group_shares()[0];
        mobile.store_share_package(share, false).unwrap();
        let key = hex::encode(share.group_pubkey());
        storage.set_active_share_key(Some(key)).unwrap();
        storage.mark_unreadable("ab".repeat(32));
        let meta = mobile.get_active_share_metadata().unwrap();
        assert_eq!(meta.group_pubkey, share.group_pubkey().to_vec());
    }

    fn stash(storage: &Arc<RegistryStorage>, export: &str, vault: Option<&str>) {
        let storage = storage.clone() as Arc<dyn SecureStorage>;
        persistence::persist_pending_dkg_secret(
            &storage,
            DKG_PENDING_SECRET_KEY,
            &persistence::PendingDkgSecret {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                share_export: Zeroizing::new(export.into()),
                vault_passphrase: vault.map(|p| Zeroizing::new(p.into())),
            },
        )
        .unwrap();
        persistence::persist_pending_dkg_marker(
            &storage,
            DKG_PENDING_MARKER_KEY,
            &persistence::PendingDkgMarker {
                schema_version: persistence::DKG_STASH_SCHEMA_VERSION,
                name: "ceremony".into(),
                group_pubkey_hex: "cafe".into(),
                vault_protected: vault.is_some(),
            },
        )
        .unwrap();
    }

    // A ceremony's import that landed before its stash was cleared completes
    // on recovery, which clears the stash, rather than staying stuck behind a
    // refusal. Nothing is written, so the record keeps what it learned since
    // and the live node is left alone.
    #[test]
    fn recovering_a_ceremony_whose_import_landed_completes() {
        let (storage, mobile) = setup();
        let share = &group_shares()[0];
        let export = ShareExport::from_share(share, PASS)
            .unwrap()
            .to_json()
            .unwrap();
        mobile
            .import_share_export(export.clone(), PASS.into(), "ceremony".into(), true)
            .unwrap();
        stash(&storage, &export, Some(PASS));
        let key = hex::encode(share.group_pubkey());
        let mut record: StoredShareData =
            serde_json::from_slice(&storage.raw(&key).unwrap()).unwrap();
        let mut meta: ShareMetadata = serde_json::from_str(&record.metadata_json).unwrap();
        meta.name = "learned".into();
        record.metadata_json = serde_json::to_string(&meta).unwrap();
        let learned = serde_json::to_vec(&record).unwrap();
        storage
            .store_share_by_key(key.clone(), learned.clone(), (&meta).into())
            .unwrap();
        crate::import_teardown_tests::seed_pending_request(&mobile);

        let info = mobile.recover_dkg_share(None).unwrap();

        assert_eq!(info.name, "learned");
        assert_eq!(storage.raw(&key).unwrap(), learned);
        assert!(mobile.pending_dkg_share().unwrap().is_none());
        assert_eq!(storage.get_active_share_key(), Some(key));
        mobile.runtime.block_on(async {
            assert_eq!(mobile.pending_requests.lock().await.len(), 1);
        });
    }

    // A stored share of the same group and index holding other key material,
    // such as a refreshed share, is never written over by a stash.
    #[test]
    fn recovering_over_other_key_material_is_refused() {
        let (storage, mobile) = setup();
        let shares = group_shares();
        let export = ShareExport::from_share(&shares[0], PASS)
            .unwrap()
            .to_json()
            .unwrap();
        mobile.store_share_package(&shares[1], false).unwrap();
        let key = hex::encode(shares[0].group_pubkey());
        let mut record: StoredShareData =
            serde_json::from_slice(&storage.raw(&key).unwrap()).unwrap();
        record.metadata_json = serde_json::to_string(&shares[0].metadata).unwrap();
        let refreshed = serde_json::to_vec(&record).unwrap();
        storage.delete_share_by_key(key.clone()).unwrap();
        storage
            .store_share_by_key(key.clone(), refreshed.clone(), (&shares[0].metadata).into())
            .unwrap();
        stash(&storage, &export, Some(PASS));

        let result = mobile.recover_dkg_share(None);

        assert!(
            matches!(&result, Err(KeepMobileError::ShareAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage.raw(&key).unwrap(), refreshed);
        assert!(mobile.pending_dkg_share().unwrap().is_some());
    }

    // A recovery whose import landed leaves the account the owner selected
    // since, and its pending requests, alone.
    #[test]
    fn recovering_a_landed_ceremony_keeps_the_selected_account() {
        let (storage, mobile) = setup();
        let share = &group_shares()[0];
        let export = ShareExport::from_share(share, PASS)
            .unwrap()
            .to_json()
            .unwrap();
        mobile
            .import_share_export(export.clone(), PASS.into(), "ceremony".into(), true)
            .unwrap();
        stash(&storage, &export, Some(PASS));
        let another_group = ShareExport::from_share(&group_shares()[0], PASS)
            .unwrap()
            .to_json()
            .unwrap();
        let selected = mobile
            .import_share(another_group, PASS.into(), "selected".into())
            .unwrap()
            .group_pubkey;
        crate::import_teardown_tests::seed_pending_request(&mobile);

        mobile.recover_dkg_share(None).unwrap();

        assert_eq!(storage.get_active_share_key(), Some(selected));
        mobile.runtime.block_on(async {
            assert_eq!(mobile.pending_requests.lock().await.len(), 1);
        });
        assert!(mobile.pending_dkg_share().unwrap().is_none());
    }

    // A stored record whose public key package differs from the stash's is
    // not taken as the landed import: the stash may be the only usable copy.
    #[test]
    fn recovering_over_another_public_key_package_is_refused() {
        let (storage, mobile) = setup();
        let share = &group_shares()[0];
        let export = ShareExport::from_share(share, PASS)
            .unwrap()
            .to_json()
            .unwrap();
        mobile
            .import_share_export(export.clone(), PASS.into(), "ceremony".into(), true)
            .unwrap();
        let key = hex::encode(share.group_pubkey());
        let mut record: StoredShareData =
            serde_json::from_slice(&storage.raw(&key).unwrap()).unwrap();
        record.pubkey_package_bytes = b"damaged".to_vec();
        let damaged = serde_json::to_vec(&record).unwrap();
        storage
            .store_share_by_key(key.clone(), damaged.clone(), (&share.metadata).into())
            .unwrap();
        stash(&storage, &export, Some(PASS));

        let result = mobile.recover_dkg_share(None);

        assert!(
            matches!(&result, Err(KeepMobileError::ShareAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage.raw(&key).unwrap(), damaged);
        assert!(mobile.pending_dkg_share().unwrap().is_some());
    }

    // Two imports into the same new group that check before either writes
    // cannot both succeed: the second would replace the first's share.
    #[test]
    fn concurrent_imports_into_one_new_group_store_one_share() {
        let (storage, mobile) = setup();
        let shares = group_shares();
        let key = hex::encode(shares[0].group_pubkey());
        storage.rendezvous.store(true, Ordering::SeqCst);
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = shares[..2]
                .iter()
                .map(|share| {
                    let mobile = &mobile;
                    scope.spawn(move || mobile.store_share_package(share, false))
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        storage.rendezvous.store(false, Ordering::SeqCst);

        let stored: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(stored.len(), 1, "got {results:?}");
        assert_eq!(stored_identifier(&storage, &key), stored[0].share_index);
    }

    // A passphrase-protected stash holds an export from outside, so recovery
    // gives it no exception: it never writes over a stored share.
    #[test]
    fn recovering_a_passphrase_stash_never_writes_over_a_stored_share() {
        let (storage, mobile) = setup();
        let share = &group_shares()[0];
        let export = ShareExport::from_share(share, PASS)
            .unwrap()
            .to_json()
            .unwrap();
        let info = mobile
            .import_share(export.clone(), PASS.into(), "first".into())
            .unwrap();
        let before = storage.raw(&info.group_pubkey).unwrap();
        stash(&storage, &export, None);
        let result = mobile.recover_dkg_share(Some(PASS.into()));
        assert!(
            matches!(&result, Err(KeepMobileError::ShareAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage.raw(&info.group_pubkey).unwrap(), before);
        assert!(mobile.pending_dkg_share().unwrap().is_some());
    }

    // A stored key holds the seed words it was made from, so not even a
    // ceremony's own stash writes over it.
    #[test]
    fn a_stored_key_is_never_written_over_by_a_dkg_stash() {
        let (storage, mobile) = setup();
        let info = import_nsec(&mobile).unwrap();
        let before = storage.raw(&info.group_pubkey).unwrap();
        let data = mobile.export_share(PASS.into()).unwrap();
        let result = mobile.import_share_export(data, PASS.into(), "again".into(), true);
        assert!(
            matches!(&result, Err(KeepMobileError::KeyAlreadyStored)),
            "got {result:?}"
        );
        assert_eq!(storage.raw(&info.group_pubkey).unwrap(), before);
    }

    // At the cap a share already stored is refused as stored, not as over the
    // cap, and a ceremony's own result for it still completes.
    #[test]
    fn reimporting_a_stored_share_at_the_cap() {
        let (storage, mobile) = setup();
        let shares = group_shares();
        let export = |share: &SharePackage| {
            ShareExport::from_share(share, PASS)
                .unwrap()
                .to_json()
                .unwrap()
        };
        mobile
            .import_share(export(&shares[0]), PASS.into(), "first".into())
            .unwrap();
        for i in 0..MAX_STORED_SHARES - 1 {
            storage.mark_unreadable(format!("{i:064x}"));
        }

        let result = mobile.import_share(export(&shares[0]), PASS.into(), "renamed".into());
        assert!(
            matches!(&result, Err(KeepMobileError::ShareAlreadyStored)),
            "got {result:?}"
        );
        let landed = mobile
            .import_share_export(export(&shares[0]), PASS.into(), "renamed".into(), true)
            .unwrap();
        assert_eq!(landed.name, "first");
        let other = TrustedDealer::new(ThresholdConfig::new(2, 3).unwrap())
            .generate("other")
            .unwrap()
            .0;
        let result = mobile.import_share(export(&other[0]), PASS.into(), "other".into());
        assert!(
            matches!(&result, Err(KeepMobileError::StorageError { msg }) if msg.contains("Maximum")),
            "got {result:?}"
        );
    }
}

#[cfg(test)]
mod relay_health_tests {
    use super::*;

    fn relay(url: &str, status: RelayHealthStatus, rtt_ms: Option<u64>) -> RelayHealth {
        RelayHealth {
            url: url.into(),
            status,
            last_connected_ms: 1_700_000_000_000,
            rtt_ms,
        }
    }

    #[test]
    fn a_relay_snapshot_is_delivered_only_when_it_changes() {
        let last = LastRelays::default();
        let up = vec![relay("wss://a", RelayHealthStatus::Connected, None)];
        assert!(last.record(&up), "the first snapshot is always delivered");
        assert!(!last.record(&up));
        assert!(!last.record(&up.clone()));

        let down = vec![relay("wss://a", RelayHealthStatus::Offline, None)];
        assert!(last.record(&down));
        assert!(!last.record(&down));
        let measured = vec![relay("wss://a", RelayHealthStatus::Connected, Some(40))];
        assert!(last.record(&measured));
        assert!(last.record(&[]));
        assert!(!last.record(&[]));
    }
}

#[cfg(test)]
mod stored_proxy_tests {
    use super::import_teardown_tests::MemStorage;
    use super::*;
    use crate::nip46::{
        BunkerApprovalRequest, BunkerApprovalResult, BunkerCallbacks, BunkerHandler,
        BunkerLogEvent, BunkerRememberDuration, BunkerStatus, ConnectAuthorization,
    };
    use crate::storage::SecureStorage;
    use std::time::Duration;

    const RELAY: &str = "wss://relay.example";

    struct NoCallbacks;
    impl BunkerCallbacks for NoCallbacks {
        fn on_log(&self, _event: BunkerLogEvent) {}
        fn request_approval(&self, _request: BunkerApprovalRequest) -> BunkerApprovalResult {
            BunkerApprovalResult {
                approved: false,
                remember: BunkerRememberDuration::JustThisTime,
            }
        }
        fn on_connect(&self, _pubkey: String, _name: String, _a: ConnectAuthorization) {}
    }

    fn mobile_with_share() -> Arc<KeepMobile> {
        let storage: Arc<dyn SecureStorage> = Arc::new(MemStorage::default());
        let mobile = KeepMobile::new(storage).unwrap();
        use nostr_sdk::prelude::{SecretKey, ToBech32};
        let nsec = SecretKey::from_slice(&[1u8; 32])
            .unwrap()
            .to_bech32()
            .unwrap();
        mobile
            .import_nsec(nsec.into_bytes(), "imported".into())
            .unwrap();
        Arc::new(mobile)
    }

    fn socks_listener() -> (u16, std::sync::mpsc::Receiver<u8>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (greetings, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut first = [0u8; 1];
                if std::io::Read::read_exact(&mut stream, &mut first).is_ok()
                    && greetings.send(first[0]).is_err()
                {
                    return;
                }
            }
        });
        (port, seen)
    }

    fn proxied(mobile: &KeepMobile) -> std::sync::mpsc::Receiver<u8> {
        let (port, seen) = socks_listener();
        mobile
            .save_proxy_config(ProxyConfigInfo {
                enabled: true,
                port,
            })
            .unwrap();
        seen
    }

    fn assert_through_proxy(seen: &std::sync::mpsc::Receiver<u8>) {
        let first = seen
            .recv_timeout(Duration::from_secs(6))
            .expect("the start did not go through the proxy");
        assert_eq!(first, 0x05, "the start opens with a SOCKS5 greeting");
    }

    fn corrupt_proxy_config(mobile: &KeepMobile) {
        mobile
            .storage
            .store_share_by_key(
                PROXY_CONFIG_STORAGE_KEY.into(),
                b"not json".to_vec(),
                persistence::storage_metadata("proxy_config"),
            )
            .unwrap();
    }

    // With the proxy on, a start that names no proxy still goes through it,
    // so an app that loses track of the setting never connects from the
    // phone's own address.
    #[test]
    fn initialize_goes_through_the_stored_proxy() {
        let mobile = mobile_with_share();
        let seen = proxied(&mobile);
        let _ = mobile.initialize(vec![RELAY.into()]);
        assert_through_proxy(&seen);
    }

    #[test]
    fn start_bunker_goes_through_the_stored_proxy() {
        let mobile = mobile_with_share();
        let seen = proxied(&mobile);
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let _ = handler.start_bunker(vec![RELAY.into()], Arc::new(NoCallbacks), None);
        assert_through_proxy(&seen);
        handler.stop_bunker();
    }

    // A proxy setting that cannot be read may be one that was on, so neither
    // start falls back to a direct connection.
    #[test]
    fn an_unreadable_proxy_config_refuses_both_starts() {
        let mobile = mobile_with_share();
        corrupt_proxy_config(&mobile);

        let err = mobile.initialize(vec![RELAY.into()]).unwrap_err();
        assert!(
            matches!(&err, KeepMobileError::StorageError { msg } if msg.contains("proxy config")),
            "{err:?}"
        );

        let handler = BunkerHandler::new(Arc::clone(&mobile));
        let err = handler
            .start_bunker(vec![RELAY.into()], Arc::new(NoCallbacks), None)
            .unwrap_err();
        assert!(
            matches!(&err, KeepMobileError::StorageError { msg } if msg.contains("proxy config")),
            "{err:?}"
        );
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
    }

    // Strict pinning cannot pin a socket the proxy opens, so every start
    // through a proxy, stored or named, is refused before any relay is dialed
    // rather than after the relay timeout.
    #[test]
    fn strict_pinning_with_a_proxy_refuses_every_start() {
        let mobile = mobile_with_share();
        mobile.set_strict_cert_pinning(true).unwrap();
        let seen = proxied(&mobile);
        let refused = |err: KeepMobileError| {
            assert!(
                matches!(&err, KeepMobileError::InvalidInput { msg } if msg.contains("Strict certificate pinning")),
                "{err:?}"
            )
        };

        refused(mobile.initialize(vec![RELAY.into()]).unwrap_err());
        let handler = BunkerHandler::new(Arc::clone(&mobile));
        refused(
            handler
                .start_bunker(vec![RELAY.into()], Arc::new(NoCallbacks), None)
                .unwrap_err(),
        );
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));

        let port = mobile.get_proxy_config().unwrap().port;
        refused(
            mobile
                .initialize_with_proxy(vec![RELAY.into()], "127.0.0.1".into(), port)
                .unwrap_err(),
        );
        refused(
            handler
                .start_bunker_with_proxy(
                    vec![RELAY.into()],
                    Arc::new(NoCallbacks),
                    "127.0.0.1".into(),
                    port,
                    None,
                )
                .unwrap_err(),
        );
        assert!(matches!(handler.get_bunker_status(), BunkerStatus::Stopped));
        assert!(seen.try_recv().is_err(), "no relay was dialed");
    }

    // A running node or bunker keeps the sockets it was started with, so a
    // proxy change moves the live generation, which stops both. Saving the
    // same setting leaves them running, and an old setting that cannot be read
    // counts as a change.
    #[test]
    fn a_proxy_change_stops_the_live_node_and_bunker() {
        let mobile = mobile_with_share();
        let generation = || *mobile.live_generation.borrow();
        let on = || ProxyConfigInfo {
            enabled: true,
            port: 9050,
        };

        let before = generation();
        assert!(mobile.save_proxy_config(on()).unwrap());
        assert_ne!(generation(), before, "turning the proxy on");

        let before = generation();
        assert!(!mobile.save_proxy_config(on()).unwrap());
        assert_eq!(generation(), before, "saving the same setting");

        let before = generation();
        assert!(mobile
            .save_proxy_config(ProxyConfigInfo {
                enabled: true,
                port: 9150,
            })
            .unwrap());
        assert_ne!(generation(), before, "moving the port");

        corrupt_proxy_config(&mobile);
        let before = generation();
        assert!(mobile.save_proxy_config(on()).unwrap());
        assert_ne!(generation(), before, "replacing an unreadable setting");
    }
}
